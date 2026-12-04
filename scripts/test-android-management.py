#!/usr/bin/env python3
"""Verify Android background blocking with generated identities on a fresh emulator."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build-linux"
APKS = ROOT / "build-android-apk"
TOOLS = ROOT / "toolchain/android-sdk/build-tools/37.0.0"
SDK = ROOT / "toolchain/android-sdk/platforms/android-37.0/android.jar"
QA = ROOT / "tests/android"
PIN = "023456"
PASS = "aegis-temporary-fixture-password"


def run(*args, data=None, timeout=60):
    result = subprocess.run(list(map(str, args)), text=True, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode}: {result.stderr[-900:]} {result.stdout[-300:]}")
    return result.stdout


def until(predicate, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(2)
    raise RuntimeError("Timed out waiting for emulator evidence")


@contextmanager
def presence_service():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.5)
        stop = threading.Event()

        def dispatch():
            with ThreadPoolExecutor(4) as workers:
                def handle(conn):
                    with conn:
                        subprocess.run([BIN / "aegis-presenced", "service.pem", "service.key",
                                        "input/admin.pub", "registry"], stdin=conn, timeout=18)
                while not stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    workers.submit(handle, conn)

        thread = threading.Thread(target=dispatch)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stop.set()
            thread.join()


def fixture(port):
    for folder in ("input", "registry", "registry/operators", "classes", "dex"):
        Path(folder).mkdir(mode=0o700)
    run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
        "-subj", "/CN=Aegis-QA", "-keyout", "service.key", "-out", "service.pem")
    admin, client, op = (BIN / ("aegis-" + name) for name in ("admin", "client", "operator"))
    run(admin, "init", "admin", data=(PASS + "\n") * 2)
    run(admin, "export-public", "admin", "input/admin.pub", data=PASS + "\n")
    run(client, "init", "profile", "request", "input/admin.pub", "qa", data=(PIN + "\n") * 2)
    run(admin, "issue", "admin", "request", "cert", data=PASS + "\n")
    run(client, "activate", "profile", "cert", data=PIN + "\n")
    shutil.copyfile("profile", "input/profile")
    Path("input/pin").write_text(PIN)
    run(admin, "android-route", "admin", "cert", "10.0.2.2", port, "service.pem", "input/route", data=PASS + "\n")
    run(op, "init", "operator", "operator.pub", data=(PASS + "\n") * 2)
    name = run(admin, "grant-block", "admin", "operator.pub", "grant", data=PASS + "\n").split()[-1]
    shutil.copyfile("grant", Path("registry/operators") / name)


def test_apk():
    run(TOOLS / "aapt2", "link", "-I", SDK, "--manifest", QA / "AndroidManifest.xml",
        "--min-sdk-version", 28, "--target-sdk-version", 30, "-A", "input", "-o", "unsigned.apk")
    javac = ROOT / "toolchain/sysroot/usr/lib/jvm/java-21-openjdk-amd64/bin/javac"
    run(javac, "--release", 17, "-classpath", SDK, "-d", "classes", QA / "ManagementInstrumentation.java")
    run(TOOLS / "d8", "--lib", SDK, "--min-api", 28, "--output", "dex",
        "classes/io/aegis/qa/ManagementInstrumentation.class")
    run("zip", "-qj", "unsigned.apk", "dex/classes.dex")
    run(TOOLS / "zipalign", "-f", "-p", 4, "unsigned.apk", "aligned.apk")
    run(TOOLS / "apksigner", "sign", "--ks", APKS / "aegis-development.keystore", "--ks-key-alias",
        "aegis-development", "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", "fixture.apk", "aligned.apk")
    packages = [APKS / "Aegis-Messenger-0.2.4-arm64.apk", Path("fixture.apk")]
    signers = set()
    for package in packages:
        details = run(TOOLS / "apksigner", "verify", "--print-certs", package)
        signers.add(next(line for line in details.splitlines() if "certificate SHA-256 digest:" in line))
    if len(signers) != 1:
        raise RuntimeError("The test fixture and the messenger APK need the same development signer")
    return packages


def acceptance(args, port, packages):
    def adb(*command, timeout=90):
        return run(args.adb, "-P", args.adb_port, "-s", args.serial, *command, timeout=timeout)

    if adb("shell", "getprop", "ro.kernel.qemu").strip() != "1":
        raise RuntimeError("This disposable QA fixture requires an emulator")
    if adb("shell", "pm", "list", "packages", "io.aegis").strip():
        raise RuntimeError("Use an empty emulator. An Aegis package is already installed")
    for package in packages:
        if "Success" not in adb("install", "--no-streaming", package, timeout=240):
            raise RuntimeError("APK installation failed")
    adb("shell", "am", "start", "-n", "io.aegis.messenger/.MainActivity")
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    result = adb("shell", "am", "instrument", "-w", "io.aegis.qa/.ManagementInstrumentation", timeout=240)
    if "management enrollment complete" not in result:
        raise RuntimeError(result[-1000:])

    def trigger():
        adb("shell", "cmd", "jobscheduler", "run", "-f", "io.aegis.messenger", 4051)

    trigger()
    until(lambda: any(Path("registry").glob("*.primary.seen")), 150)
    adb("shell", "am", "kill", "io.aegis.messenger")
    seen = next(Path("registry").glob("*.primary.seen"))
    op = BIN / "aegis-operator"
    run(op, "sign", "operator", "grant", "service.pem", seen, "input/admin.pub", "block.command", data=PASS + "\n")

    def state():
        return run(op, "submit", "block.command", "127.0.0.1", port, "service.pem", "input/admin.pub").strip()

    if state() != "queued":
        raise RuntimeError("Expected queued before background dispatch")
    trigger()
    until(lambda: state() == "applied", 150)
    evidence = run(op, "audit", "block.command.audit", "service.pem", "input/admin.pub")
    if "applied events=3" not in evidence:
        raise RuntimeError("Invalid acknowledgement chain")
    adb("shell", "am", "start", "-n", "io.aegis.messenger/.MainActivity")
    adb("shell", "uiautomator", "dump", "/data/local/tmp/aegis-qa-view.xml")
    if "Профиль заблокирован" not in adb("shell", "cat", "/data/local/tmp/aegis-qa-view.xml"):
        raise RuntimeError("Blocked-profile Activity did not appear")
    print("Signed Android job, Keystore receipt and blocked native UI verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", help="adb serial of a fresh Android emulator")
    parser.add_argument("--adb", default=shutil.which("adb") or "adb")
    parser.add_argument("--adb-port", type=int, default=5037)
    parser.add_argument("--prepare-only", action="store_true", help="build and verify the fixture without installing APKs")
    args = parser.parse_args()
    if not args.prepare_only and not args.serial:
        parser.error("--serial is required for installation")
    with tempfile.TemporaryDirectory(prefix="aegis-android-qa-") as work:
        os.chdir(work)
        with presence_service() as port:
            fixture(port)
            packages = test_apk()
            if args.prepare_only:
                print("Disposable fixture and matching APK signing certificates verified")
            else:
                acceptance(args, port, packages)
