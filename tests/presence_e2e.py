"""Runs the shipped binaries over real loopback TCP/TLS with disposable identities."""
import concurrent.futures
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

BIN = Path(sys.argv[1]).resolve()


def run(name, *args, secret="", success=True):
    p = subprocess.run([BIN / name, *map(str, args)], input=secret, text=True,
                       capture_output=True, timeout=15)
    if (p.returncode == 0) != success:
        raise AssertionError((name, args, p.returncode, p.stderr))
    return p.stdout


def setup_cert(label):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
                    "-subj", "/CN=presence-test", "-keyout", label + ".key", "-out", label + ".pem"],
                   check=True, capture_output=True)


def main():
    pin = "023456\n"
    password = "passphrase-only-for-test\n"
    admin = "aegis-admin"
    client = "aegis-client"
    for root in ("admin", "alien"):
        run(admin, "init", root + ".vault", secret=password * 2)
        run(admin, "export-public", root + ".vault", root + ".pub", secret=password)
    run(client, "init", "p", "req", "admin.pub", "alice", secret=pin * 2)
    run(admin, "issue", "admin.vault", "req", "cert", secret=password)
    run(admin, "presence-permit", "admin.vault", "cert", "permit", secret=password)
    run(client, "activate", "p", "cert", secret=pin)

    def pair(name):
        run(client, "mirror-init", name, "offer", name, "desktop", secret=pin * 2)
        run(client, "mirror-accept", "p", "offer", "response", secret=pin)
        run(client, "mirror-complete", name, "response", secret=pin)

    pair("m1")
    setup_cert("service")
    setup_cert("wrong")
    Path("registry").mkdir(mode=0o700)

    def exchange(profile, *, root="admin.pub", trust="service.pem", success=True):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(10)

            def serve():
                conn, _ = listener.accept()
                with conn:
                    return subprocess.run([BIN / "aegis-presenced", "service.pem", "service.key",
                                           root, "registry"], stdin=conn, capture_output=True, timeout=14)

            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                work = pool.submit(serve)
                run("aegis-presence-agent", "once", profile, "127.0.0.1", listener.getsockname()[1],
                    trust, "admin.pub", "permit", secret=pin, success=success)
                result = work.result(timeout=15)
                if (result.returncode == 0) != success:
                    raise AssertionError(result.stderr)

    def rows():
        return run("aegis-roster", "service.pem", "registry").splitlines()

    exchange("p", root="alien.pub", success=False)
    exchange("p", trust="wrong.pem", success=False)
    exchange("m1", success=False)
    assert rows() == []
    exchange("p")
    exchange("m1")
    first = rows()
    assert len(first) == 2 and all(r.endswith(" online") for r in first)
    assert sum(" mirror " in r for r in first) == 1
    run("aegis-observer","init","observer.vault","observer.pub",secret=password*2)
    grant=run(admin,"grant-observer","admin.vault","observer.pub","grant",secret=password).split()[-1]
    grants=Path("registry/observers"); grants.mkdir(mode=0o700)
    Path("cache").mkdir(mode=0o700)
    def observe(allowed):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0)); listener.listen(); listener.settimeout(8)
            def serve():
                conn,_=listener.accept()
                with conn:
                    return subprocess.run([BIN/"aegis-presenced","service.pem","service.key","admin.pub","registry"],
                                          stdin=conn,capture_output=True,timeout=12).returncode
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                work=pool.submit(serve)
                run("aegis-observer","once","observer.vault","127.0.0.1",listener.getsockname()[1],
                    "service.pem","cache",secret=password,success=allowed)
                assert (work.result()==0)==allowed
    observe(False)
    Path("grant").rename(grants/grant)
    observe(True)
    assert len(run("aegis-roster","service.pem","cache").splitlines())==2
    (grants/grant).rename("grant")
    observe(False)
    if (BIN / "aegis-admin-gui").is_file():
        with subprocess.Popen([BIN / "aegis-admin-gui", "service.pem", "registry"],
                              env=dict(os.environ, QT_QPA_PLATFORM="offscreen")) as gui:
            time.sleep(0.7)
            assert gui.poll() is None, "native admin GUI did not open"
            gui.terminate()
    pair("m2")
    exchange("p")
    assert len(rows()) == 1
    exchange("m1", success=False)
    exchange("m2")
    assert len(rows()) == 2
    run("aegis-roster", "wrong.pem", "registry", success=False)
    row_file = next(Path("registry").glob("*.primary.seen"))
    assert row_file.stat().st_mode & 0o777 == 0o600
    data = bytearray(row_file.read_bytes())
    data[-1] ^= 1
    row_file.write_bytes(data)
    run("aegis-roster", "service.pem", "registry", success=False)
    print("primary + mirror TLS presence; foreign root, service pin, superseded mirror and receipt integrity verified")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        main()
