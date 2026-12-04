"""Exercise process restarts, duplicate requests and dropped ACKs using real TLS workers."""
import concurrent.futures
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

from presence_e2e import BIN, run, setup_cert

PIN = "023456\n"
PASS = "temporary-operator-password\n"
ADMIN = "aegis-admin"
CLIENT = "aegis-client"
OP = "aegis-operator"
AGENT = "aegis-presence-agent"


def network(action, sessions):
    # Each accept starts a fresh service process. None of the state lives in Python.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(12)
        port = listener.getsockname()[1]

        def serve():
            for expected in sessions:
                conn, _ = listener.accept()
                with conn:
                    if expected == "drop":
                        continue
                    result = subprocess.run([BIN / "aegis-presenced", "service.pem", "service.key",
                                             "admin.pub", "registry"], stdin=conn, capture_output=True, timeout=14)
                    assert (result.returncode == 0) == expected, result.stderr

        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            future = pool.submit(serve)
            result = action(port)
            future.result(timeout=15)
            return result


def presence(profile, sessions=(True,), good=True):
    return network(lambda port: run(AGENT, "once", profile, "127.0.0.1", port, "service.pem",
                                    "admin.pub", "permit", secret=PIN, success=good), sessions)


def submit(command, good=True):
    return network(lambda port: run(OP, "submit", command, "127.0.0.1", port, "service.pem",
                                    "admin.pub", success=good), (good,))


def grant(name):
    filename = run(ADMIN, "grant-block", "admin", "op.pub", name, secret=PASS).split()[-1]
    shutil.copyfile(name, Path("registry/operators") / filename)


def sign(grant_file, seen, dest, credential="op", good=True):
    run(OP, "sign", credential, grant_file, "service.pem", seen, "admin.pub", dest,
        secret=PASS, success=good)


def main():
    Path("registry").mkdir(mode=0o700)
    Path("registry/operators").mkdir()
    setup_cert("service")
    setup_cert("wrong")
    run(ADMIN, "init", "admin", secret=2 * PASS)
    run(ADMIN, "export-public", "admin", "admin.pub", secret=PASS)
    run(CLIENT, "init", "p", "req", "admin.pub", "alice", secret=2 * PIN)
    run(ADMIN, "issue", "admin", "req", "cert", secret=PASS)
    run(ADMIN, "presence-permit", "admin", "cert", "permit", secret=PASS)
    run(CLIENT, "activate", "p", "cert", secret=PIN)
    run(CLIENT, "mirror-init", "m", "offer", "mirror", "desktop", secret=2 * PIN)
    run(CLIENT, "mirror-accept", "p", "offer", "answer", secret=PIN)
    run(CLIENT, "mirror-complete", "m", "answer", secret=PIN)
    presence("p")
    presence("m")
    mirror = next(Path("registry").glob("*.mirror.seen"))
    primary = next(Path("registry").glob("*.primary.seen"))
    run(OP, "init", "op", "op.pub", secret=2 * PASS)
    run("aegis-observer", "init", "observer", "observer.pub", secret=2 * PASS)
    grant("old.grant")
    sign("old.grant", mirror, "forbidden", credential="observer", good=False)
    sign("old.grant", mirror, "old.command")
    assert "queued" in submit("old.command")
    initial = next(Path("registry/blocks").glob("*.audit")).read_bytes()
    assert "queued" in submit("old.command")
    assert next(Path("registry/blocks").glob("*.audit")).read_bytes() == initial
    run("aegis-presenced", "retire", "admin.pub", "registry", "old.grant")
    presence("m")
    assert "active-mirror" in run(CLIENT, "status", "m", secret=PIN)
    assert "cancelled" in submit("old.command")
    sign("old.grant", primary, "retired.command")
    submit("retired.command", good=False)
    grant("current.grant")
    sign("current.grant", mirror, "new.command")
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        assert all("queued" in result for result in pool.map(submit, ["new.command"] * 2))
    assert "cancelled" in submit("old.command")
    # Keep a sample of the original ciphertext to verify block preserves profile content.
    before = Path("m").read_bytes()
    presence("m", (True, "drop"), good=False)
    assert Path("m").read_bytes().endswith(before)
    assert "offered" in submit("new.command")
    offered = Path("new.command.audit").read_bytes()
    run(CLIENT, "status", "m", secret=PIN, success=False)
    run("aegis-presenced", "retire", "admin.pub", "registry", "current.grant")
    presence("m")  # Recovery uploads the durable ACK, even after operator retirement.
    assert "applied" in submit("new.command")
    journal = Path("new.command.audit")
    applied = journal.read_bytes()
    assert "applied events=3" in run(OP, "audit", journal, "service.pem", "admin.pub")
    presence("m")
    assert "applied" in submit("new.command") and journal.read_bytes() == applied
    # A legitimate earlier service signature must not roll back an operator checkpoint.
    current_state = next(Path("registry/blocks").glob("*.audit"))
    current_state.write_bytes(offered)
    network(lambda port: run(OP,"submit","new.command","127.0.0.1",port,"service.pem","admin.pub",
                             success=False),(True,))
    assert journal.read_bytes() == applied
    current_state.write_bytes(applied)
    run(OP, "audit", journal, "wrong.pem", "admin.pub", success=False)
    corrupted = bytearray(applied)
    corrupted[-1] ^= 1
    Path("broken.audit").write_bytes(corrupted)
    run(OP, "audit", "broken.audit", "service.pem", "admin.pub", success=False)
    Path("restored").write_bytes(before)
    presence("restored", (True, True))
    run(CLIENT, "status", "restored", secret=PIN, success=False)
    presence("p")
    assert "active" in run(CLIENT, "status", "p", secret=PIN)
    # A decision on the primary also applies to an older offline copy on reconnect.
    grant("last.grant")
    sign("last.grant", primary, "primary.command")
    assert "queued" in submit("primary.command")
    presence("p", (True, True))
    assert "applied" in submit("primary.command")
    run(CLIENT, "status", "p", secret=PIN, success=False)
    print("Offline target; distinct grants; retirement before delivery; duplicates; lost ACK; "
          "role isolation; retained ciphertext; signed journal and reconnect verified")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        main()
