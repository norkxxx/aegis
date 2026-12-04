"""Background management transport and vault binding with a test-only Keystore substitute."""
import os
from pathlib import Path
import tempfile
import subprocess
from presence_e2e import run, setup_cert
from block_e2e import ADMIN, CLIENT, OP, PASS, PIN, grant, network, presence, sign, submit

DRIVER="aegis-mobile-test"

def main():
    Path("registry").mkdir(mode=0o700)
    Path("registry/operators").mkdir()
    setup_cert("service")
    run(ADMIN,"init","admin",secret=2*PASS)
    run(ADMIN,"export-public","admin","admin.pub",secret=PASS)
    run(CLIENT,"init","p","request","admin.pub","alice",secret=2*PIN)
    run(ADMIN,"issue","admin","request","cert",secret=PASS)
    run(ADMIN,"presence-permit","admin","cert","permit",secret=PASS)
    run(CLIENT,"activate","p","cert",secret=PIN)
    run(CLIENT,"mirror-init","m","offer","Android","phone",secret=2*PIN)
    run(CLIENT,"mirror-accept","p","offer","answer",secret=PIN)
    run(CLIENT,"mirror-complete","m","answer",secret=PIN)
    run(ADMIN,"android-route","admin","cert","127.0.0.1","7443","service.pem","route",secret=PASS)
    for profile in ("p","m","other"):
        subprocess.run(["openssl","genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256",
                        "-out",profile+".pem"],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",profile+".pem","-pubout","-outform","DER",
                        "-out",profile+".der"],check=True,capture_output=True)
    bad=bytearray(Path("route").read_bytes());bad[-1]^=1;Path("bad.route").write_bytes(bad)
    run(DRIVER,"setup","m","m.der","bad.route","admin.pub",secret=PIN,success=False)
    for profile in ("p","m"):
        run(DRIVER,"setup",profile,profile+".der","route","admin.pub",secret=PIN)
        assert "active" in run(CLIENT,"status",profile,secret=PIN)
    def job(mode,profile,key=None,success=True):
        network(lambda port:run(DRIVER,mode,profile,key or (profile+".pem"),"service.pem",port,
                                success=success),(success,))
    # A primary polls without management authority to update mirror membership.
    job("expect-allow","p")
    job("expect-allow","m",success=False)
    presence("p")
    job("expect-allow","p")
    job("expect-allow","m")
    job("expect-allow","m","other.pem",False)
    job("stale","m",success=False)
    run(OP,"init","op","op.pub",secret=2*PASS)
    grant("operator.grant")
    seen=next(Path("registry").glob("*.mirror.seen"))
    sign("operator.grant",seen,"mobile.command")
    assert "queued" in submit("mobile.command")
    before=Path("m").read_bytes()
    job("expect-block","m")
    run(CLIENT,"status","m",secret=PIN,success=False)
    assert Path("m").read_bytes().endswith(before)
    assert "offered" in submit("mobile.command")
    job("ack","m")
    assert "applied" in submit("mobile.command")
    journal=Path("mobile.command.audit").read_bytes()
    job("ack","m")
    restored=Path("restored")
    restored.write_bytes(before)
    job("expect-block","restored","m.pem")
    job("ack","restored","m.pem")  # ECDSA can sign the same receipt with different bytes.
    assert "applied" in submit("mobile.command")
    assert Path("mobile.command.audit").read_bytes()==journal
    job("expect-allow","p")
    print("Management-only P-256 key, signed route, stale challenge, role isolation, offline lock and ACK verified")

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        main()
