"""Loopback HTTP and real SMTP sessions. Capture delivery locally and reply with a real issued certificate."""
import email.policy
import shutil
import json
import hashlib
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import smtplib
import socketserver
import subprocess
import sys
import tempfile
import threading
from email.message import EmailMessage
from email.parser import BytesParser
from wsgiref.simple_server import make_server

BIN=Path(sys.argv[1]).resolve()
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"mail"))
import gateway
import dns_backend

class SMTP(socketserver.StreamRequestHandler):
    def handle(self):
        def line(s): self.wfile.write(s+b"\r\n")
        line(b"220 loopback"); recipient=""
        while raw:=self.rfile.readline(2048):
            cmd=raw.strip()
            if cmd.upper().startswith(b"RCPT TO:"): recipient=cmd.split(b"<")[1].split(b">")[0].decode()
            if cmd.upper()==b"QUIT": line(b"221 bye"); return
            if cmd.upper()!=b"DATA": line(b"250 OK"); continue
            line(b"354 end with dot"); message=bytearray()
            while True:
                data=self.rfile.readline(4096)
                if data==b".\r\n": break
                if not data or len(message)>262144: return
                message.extend(data[1:] if data.startswith(b"..") else data)
            if recipient==gateway.ADMIN:
                self.server.messages.append(BytesParser(policy=email.policy.default).parsebytes(message))
            else:
                try: gateway.receive(recipient,bytes(message))
                except ValueError: line(b"550 invalid receipt"); continue
            line(b"250 queued")

def cmd(tool,*args,body=b""):
    return subprocess.run([BIN/tool,*args],input=body,capture_output=True,check=True,timeout=10).stdout

def test():
    pin=b"122456\n"; pw=b"local-test-issuer-password\n"
    cmd("aegis-admin","init","admin",body=pw*2)
    cmd("aegis-admin","export-public","admin","admin.pub",body=pw)
    os.environ.update(AEGIS_REG_DB=str(Path("jobs.db").resolve()),AEGIS_ZONE="aega",AEGIS_MAIL_IP="127.0.0.1",
                      AEGIS_CHECKER=str(BIN/"aegis-registration-check"),AEGIS_ADMIN_PUB=str(Path("admin.pub").resolve()))
    # Build a test-only verifier with a disposable signer. The production library
    # is exercised separately below and must reject this test trust announcement.
    src=Path(__file__).resolve().parents[1]/"pgp"
    def go(*args):
        return subprocess.run(["go",*args],cwd=src,check=True,capture_output=True,timeout=120).stdout
    fixture=Path.cwd()
    gateway.SIGNER=go("run","-buildvcs=false","./testdata/keys.go",str(fixture)).decode()
    overlay=fixture/"overlay.json"
    overlay.write_text(json.dumps({"Replace":{str(src/"request-signer.asc"):str(fixture/"test.pub")}}))
    lib=fixture/"libaegispgp.so"
    go("build","-buildvcs=false","-overlay",str(overlay),"-buildmode=c-shared","-ldflags",
       "-s -w -extldflags=-Wl,-soname,libaegispgp.so","-o",str(lib),".")
    os.environ.update(AEGIS_SIGNER_FILE=str(fixture/"test.sec"),AEGIS_SIGNER_BIN=str(BIN/"aegis-mail-signer"))
    def driver(op,profile,arg="-",password=pin,expect=True,prod=False):
        env=os.environ.copy()
        if not prod: env["LD_LIBRARY_PATH"]=str(fixture)+":"+env.get("LD_LIBRARY_PATH","")
        proc=subprocess.run([BIN/"aegis-enrollment-driver",op,profile,arg],input=password,env=env,capture_output=True,timeout=15)
        assert (proc.returncode==0)==expect,(op,proc.returncode,proc.stderr)
        return proc.stdout
    with socketserver.ThreadingTCPServer(("127.0.0.1",0),SMTP) as smtp, make_server("127.0.0.1",0,gateway.app,
                    handler_class=gateway.NoAccessLog) as http:
        smtp.messages=[]; os.environ["AEGIS_SMTP_PORT"]=str(smtp.server_address[1])
        for server in (smtp,http): threading.Thread(target=server.serve_forever,daemon=True).start()
        def post(path,data):
            c=HTTPConnection(*http.server_address,timeout=12)
            c.request("POST",path,data); r=c.getresponse(); result=(r.status,r.read()); c.close(); return result
        previous=None
        for i in range(2):
            op,payload=driver("prepare","profile","Алиса").split(b"\n",1)
            assert op==b"/register" and b"@" not in payload
            assert post("/register",payload[1:])[0]==400
            code,root=post("/register",payload)
            assert code==202 and root.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"),(code,root)
            assert post("/register",payload)==(202,root) and len(smtp.messages)==i+1
            Path("root.asc").write_bytes(root)
            driver("accept","profile","root.asc",expect=False,prod=True)
            driver("accept","profile","root.asc")
            mail=smtp.messages[-1]
            assert mail["Subject"]=="REG_NEW" and str(mail["To"])==gateway.ADMIN and mail.get_content_type()=="multipart/signed"
            content,sig=list(mail.iter_parts())
            Path("mail.mime").write_bytes(content.as_bytes(policy=email.policy.SMTP))
            Path("mail.sig").write_bytes(sig.get_payload(decode=True))
            gpgdir=fixture/"gpg";gpgdir.mkdir(mode=0o700,exist_ok=True)
            gpg=["gpg","--homedir",str(gpgdir),"--no-autostart","--batch"]
            subprocess.run(gpg+["--import","test.pub"],capture_output=True)
            subprocess.run(gpg+["--verify","mail.sig","mail.mime"],check=True,capture_output=True)
            replyto=mail["Reply-To"].addresses
            assert len(replyto)==1 and mail["From"].addresses[0].addr_spec==replyto[0].addr_spec
            route=replyto[0].domain;address=replyto[0].addr_spec
            assert route!=previous and dns_backend.answer(route,"MX")==[("MX","10 mail.aega")]
            req=next(content.iter_attachments());assert req.get_filename()=="REG_NEW.txt"
            Path("req.txt").write_bytes(req.get_payload(decode=True))
            certname=f"activation-{i}.asc"
            cmd("aegis-admin","issue-mail","admin","req.txt",certname,body=pw)
            cert=Path(certname).read_bytes()
            assert cert.startswith(b"-----BEGIN PGP MESSAGE-----") and b"ACTIVATION CERTIFICATE" not in cert
            packets=subprocess.run(gpg+["--list-packets",certname],capture_output=True).stdout
            assert packets.count(b":pubkey enc packet:")==2 and b"54FE77AD12A638A8" in packets
            _,poll=driver("plan","profile").split(b"\n",1)
            assert post("/pickup",poll)==(202,b"pending\n") and post("/received",poll)[0]==400
            def reply(data):
                msg=EmailMessage();msg["From"]=gateway.ADMIN;msg["To"]=address;msg.set_content("Activation")
                msg.add_attachment(data,maintype="application",subtype="octet-stream",filename=certname)
                return msg
            damaged=cert.replace(b"Comment: Aegis-V1 ",b"Comment: Aegis-V1 X",1)
            for bad in [damaged,b"-----BEGIN AEGIS ACTIVATION CERTIFICATE-----\ninvalid"]:
                try:gateway.receive(address,reply(bad).as_bytes());raise AssertionError("bad envelope accepted")
                except ValueError:pass
            with smtplib.SMTP(*smtp.server_address,timeout=5) as client:client.send_message(reply(cert))
            assert post("/pickup",poll)==(200,cert) and post("/received",poll)[0]==400
            driver("accept","profile",certname)
            assert driver("state","profile")==b"ready" and not driver("plan","profile")
            driver("activate","profile",password=b"000000\n",expect=False)
            assert driver("state","profile")==b"ready"
            driver("activate","profile")
            ackop,ticket=driver("plan","profile").split(b"\n",1)
            assert ackop==b"/received" and ticket!=poll
            assert post("/received",ticket)==(200,b"closed\n") and post("/received",ticket)==(200,b"closed\n")
            Path("closed").write_bytes(b"closed\n");driver("accept","profile","closed")
            assert driver("state","profile")==b"active" and not driver("plan","profile")
            driver("activate","profile",prod=True)
            assert not dns_backend.answer(route,"MX") and post("/register",payload)[0]==400
            driver("prepare","different","Другой");driver("pin","different","admin.pub")
            driver("import","different",certname,expect=False,prod=True)
            previous=route
        smtp.shutdown();http.shutdown()
    print("Two real SMTP/HTTP cycles; PGP/MIME independently verified; production recovery recipient and device decryption; wrong PIN/device, restart, ACK retry and MX shutdown.")

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d);test()
