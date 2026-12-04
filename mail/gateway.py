#!/usr/bin/env python3
"""Aegis registration gateway. Postfix owns SMTP; C++ verifies every signed object."""
import email.policy
from pathlib import Path
from functools import lru_cache
import hashlib
import os
import re
import secrets
import smtplib
import sqlite3
import subprocess
import sys
import time
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate
from wsgiref.simple_server import make_server, WSGIRequestHandler

ADMIN = "nork.norky@proton.me"
TTL = 8 * 86400
SIGNER = "D89CF9AC3BF2A967E25941698C578257601561B2"


def db():
    conn = sqlite3.connect(os.environ["AEGIS_REG_DB"], timeout=4)
    if conn.execute("PRAGMA user_version").fetchone()[0]==2:
        return conn
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("CREATE TABLE IF NOT EXISTS jobs(route TEXT PRIMARY KEY, keytag TEXT NOT NULL, device TEXT NOT NULL,"
                 "ticket TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, cert BLOB)")
    if "poll" not in {row[1] for row in conn.execute("PRAGMA table_info(jobs)")} :
        conn.execute("ALTER TABLE jobs ADD COLUMN poll TEXT")
    if "sent" not in {row[1] for row in conn.execute("PRAGMA table_info(jobs)")} :
        conn.execute("ALTER TABLE jobs ADD COLUMN sent INTEGER NOT NULL DEFAULT 1")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS jobs_by_poll ON jobs(poll)")
    conn.execute("CREATE TABLE IF NOT EXISTS completed(ticket TEXT PRIMARY KEY, finished INTEGER NOT NULL)")
    conn.execute("DELETE FROM completed WHERE finished < ?",(int(time.time())-TTL,))
    conn.execute("PRAGMA user_version=2")
    conn.commit()
    return conn


def check(command, raw):
    checker = os.environ.get("AEGIS_CHECKER", "/opt/aegis/bin/aegis-registration-check")
    args = [checker, command]
    if command in ("certificate","envelope"):
        args.append(os.environ["AEGIS_ADMIN_PUB"])
    p = subprocess.run(args, input=raw, capture_output=True, timeout=4)
    if p.returncode or not re.fullmatch(rb"[0-9a-f]{40} [0-9A-Z]{12}\n", p.stdout):
        raise ValueError("invalid signature or identity")
    return p.stdout.decode("ascii").split()


def sign(data, mode):
    args = [os.environ.get("AEGIS_SIGNER_BIN","/opt/aegis/bin/aegis-mail-signer"),mode,SIGNER,
            os.environ.get("AEGIS_SIGNER_FILE","/run/aegis/registration-signing.asc")]
    return subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=8,check=True).stdout


@lru_cache(maxsize=1)
def signed_root(root):
    return sign(b"AEGIS REGISTRATION ROOT V1\n"+root, "--clearsign")


def sign_mail(msg):
    # Sign exactly the MIME entity bytes that the SMTP generator will transmit.
    inner = EmailMessage(policy=email.policy.SMTP)
    for name in ("MIME-Version","Content-Type"):
        if name in msg:
            inner[name]=msg[name]
            del msg[name]
    inner.set_payload(msg.get_payload())
    signed=inner.as_bytes(policy=email.policy.SMTP)
    signature=sign(signed,"--detach-sign")
    part=EmailMessage(policy=email.policy.SMTP)
    part.set_content(signature,maintype="application",subtype="pgp-signature",cte="7bit")
    part.add_header("Content-Disposition","attachment",filename="signature.asc")
    msg.set_type("multipart/signed")
    msg.set_param("protocol","application/pgp-signature")
    msg.set_param("micalg","pgp-sha256")
    msg.set_payload([inner,part])


def submit(raw):
    keytag, device = check("mail-request", raw)
    poll, ticket, _, attachment = raw.decode("ascii").split("\n", 3)
    anchor=signed_root(Path(os.environ["AEGIS_ADMIN_PUB"]).read_bytes())
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute("SELECT keytag,poll,route,sent FROM jobs WHERE ticket=?", (ticket,)).fetchone()
        if existing and (existing[0]!=keytag or existing[1] not in (None,poll)):
            raise ValueError("ticket conflict")
        if existing and existing[1] is not None:
            if existing[3]: return anchor
            route=existing[2]
        else:
            if existing:
                c.execute("DELETE FROM jobs WHERE ticket=?", (ticket,))
            if c.execute("SELECT 1 FROM completed WHERE ticket=?",(ticket,)).fetchone():
                raise ValueError("delivery closed")
            now=int(time.time())
            c.execute("DELETE FROM completed WHERE finished < ?",(now-TTL,))
            recent=c.execute("SELECT (SELECT count(*) FROM jobs WHERE created>?) + "
                             "(SELECT count(*) FROM completed WHERE finished>?)",(now-3600,now-3600)).fetchone()[0]
            if recent>=60 or c.execute("SELECT count(*) FROM jobs").fetchone()[0]>=4096:
                raise RuntimeError("registration limit")
            route=secrets.token_hex(20)
            c.execute("INSERT INTO jobs(route,keytag,device,ticket,created,poll,sent) VALUES (?,?,?,?,?,?,0)",
                      (route,keytag,device,ticket,now,poll))
    domain = route + "." + os.environ.get("AEGIS_ZONE","aega")
    address="cert@"+domain
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = "AEGIS <" + address + ">"
    msg["To"] = ADMIN
    msg["Reply-To"] = address
    msg["Subject"] = "REG_NEW"
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = "<reg-new@" + domain + ">"
    msg.set_content(f"Device: {device}\nReply to: {address}\n")
    msg.add_attachment(attachment.encode("ascii"), maintype="text", subtype="plain", filename="REG_NEW.txt")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        row=c.execute("SELECT sent FROM jobs WHERE ticket=?",(ticket,)).fetchone()
        if not row: raise ValueError("delivery closed")
        if row[0]: return anchor
        # An ambiguous SMTP retry retains the address and Message-ID.
        sign_mail(msg)
        with smtplib.SMTP("127.0.0.1",int(os.environ.get("AEGIS_SMTP_PORT","25")),timeout=6) as smtp:
            smtp.send_message(msg,from_addr=address,to_addrs=[ADMIN])
        c.execute("UPDATE jobs SET sent=1 WHERE ticket=?",(ticket,))
    return anchor


def receive(recipient, data):
    m = re.fullmatch(r"cert@([0-9a-f]{40})\."+re.escape(os.environ.get("AEGIS_ZONE","aega")), recipient)
    if not m or len(data)>262144:
        raise ValueError("unexpected recipient or size")
    with db() as c:
        job=c.execute("SELECT poll FROM jobs WHERE route=?",(m[1],)).fetchone()
    if not job: raise ValueError("closed route")
    legacy=job[0] is None
    marker=b"-----BEGIN AEGIS ACTIVATION CERTIFICATE-----" if legacy else b"-----BEGIN PGP MESSAGE-----"
    obj = BytesParser(policy=email.policy.default).parsebytes(data)
    parts = [p for p in obj.walk() if not p.is_multipart()]
    if len(parts)>24:
        raise ValueError("too many parts")
    candidates = []
    for p in parts:
        raw = (p.get_payload(decode=True) or b"").replace(b"\r\n", b"\n").strip()
        if raw.startswith(marker) and len(raw)<=8192:
            candidates.append(raw+b"\n")
    if len(candidates)!=1:
        raise ValueError("one certificate attachment required")
    cert = candidates[0]
    keytag, device = check("certificate" if legacy else "envelope",cert)
    with db() as c:
        result = c.execute("UPDATE jobs SET cert=? WHERE route=? AND keytag=? AND device=? AND (cert IS NULL OR cert=?)",
                           (cert,m[1],keytag,device,cert))
        if result.rowcount!=1:
            raise ValueError("registration closed or conflicting certificate")


def app(env, start):
    status, result = "400 Bad Request", b"invalid\n"
    try:
        if env["REQUEST_METHOD"] != "POST" or env.get("QUERY_STRING"):
            raise ValueError("POST only")
        length = int(env.get("CONTENT_LENGTH") or "0")
        if not 0 < length <= 8192:
            raise ValueError("size")
        raw = env["wsgi.input"].read(length)
        if len(raw)!=length:
            raise ValueError("truncated")
        if env["PATH_INFO"] == "/register":
            result = submit(raw)
            status = "202 Accepted"
        elif env["PATH_INFO"] == "/pickup" and re.fullmatch(rb"[0-9a-f]{64}",raw):
            with db() as c:
                token_hash=hashlib.sha256(raw).hexdigest()
                row = c.execute("SELECT cert FROM jobs WHERE poll=? OR (poll IS NULL AND ticket=?)",(token_hash,token_hash)).fetchone()
                closed=c.execute("SELECT 1 FROM completed WHERE ticket=?",(token_hash,)).fetchone()
            if closed: status,result="200 OK",b"closed\n"
            else: status, result = ("200 OK",row[0]) if row and row[0] else ("202 Accepted",b"pending\n")
        elif env["PATH_INFO"] == "/received" and re.fullmatch(rb"[0-9a-f]{64}",raw):
            ticket=hashlib.sha256(raw).hexdigest()
            with db() as c:
                c.execute("BEGIN IMMEDIATE")
                if c.execute("DELETE FROM jobs WHERE ticket=? AND cert IS NOT NULL",(ticket,)).rowcount:
                    c.execute("INSERT OR IGNORE INTO completed VALUES (?,?)",(ticket,int(time.time())))
                if not c.execute("SELECT 1 FROM completed WHERE ticket=?",(ticket,)).fetchone():
                    raise ValueError("not issued")
            status,result="200 OK",b"closed\n"
    except ValueError:
        pass
    except (OSError, sqlite3.Error, smtplib.SMTPException, RuntimeError, subprocess.SubprocessError):
        status, result = "503 Service Unavailable", b"try later\n"
    start(status,[("Content-Type","text/plain"),("Cache-Control","no-store"),("Content-Length",str(len(result)))])
    return [result]


class NoAccessLog(WSGIRequestHandler):
    def log_message(self, *args):
        pass


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["serve"]:
        with make_server("127.0.0.1",8027,app,handler_class=NoAccessLog) as http:
            http.serve_forever()
    elif len(sys.argv)==3 and sys.argv[1]=="receive":
        try:
            receive(sys.argv[2],sys.stdin.buffer.read(262145))
        except ValueError:
            sys.exit(65)
        except (OSError, sqlite3.Error, subprocess.SubprocessError):
            sys.exit(75)
    else:
        sys.exit(2)
