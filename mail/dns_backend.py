#!/usr/bin/env python3
"""PowerDNS pipe backend ABI 1. Only live registration rows have an MX."""
import ipaddress
import os
import re
import sqlite3
import sys
import time
import urllib.parse

def answer(name, qtype):
    zone=os.environ.get("AEGIS_ZONE","aega").lower()
    name=name.lower().rstrip(".")
    host="mail."+zone
    address=str(ipaddress.IPv4Address(os.environ["AEGIS_MAIL_IP"]))
    data=[]
    if name==zone:
        data=[("SOA",f"ns.{zone} hostmaster.{zone} 1 60 30 3600 5"),("NS","ns."+zone)]
    elif name in (host,"ns."+zone,"register."+zone):
        data=[("A",address)]
    elif re.fullmatch(r"[a-f0-9]{40}\."+re.escape(zone),name):
        uri="file:"+urllib.parse.quote(os.environ["AEGIS_REG_DB"])+"?mode=ro"
        with sqlite3.connect(uri,uri=True) as db:
            row=db.execute("SELECT 1 FROM jobs WHERE route=?", (name.split(".")[0],)).fetchone()
        if row: data=[("MX","10 "+host)]
    return [(kind,value) for kind,value in data if qtype in ("ANY",kind)]

if __name__=="__main__":
    if sys.stdin.readline().rstrip()!="HELO\t1": sys.exit(1)
    print("OK\tAegis private zone",flush=True)
    for line in sys.stdin:
        fields=line.rstrip("\r\n").split("\t")
        try:
            if fields[0]=="Q" and len(fields)>=5 and fields[2]=="IN":
                for kind,value in answer(fields[1],fields[3]):
                    print("\t".join(["DATA",fields[1],"IN",kind,"5",fields[4],value]))
            print("END",flush=True)
        except (OSError,ValueError,sqlite3.Error):
            print("FAIL",flush=True)
