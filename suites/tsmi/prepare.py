"""Prepare fresh Linux x86_64 CPython 3.12 venvs from the exact official wheel lock."""
import argparse
import hashlib
import os
import platform
import subprocess
import sys
import urllib.request
from pathlib import Path
from runtime import lock, need, ARMS

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path,help="new directory")
    p.add_argument("--wheelhouse",type=Path,help="optional offline directory containing the exact locked wheels")
    a=p.parse_args()
    need(sys.version_info[:2]==(3,12) and platform.system()=="Linux" and platform.machine()=="x86_64",
         "recorded wheel lock targets Linux x86_64 / CPython 3.12")
    out=a.output.resolve()
    out.mkdir(parents=True)
    wh=out/"wheels";wh.mkdir()
    arcs=lock()["archives"]
    for r in arcs:
        if a.wheelhouse:
            raw=(a.wheelhouse/r["file"]).read_bytes()
        else:
            need(r["url"].startswith("https://files.pythonhosted.org/"),"non-official archive URL")
            with urllib.request.urlopen(r["url"],timeout=90) as f:raw=f.read()
        need(hashlib.sha256(raw).hexdigest()==r["sha256"],"wheel SHA mismatch: "+r["name"])
        (wh/r["file"]).write_bytes(raw)
    pin=next(r for r in arcs if r["role"]=="installer")
    env={k:v for k,v in os.environ.items() if not k.startswith("PYTHON") and not k.startswith("PIP_")}
    env.update(PYTHONPATH=str(wh/pin["file"]),PIP_CONFIG_FILE=os.devnull,PIP_DISABLE_PIP_VERSION_CHECK="1",PIP_NO_CACHE_DIR="1")
    for arm in ARMS:
        v=out/arm
        subprocess.run([sys.executable,"-m","venv","--without-pip",str(v)],check=True)
        exe=v/"bin/python"
        args=[str(wh/r["file"]) for r in arcs if r["role"]==arm]
        subprocess.run([str(exe),"-s","-m","pip","install","--no-index","--no-deps",*args],env=env,cwd=out,check=True)
        subprocess.run([str(exe),"-s","-m","pip","check"],env=env,cwd=out,check=True)
    print("Prepared both exact wheel environments. Use bin/python in each runtime directory.")

if __name__=="__main__":main()
