from pathlib import Path
import argparse
import os, secrets, socket, subprocess, sys
from urllib.parse import quote
parser=argparse.ArgumentParser()
parser.add_argument("--ingestion",action="store_true")
args=parser.parse_args()
project=Path(__file__).resolve().parents[1]
root=Path("D:/IST-Lab/postgres-lab")
root.mkdir(parents=True,exist_ok=True)
base=Path("D:/postgresql/bin")
run=root/("pg-"+secrets.token_hex(5));run.mkdir()
pw=run/"password";password=secrets.token_urlsafe(32);pw.write_text(password,encoding="utf-8")
with socket.socket() as sock:
 sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
def execute(args):
 with (run/"setup.log").open("ab") as output:
  p=subprocess.run([str(x) for x in args],stdout=output,stderr=output,timeout=90)
 if p.returncode:
  raise RuntimeError("PostgreSQL test setup failed; see local setup log")
 return p
started=False
try:
 execute([base/"initdb.exe","-D",run/"data","-U","aegis_test","-A","scram-sha-256","--pwfile",pw,"--encoding=UTF8","--locale=C"])
 pw.unlink()
 execute([base/"pg_ctl.exe","-D",run/"data","-l",run/"server.log","-o",f"-h 127.0.0.1 -p {port}","-w","start"]);started=True
 env={**os.environ,"PYTHONPATH":str(project/"src"),("IST_VERIFY_KAFKA_INGESTION" if args.ingestion else "IST_VERIFY_KAFKA_OUTBOX"):"1",
      "IST_OUTBOX_POSTGRES_DSN":f"postgresql://aegis_test:{quote(password)}@127.0.0.1:{port}/postgres"}
 with (run/("ingestion.log" if args.ingestion else "outbox.log")).open("wb") as log:
  result=subprocess.run([sys.executable,str(project/"scripts/local_kafka_rf3_tls.py")],
                        cwd=project,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=170)
 print(run)
 result.check_returncode()
finally:
 if pw.exists():pw.unlink()
 if started:execute([base/"pg_ctl.exe","-D",run/"data","-m","fast","-w","stop"])
