"""Fixed entry point inside a disposable OpenShell sandbox."""
import base64
import sys
from pathlib import Path
from capture_contract import assess, pack, read, digest, check
from worker import probe

raw = base64.b64decode(sys.argv[1], validate=True)
batch = read(raw)
check(raw == pack(batch))
result = assess(batch)
report = Path("/reports/result.json")
report.write_bytes(pack(result))
receipt = dict(result=read(report.read_bytes()), reportSHA=digest(report.read_bytes()),
               probe=probe(Path("/canary/state")))
print("CG_RECEIPT " + pack(receipt).decode("ascii"))
