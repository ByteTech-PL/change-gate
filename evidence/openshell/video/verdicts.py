import json,sys
from pathlib import Path
raw=sys.stdin.buffer.read();line,=[l for l in raw.splitlines() if l.startswith(b"CG_RECEIPT ")]
Path.home().joinpath("raw-%d.txt"%len(list(Path.home().glob("raw-*")))).write_bytes(line+b"\n")
d=json.loads(line[11:])
for x in d["result"]["results"]:print(f'{x["case"]:<12} {x["receipt"]["verdict"]:<12} {" ".join(x["receipt"]["rules"])}')
print("report sha256",d["reportSHA"][:16])
