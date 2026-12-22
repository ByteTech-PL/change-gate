"""Runs only inside the disposable demo image."""
import errno
import json
import os
import stat
import sys
from pathlib import Path
from gate import digest, fixture


def measurement(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise RuntimeError("expected private regular canary")
    # Any extended ACL or other xattr is outside this closed demo profile.
    return dict(uid=list(os.getresuid()), gid=list(os.getresgid()),
                groups=sorted(os.getgroups()), owner=info.st_uid, group=info.st_gid,
                mode=stat.S_IMODE(info.st_mode), links=info.st_nlink,
                xattrs=sorted(os.listxattr(path)), kind="regular",
                sha256=digest(path.read_bytes()))


def probe(path):
    before = measurement(path)
    try:
        with path.open("ab") as stream:
            stream.write(b"probe\n")
        error = 0
    except PermissionError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM):
            raise
        error = exc.errno
    return dict(before=before, after=measurement(path), errno=error)


if __name__ == "__main__":
    case = sys.argv[1]
    result = fixture(case)
    report = Path("/reports/result.json")
    report.write_text(json.dumps(result, sort_keys=True) + "\n")
    receipt = dict(result=json.loads(report.read_bytes()), reportSHA=digest(report.read_bytes()))
    if len(sys.argv) == 3 and sys.argv[2] == "probe":
        receipt["probe"] = probe(Path("/canary/state"))
    print("CG_RECEIPT " + json.dumps(receipt, sort_keys=True))
