"""Local-only review. All state belongs to a dedicated test gateway."""
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from evidence import identifier, paired, require, same, snapshot, verify
from gate import ROOT, digest, fixture, unique

IMAGE = "change-gate:demo-v4"


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
    tmp.replace(path)


def inventory(call):
    page = parse(call("sandbox", "list", "--output", "json"))
    require(page["next_page_token"] == "" and type(page["sandboxes"]) is list)
    items = page["sandboxes"]
    result = {i["name"]: identifier(i, i["name"]) for i in items}
    require(len(result) == len(items))
    return result


def cleanup(call, state):
    name, sid = state["name"], state["id"]
    try:
        current = inventory(call)
        if name not in current:
            return "absent" if sid else "unconfirmed-create"
        if not sid or current[name] != sid:
            return "unconfirmed-owner"
        call("sandbox", "delete", name)
        return "absent" if name not in inventory(call) else "still-present"
    except Exception:
        return "unconfirmed-cleanup"


def measure(call, out, mode, case, probe):
    name = "cg-" + uuid.uuid4().hex[:16]
    policy = ROOT / (mode + ".yaml")
    expected = parse(policy.read_bytes())
    path = out / (mode + ".json")
    state = dict(started=datetime.now(timezone.utc).isoformat(), image=IMAGE, name=name, id=None, requestedSHA=digest(policy.read_bytes()),
                 cleanup="pending", outcome="incomplete")
    require(name not in inventory(call))
    save(path, state)

    def capture():
        info = parse(call("sandbox", "get", name, "-o", "json"))
        args = ("policy", "get", name, "--full", "-o", "json")
        effective = parse(call(*args))
        rev = info["current_policy_version"]
        require(type(rev) is int and rev > 0)
        revision = parse(call(*args, "--rev", str(rev)))
        return snapshot(info, effective, revision, name, state["id"], expected)

    try:
        created = parse(call("sandbox", "create", "--name", name, "--detach", "--output", "json",
                             "--from", IMAGE, "--policy", str(policy), "--", "/bin/sleep", "300"))
        state["id"] = identifier(created, name)
        save(path, state)
        state["before"] = capture()
        save(path, state)
        raw = call("sandbox", "exec", name, "--", "/usr/local/bin/python", "-B",
                   "/app/worker.py", case, *(["probe"] if probe else []))
        data = verify(raw, case, mode if probe else None)
        line = next(s for s in raw.splitlines() if s.startswith(b"CG_RECEIPT "))
        (out / (mode + ".raw")).write_bytes(line + b"\n")
        state["after"] = capture()
        save(path, state)
        same(state["before"], state["after"])
        # A ruleset build line alone never proves enforcement.
        logs = call("logs", name, "--source", "sandbox", "-n", "500")
        builds = re.findall(rb"Landlock ruleset built \[rules_applied:(\d+) skipped:(\d+)\]", logs)
        state["landlock_builds"] = [dict(applied=int(a), skipped=int(s)) for a, s in builds]
        state["enforcement"] = "untested"
        if probe:
            state["append_errno"] = data["probe"]["errno"]
            state["enforcement"] = "append-allowed" if mode == "control" else "append-denied"
        save(path, state)
        require(all(int(a) > 0 and int(s) == 0 for a, s in builds))
        # Kubernetes emits these two sandbox records, not necessarily a build count.
        snap = state["after"]
        boundary = b"Isolation boundary enforcement confirmed backend=openshell-sandbox"
        loaded = (f"Acknowledged initial policy revision as loaded [version:{snap['version']}] "
                  f"[hash:{snap['policy_hash']}]").encode()
        for key, message in (("boundary_event", boundary), ("loaded_event", loaded)):
            rows = [s for s in logs.splitlines() if b"[sandbox]" in s and s.endswith(message)]
            require(rows and re.match(rb"^\[\d+\.\d+\]", rows[0]))
            state[key] = rows[0].split(b"]", 1)[0].decode() + "] " + message.decode()
        state["outcome"] = "verified"
    except subprocess.TimeoutExpired:
        state["outcome"] = "timeout"
        raise
    finally:
        state["cleanup"] = cleanup(call, state)
        state["finished"] = datetime.now(timezone.utc).isoformat()
        save(path, state)
    require(state["cleanup"] == "absent")
    return data


def run(case):
    probe = case == "boundary"
    name = "safe" if probe else case
    fixture(name)
    home = Path(os.environ["CG_HOME"]).resolve(strict=True)
    env = {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin", "NO_COLOR": "1"}
    cli = str(home / "bin/openshell")

    def call(*args):
        return subprocess.run([cli, *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=30, check=True).stdout

    require(call("--version").strip() == b"openshell 0.1.13")
    env["OPENSHELL_GATEWAY"] = "cg-local"
    out = Path(tempfile.mkdtemp(prefix="review-", dir=home))
    records = [measure(call, out, mode, name, probe)
               for mode in (["control", "protected"] if probe else ["protected"])]
    if probe:
        paired(*(record["probe"] for record in records))
    result = records[-1]["result"]
    report = (f"# {case} - {result['verdict']}\n\n"
              f"Input SHA256: {result['sha256']}\n\nRules: {', '.join(result['rules'])}\n\n"
              "Synthetic review only. No authorization or apply.\n")
    if probe:
        report += "\nControl append succeeded. Protected append denied. Canary unchanged.\n"
    (out / "review.md").write_text(report, encoding="utf8")
    return dict(case=case, receipt=out.name, report=report)


if __name__ == "__main__":
    try:
        print(json.dumps(run(sys.argv[1])))
    except Exception:
        sys.exit("LIVE_NOT_RUN: missing prerequisite or unverified receipt; check review directory")
