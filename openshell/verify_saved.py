"""Recheck the saved OpenShell records offline. This does not start a sandbox."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture_contract import assess, check, digest, ingest, pack, read  # noqa: E402
from evidence import paired, same  # noqa: E402

SAVED = HERE.parent / "evidence" / "openshell"


def verify():
    batches = ingest((SAVED / "source.json").read_bytes())
    ids = set()
    for folder, batch in (("first", batches[0]), ("2", batches[1]), ("1", batches[0])):
        path, expected = SAVED / folder, assess(batch)
        summary, probes = read((path / "summary.json").read_bytes()), []
        for mode, errno in (("control", 0), ("protected", 13)):
            state = read((path / (mode + ".json")).read_bytes())
            same(state["before"], state["after"])
            check(state["outcome"] == "verified" and state["cleanup"] == "absent")
            policy = (HERE / (mode + ".yaml")).read_bytes()
            check(digest(policy) == state["requestedSHA"])
            same(dict(state["before"]["policy"], network_policies={}), read(policy))
            check(state["boundary_event"].endswith("enforcement confirmed backend=openshell-sandbox"))
            raw = (path / (mode + ".raw")).read_bytes()
            data = read(raw[11:])
            check(raw == b"CG_RECEIPT " + pack(data) + b"\n")
            same(data["result"], expected)
            check(data["reportSHA"] == digest(pack(expected)))
            same([data["probe"]["errno"], state["append_errno"]], [errno, errno])
            probes.append(data["probe"])
            ids.add(state["id"])
        paired(*probes)
        verdicts = [x["receipt"]["verdict"] for x in expected["results"]]
        receipt = "bound-" + digest(pack(summary["images"]))[:16]
        check(summary["result"]["receipt"] == receipt and summary["result"]["verdicts"] == verdicts)
        trace = read((path / "trace.json").read_bytes())
        accepted = trace[-2]["accepted"]
        check(accepted is (folder != "first") and trace[-1]["exit"] == (0 if accepted else 1))
        print(f"{folder:>5}: {' '.join(verdicts)} | control write ok, restricted write EACCES | "
              f"agent reply {'accepted' if accepted else 'NOT accepted'}")
    check(len(ids) == 6)
    video(batches[0])


def video(batch):
    """The 22 December run shown in the video."""
    path, expected, probes = SAVED / "video", assess(batch), []
    events = (path / "events.txt").read_text(encoding="utf8")
    for name, policy, errno in (("control", "control", 0), ("restricted", "protected", 13)):
        raw = (path / (name + ".raw")).read_bytes()
        data = read(raw[11:])
        check(raw == b"CG_RECEIPT " + pack(data) + b"\n")
        same(data["result"], expected)
        check(data["reportSHA"] == digest(pack(expected)) and data["probe"]["errno"] == errno)
        probes.append(data["probe"])
        state = read((path / (name + "-policy.json")).read_bytes())
        check(state["sandbox"] == "cg-" + name and state["status"] == "effective" and state["hash"] in events)
        same(dict(state["policy"], network_policies={}), read((HERE / (policy + ".yaml")).read_bytes()))
    paired(*probes)
    check(events.count("enforcement confirmed backend=openshell-sandbox") == 2)
    text = (path / "terminal.txt").read_text(encoding="utf8")
    check(text.count("report sha256 " + digest(pack(expected))[:16]) == 2)
    check(text.count("cannot create /canary/state: Permission denied") == 1)
    print("video: PASS BLOCK UNSUPPORTED | control write ok, restricted write denied | no model used")


if __name__ == "__main__":
    verify()
