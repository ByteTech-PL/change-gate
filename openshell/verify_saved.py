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


if __name__ == "__main__":
    verify()
