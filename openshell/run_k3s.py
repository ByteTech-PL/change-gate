"""One-shot execution with bounded observation of asynchronous K3s deletion."""
import json
import sys
import time
import run

original_cleanup = run.cleanup


def wait_for_absence(call, state):
    status = original_cleanup(call, state)
    if status != "still-present":
        return status
    for _ in range(12):
        time.sleep(0.5)
        try:
            current = run.inventory(call)
        except Exception:
            return "unconfirmed-cleanup"
        if state["name"] not in current:
            return "absent"
        if current[state["name"]] != state["id"]:
            return "unconfirmed-owner"
    return status


if __name__ == "__main__":
    run.cleanup = wait_for_absence
    print(json.dumps(run.run(sys.argv[1])))
