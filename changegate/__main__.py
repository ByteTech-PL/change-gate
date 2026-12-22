import argparse
from pathlib import Path
import sys
import tempfile

from .lab import FLOW, PRESETS, Lab
from .reviewer import Reviewer

STATE = Path(__file__).resolve().parents[1] / "lab-state.json"
STEPS = [
    (None, f"Add a policy for Zabbix: let the active agent {FLOW['src']} reach the server {FLOW['dst']}. "
           "Check the existing rules first.", "PROPOSE"),
    ("stage-wrong", "The disabled rule is pasted. Review what is really on the firewall.", "BLOCK"),
    ("fix", "I corrected the server object. Review it again.", "APPROVE"),
    ("enable", "The rule is now enabled. Check the live configuration.", "CONFIG_VERIFIED"),
]


def demo():
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(Path(folder) / "lab.json")
        lab.reset()
        reviewer, seen = Reviewer(lab.read, FLOW), []
        for preset, question, _ in STEPS:
            if preset:
                lab.paste(PRESETS[preset]())
                print(f"\n##### OPERATOR pastes: {preset}")
            print(f"\n##### ADMIN: {question}\n")
            print(reviewer.answer(question))
            seen.append(reviewer.verdict)
    print("\nVerdicts:", " -> ".join(seen))
    return 0 if seen == [want for *_, want in STEPS] else 1


def main():
    parser = argparse.ArgumentParser(prog="python -m changegate")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="play the whole sequence in this terminal")
    chat = sub.add_parser("openclaw", help="run it in a real OpenClaw chat")
    chat.add_argument("--openclaw", help="path to openclaw.mjs")
    operator = sub.add_parser("operator", help="change the simulated firewall by hand")
    operator.add_argument("action", choices=[*PRESETS, "paste", "show", "reset"])
    args = parser.parse_args()
    if args.command == "demo":
        return demo()
    if args.command == "openclaw":
        from .gateway import run
        run(STATE, args.openclaw)
        return 0
    lab = Lab(STATE)
    if args.action == "reset" or not STATE.exists():
        lab.reset()
    try:
        if args.action == "paste":
            print("Paste the CLI, then press Ctrl+Z and Enter (Windows) or Ctrl+D (Linux, macOS).", file=sys.stderr)
            lab.paste(sys.stdin.read().splitlines())
        elif args.action in PRESETS:
            lab.paste(PRESETS[args.action]())
    except ValueError as error:
        print("Nothing changed:", error)
        return 1
    rows = lab.rows()
    print("Rules on the simulated firewall:", [(x["policyid"], x["status"]) for x in rows["policy"]] or "none")
    print("Addresses:", {x["name"]: x["subnet"] for x in rows["address"]})
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
