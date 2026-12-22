"""Turns a chat message into a fresh read and a fixed-format answer. No language model."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import time

from . import review as r

DOC = "https://www.zabbix.com/documentation/7.0/en/manual/installation/requirements"
HELP = ("I review one demo flow. Ask one of these:\n\n"
        "1. Add a policy for Zabbix: let the active agent reach the server.\n"
        "2. The disabled rule is pasted. Review it.\n"
        "3. The rule is now enabled. Check the live configuration.")


class Reviewer:
    def __init__(self, read, flow):
        self.read, self.flow, self.base, self.count, self.verdict = read, flow, None, 0, None

    def answer(self, text):
        low = text.lower()
        addresses = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
        if any(a not in (self.flow["src"], self.flow["dst"]) for a in addresses):
            self.verdict = "OUT_OF_SCOPE"
            return "**OUT OF SCOPE** · That address is not part of the demo flow. No CLI.\n\n" + HELP
        if re.search(r"\badd\b|\ballow\b|\blet\b", low):
            task = self.propose
        elif re.search(r"\benabled\b", low):
            task = self.active
        elif re.search(r"\b(review|check|pasted|corrected|fixed)\b", low):
            task = self.stage
        else:
            self.verdict = "HELP"
            return HELP
        self.count += 1
        end = (f"\n\nRead-only check {self.count} finished. "
               "Nothing was written to the firewall by this assistant.")
        try:
            raw = self.read()
            snap = r.snapshot(raw["tables"])
            if task != self.propose:
                r.need(self.base is not None, "NO_PLAN_YET")
            self.verdict, body = task(snap)
        except r.Unknown as error:
            self.verdict = "UNKNOWN"
            return f"**UNKNOWN** · {error}. No CLI." + end
        except Exception:
            self.verdict = "UNKNOWN"
            return "**UNKNOWN** · READ_FAILED. No CLI." + end
        missing = [k for k, v in snap.items() if v is None]
        head = (f"**Simulated FortiGate read {self.count}** · {raw['at']} UTC · root VDOM · "
                f"{len(snap) - len(missing)} tables · {len(snap['policy'])} forward rule(s)\n\n")
        tail = ("\n\n**Not verified:** " +
                ", ".join(list(r.NOT_COVERED) + ["unreadable: " + m for m in missing]) + ".")
        return head + body + tail + end

    def path(self):
        f = self.flow
        return f"`{f['src']}/32` ({f['ingress']}) → `{f['dst']}/32` ({f['egress']}), TCP/{f['port']}"

    def propose(self, snap):
        out = r.propose(snap, self.flow)
        self.base = snap if out["status"] == "PROPOSE" else None
        if out["status"] == "EXISTING_ACCEPT":
            return out["status"], (f"**ALREADY ALLOWED** · rule {out['before']['id']} at position "
                                   f"{out['before']['position']} matches {self.path()}. No new rule, no CLI.")
        if out["status"] == "EXPLICIT_DENY":
            return out["status"], (f"**DENIED BY A RULE** · rule {out['before']['id']} at position "
                                   f"{out['before']['position']} matches {self.path()}. A person must decide. No CLI.")
        return "PROPOSE", (
            f"Today no enabled rule matches {self.path()}. The implicit deny applies.\n\n"
            "Zabbix 7.0 active checks: the agent opens the connection to the server on TCP/10051. "
            f"TCP/10050 is only for passive checks and stays closed. Source: {DOC}\n\n"
            f"**PROPOSAL** · one rule, ID {r.RULE_ID}, after the existing rules. No NAT, all sessions logged. "
            "Staged **disabled**, so it opens nothing yet. An operator pastes it:\n\n```\n"
            + "\n".join(r.stage_cli(self.flow)) + "\n```")

    def stage(self, snap):
        out = r.review_stage(self.base, snap, self.flow)
        if out["verdict"] == "BLOCK":
            return "BLOCK", ("**BLOCK** · The device does not match the plan. No enable command.\n\n- "
                             + "\n- ".join(out["differences"]))
        return "APPROVE", (
            f"**APPROVE** · rule {r.RULE_ID} matches the plan exactly and is still disabled.\n\n"
            f"Enabling it opens only {self.path()}. Closes nothing. Undo: disable or delete rule {r.RULE_ID}.\n\n"
            "One command for the operator:\n\n```\n" + "\n".join(r.enable_cli()) + "\n```")

    def active(self, snap):
        out = r.review_active(self.base, snap, self.flow)
        if out["verdict"] == "BLOCK":
            return "BLOCK", "**BLOCK**\n\n- " + "\n- ".join(out["differences"])
        return "CONFIG_VERIFIED", (
            f"**CONFIG VERIFIED** · rule {out['now']['id']} at position {out['now']['position']} is enabled and is "
            f"the first match for {self.path()}. Nothing else changed in these tables. "
            "This confirms configuration, not that the application works.")


def serve_once(inbox, reviewer):
    """Answer the OpenClaw plugin's waiting requests."""
    for request in sorted(Path(inbox).glob("*.request")):
        message = json.loads(request.read_text(encoding="utf8"))
        request.unlink()
        reply = reviewer.answer(message["text"])
        part = request.with_suffix(".part")
        part.write_text(json.dumps(dict(id=message["id"], reply=reply)), encoding="utf8")
        os.replace(part, request.with_suffix(".answer"))
        print(f"  {message['text'][:70]!r} -> {reviewer.verdict}", flush=True)


def serve(inbox, reviewer, running):
    while running():
        serve_once(inbox, reviewer)
        time.sleep(0.05)
