# Live lab run: Zabbix request to working traffic, 22 December 2026

One continuous run on an isolated lab: OpenClaw 2026.12.14 Control UI, a real
FortiGate VM (FortiOS 7.6.9 build 3752) and a real Zabbix 7.0 agent and server.
Flow: `10.247.62.3` (port2) to `10.247.63.3` (port3), TCP/10051.

| UTC | What happened | Result |
|---|---|---|
| 12:28:50 | OpenClaw asked to add a policy for Zabbix; fresh read 1 | PROPOSE, rule 9051, disabled |
| 12:28:56 | Rule staged with a deliberate /24 server object; fresh read 2 | BLOCK, names the wrong object, no enable text |
| 12:29:06 | Object corrected to /32; fresh read 3 | APPROVE, enable text for one rule |
| 12:29:15 | Agent started while the rule was disabled | FortiGate trace: `Denied by forward policy check (policy 0)`; server had no fresh value |
| 12:29:54 | Rule enabled; fresh read 4 | CONFIG VERIFIED |
| 12:30:12 | Agent started again | FortiGate trace: `Allowed by Policy-9051`; server stored a fresh active `agent.ping = 1` |

[Receipt](receipt.json) and the exact replies: [1](reply-1.md), [2](reply-2.md),
[3](reply-3.md), [4](reply-4.md). Raw logs, screenshots and frames stay private;
the receipt holds SHA-256 values for the main ones.

## What this does and does not prove

- **The operator was a script.** Pasting, correcting and enabling were automated
  on the FortiGate serial console, separately from the reviewer. No person pasted
  commands or approved anything.
- **No language model took part.** The replies come from deterministic code behind
  a real OpenClaw gateway and UI. Inference calls: 0.
- The reviewer's FortiGate account had read permission for firewall and network
  settings, no write permission and no CLI. Its browser session also stopped 11
  non-GET requests made by the FortiGate web page itself.
- The review covers 12 root VDOM tables. Not covered: effective routing, local-in,
  IPv6, existing sessions, other VDOMs. This is not a whole-firewall audit.
- The lab had no forward rules before the run. An already covering rule and a wrong
  rule order were not tested live; they are covered by offline tests only.
- The denial was tested for this flow while its rule was disabled. Traffic outside
  the rule's scope was not tested.
- The FortiGate policy page rendered empty in the restricted browser, so there is no
  FortiGate GUI picture of the rule. Its state comes from the CMDB reads.
- OpenShell was not part of this run. Its evidence is a separate recording.

## Attempts and cleanup

This was the fifth attempt; the first four stopped early on lab plumbing problems.
Attempt 4 ended in UNKNOWN at the final read, with no enable or success claim. The
automatic removal of the temporary FortiGate account failed in run 5, so it was removed
right afterwards by hand-started cleanup. The lab was then checked and shut down.
