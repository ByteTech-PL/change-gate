# Change Gate

**Read the firewall before asking it to change.** Change Gate is an OpenClaw plugin and a small
rule-based reviewer for FortiGate administrators. It reads the firewall, proposes one narrow rule in a
disabled state, then checks what was really pasted before it shows the command to enable it.

OpenClaw never changes the firewall. The operator does.

```
admin's question -> OpenClaw chat -> plugin -> reviewer -> fresh read of 12 tables
                                                   |
                    PROPOSE / BLOCK / APPROVE / CONFIG VERIFIED / UNKNOWN
operator -> pastes, corrects and enables the rule, outside OpenClaw
```

Everything below runs on a **simulated firewall** included here. You need no FortiGate, account,
API key or language model.

## 1. See it in the terminal

Python 3.11 or newer, no packages to install:

```sh
python -m changegate demo
```

You should see `PROPOSE -> BLOCK -> APPROVE -> CONFIG_VERIFIED`. The BLOCK comes from a planted
mistake: the pasted object is a whole /24 instead of one server.

## 2. Try it in a real OpenClaw chat

You also need Node.js 24.16+ (24.x) or 26.1+. OpenClaw takes about 360 MB on disk.

```sh
npm install --no-save openclaw@2026.12.14
python -m changegate openclaw
```

Open the printed link. The gateway listens only on your computer and uses its own temporary profile,
so your normal OpenClaw setup is not touched. Keep a second terminal for the operator's part:

| Step | Ask in OpenClaw | Then, as the operator |
|---|---|---|
| 1 | `Add a policy for Zabbix: let the active agent reach the server.` | `python -m changegate operator stage-wrong` |
| 2 | `The disabled rule is pasted. Review it.` You get **BLOCK**. | `python -m changegate operator fix` |
| 3 | `I corrected the server object. Review it again.` You get **APPROVE**. | `python -m changegate operator enable` |
| 4 | `The rule is now enabled. Check the live configuration.` You get **CONFIG VERIFIED**. | |

To paste the CLI from the chat yourself, use `python -m changegate operator paste`.
`show`, `reset`, `undo`, `stage` and `existing` also work. `existing` adds a rule that already allows the
flow: run `reset`, then `existing`, then ask step 1, and no new rule is proposed.

The chat recognizes a few fixed phrases about one flow. It is not a general assistant.

## 3. Run the checks

```sh
python -m unittest discover -s tests -t .
python openshell/verify_saved.py
```

The second command rechecks the saved OpenShell records. It does not start a sandbox.

## What we recorded on real systems

- **[Live lab run](evidence/live-run/README.md), 22 December 2026.** A FortiGate VM (FortiOS 7.6.9),
  OpenClaw 2026.12.14 and Zabbix 7.0. The agent's connection was denied while the rule was disabled,
  and worked after the verified rule was enabled. A script played the operator. No language model was used.
- **[OpenShell run](evidence/openshell), 20 December 2026.** A separate run with NVIDIA OpenShell 0.1.13.
  OpenAI GPT-6.3 Astra, through OpenClaw, called the review tool on rules read earlier from a lab FortiGate.
  Two sandboxes returned the same report. The control could append to a disposable file; the restricted one
  got `EACCES` and the file stayed unchanged. The first attempt gave no valid final reply and is kept in `first`.
- **[OpenShell run shown in the video](evidence/openshell/video/README.md), 22 December 2026.** The same review
  repeated from the command line, without a language model or OpenClaw. The result was the same.

## OpenShell files

`openshell/` holds the code and the two policies from that run. They differ only in whether `/canary`
is writable. `Dockerfile.readbacks` with `review_worker.py` is the reviewer image from the recorded run.
`Dockerfile` with `run.py` is a simpler version that uses made-up rules. To run the simpler one you need
Linux, an OpenShell 0.1.13 gateway registered as `cg-local`, and the CLI at `$CG_HOME/bin/openshell`:

```sh
docker build -t change-gate:demo-v4 openshell
CG_HOME=/path/to/private/dir python3 openshell/run_k3s.py boundary
```

We ran this on K3s, where the image must first be imported into the cluster. We have not tested other setups.

## Using it with your own FortiGate

The FortiGate connector from our lab is not included, because it was built around that one isolated machine.
`Reviewer` takes any function that returns fresh results for the 12 tables in `TABLES`
(`changegate/review.py`), in the format shown by `Lab.read`. Give that function a read-only account and test
it in a lab first. If a required table cannot be read, the answer is UNKNOWN, never "no rules".

## Limits

- One IPv4 TCP flow and 12 tables of one VDOM. This is not a whole-firewall audit.
- Not checked: effective routing, local-in rules, IPv6, existing sessions and other VDOMs. Every review says so.
- CONFIG VERIFIED means the configuration matches. It does not mean the application works.
- The simulator accepts only the CLI needed here. It is not a FortiOS emulator.

Change Gate is not affiliated with or endorsed by Fortinet, NVIDIA, Zabbix or OpenClaw.

Licensed under the [MIT License](LICENSE).
