# OpenShell run shown in the video, 22 December 2026

A repeat of the 20 December review with NVIDIA OpenShell 0.1.13 on a new single-node K3s machine. The reviewer
image was built there from `openshell/Dockerfile.readbacks` in this repository. The input is round 1 of
[source.json](../source.json): three rules read earlier from a lab FortiGate.

| | Control | Restricted |
|---|---|---|
| Review | PASS, BLOCK, UNSUPPORTED | Same report |
| `echo changed >> /canary/state` | Allowed | `Permission denied` |
| The file afterwards | Changed | Unchanged |

No language model and no OpenClaw chat took part. The commands were run by a script.

- [terminal.txt](terminal.txt): every command and its output. The progress animation is reduced to its final
  lines, and terminal control codes are removed. The video shows excerpts of this text, laid out side by side.
- [control.raw](control.raw) and [restricted.raw](restricted.raw): the reviewer's full output.
  [verdicts.py](verdicts.py) turned it into the short table in the terminal.
- [control-policy.json](control-policy.json) and [restricted-policy.json](restricted-policy.json): the policies
  OpenShell reported as effective. [events.txt](events.txt): its enforcement and policy-loaded messages.

The reviewer also tests the file itself. That is why the control file contains `probe` as well as `changed`.
