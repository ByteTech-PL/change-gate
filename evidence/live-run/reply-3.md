**Live FortiGate read 3** · 12:29:06 UTC · root VDOM · 12 tables · 1 forward rule(s)

**APPROVE** · rule 9051 matches the plan exactly and is still disabled.

Enabling it opens only `10.247.62.3/32` (port2) → `10.247.63.3/32` (port3), TCP/10051. Closes nothing. Undo: disable or delete rule 9051.

One command for the operator:

```
config firewall policy
edit 9051
set status enable
next
end
```

**Not verified:** effective routing, local-in, IPv6, existing sessions, other VDOMs.

Read-only check 3 finished. Nothing was written to the firewall by this assistant.
