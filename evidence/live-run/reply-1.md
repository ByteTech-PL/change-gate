**Live FortiGate read 1** · 12:28:50 UTC · root VDOM · 12 tables · 0 forward rule(s)

Today no enabled rule matches `10.247.62.3/32` (port2) → `10.247.63.3/32` (port3), TCP/10051. The implicit deny applies.

Zabbix 7.0 active checks: the agent opens the connection to the server on TCP/10051. TCP/10050 is only for passive checks and stays closed. Source: https://www.zabbix.com/documentation/7.0/en/manual/installation/requirements

**PROPOSAL** · one rule, ID 9051, after the existing rules. No NAT, all sessions logged. Staged **disabled**, so it opens nothing yet. An operator pastes it:

```
config firewall address
edit "CG-ZBX-AGENT"
set subnet 10.247.62.3 255.255.255.255
next
edit "CG-ZBX-SERVER"
set subnet 10.247.63.3 255.255.255.255
next
end
config firewall service custom
edit "CG-ZBX-TCP-10051"
set tcp-portrange 10051
next
end
config firewall policy
edit 9051
set name "CG-ZBX-ACTIVE"
set status disable
set srcintf "port2"
set dstintf "port3"
set srcaddr "CG-ZBX-AGENT"
set dstaddr "CG-ZBX-SERVER"
set service "CG-ZBX-TCP-10051"
set schedule "always"
set action accept
set nat disable
set logtraffic all
next
end
```

**Not verified:** effective routing, local-in, IPv6, existing sessions, other VDOMs.

Read-only check 1 finished. Nothing was written to the firewall by this assistant.
