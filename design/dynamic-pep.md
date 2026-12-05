# Dynamic enforcement: PDP-triggered quarantine

Added after the final defense. The panel asked whether the firewall (the PEP) is static or talks to the policy
decision point (PDP). In the defended build, OPNsense enforced a static rule set derived from the same policy
matrix as the PDP. Now the PDP can isolate a risky workstation through the firewall's API.

## How it works

| Part | Where | What it does |
|---|---|---|
| Alias `PDP_QUARANTINE` (type Host, empty at start) | OPNsense | The list of workstations the PDP has isolated. Only its contents change at runtime; the rule set does not. |
| Block-and-log rules, seq 40 (students) and 340 (instructor) | OPNsense | Block everything from `PDP_QUARANTINE`, above every pass rule and the registered-device gate. |
| API user `pdp-enforcer` | OPNsense | Holds only two privileges: edit PF table entries and kill states. A request to read or change rules returns HTTP 403. |
| [`code/pdp/14-pdp-enforcer.ps1`](../code/pdp/14-pdp-enforcer.ps1) | DC01 | Scheduled tasks run on the risk events and every minute. The API credentials sit in a local file readable only by SYSTEM and Administrators, and the firewall certificate is pinned. |

1. **Risk signal.** Any of these counts as a risk:
   - an account lockout (event 4740, which names the caller workstation);
   - an account disabled by an administrator (4725; the workstation is found from the client IP in the Kerberos log);
   - a lab computer object disabled or removed from the workstation group (found by the one-minute sync).
2. **Re-check.** The PDP reads the current account or device state from AD. An outdated event causes no action.
3. **Enforce.** The PDP adds the workstation's IP to `PDP_QUARANTINE`, then kills its open states so that existing connections are cut too.
4. **Release.** Unlocking (4767) or re-enabling (4722) triggers a re-evaluation. The one-minute sync also releases quarantines whose reason has cleared, such as an expired lockout. It also reconciles the firewall list with the PDP's own record.
5. **Account.** Every quarantine (4110), release (4111) and failure (4112) is written to DC01's Application log, along with the detection-to-enforcement time. The firewall logs every packet it blocks.

Only workstations can be quarantined. The domain controller and the management hosts are excluded by design.

## Result (S7, five trials)

| Measure | Mean |
|---|---|
| Lockout to isolation | 3.6 s |
| Probes blocked during quarantine | 460 / 460 |
| Unlock to restored access | 2.1 s |

Per-trial table: [`results/SOP3-S7-dynamic-revocation.csv`](../results/SOP3-S7-dynamic-revocation.csv).

## Next steps (recommended, not built)

- RADIUS with IEEE 802.1X and dynamic VLAN assignment (RFC 3580), so that a PC is placed in its zone according to who signs in.
- Change of Authorization (RFC 5176), so that the PDP can end a session at the switch.
- Role-based address lists maintained by the PDP, so that rules can follow users instead of zones.
