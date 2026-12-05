# Zero Trust Network Access for a university computer lab

**A working Zero Trust model, built on a virtual test-bed and measured against six engineering thresholds.
On the final configuration it met five of six; logging completeness reached 99.6% against a 100% target.**

Undergraduate thesis project (team), University of Baguio, 2026. **Case-study site:** see the `docs/` folder
(published with GitHub Pages). **Plain-language walkthrough with an interactive diagram:**
https://kcayboen.github.io/zero-trust-lab-ztna/how-it-works.html

> **Evaluators (Phase 3, Post-Simulation Readiness Evaluation):** please use the review page
> **https://kcayboen.github.io/zero-trust-lab-ztna/evaluation.html**. It walks through the test-bed, the
> five demonstrations, the results and the limitations, with all 36 Appendix H figures.

![Architecture of the test-bed](docs/assets/architecture.svg)

## The problem

Shared computer labs are a flat network. Every PC sits on the same switching layer, so a device inside the lab is
implicitly trusted. One compromised or borrowed machine can reach the instructor's PC and the server. Students
rotate every term, and the PCs are shared by many users.

## The approach

The project applies the NIST SP 800-207 Zero Trust model: *never trust, always verify*. Each request is
judged on **who** the user is, **what role** they hold, **which device** they use, and **what** they want to
reach.

| Zero Trust component | Implementation |
|---|---|
| Policy Decision Point (PDP) | Active Directory (identity, roles, lockout, logon rights) + a PowerShell policy engine that returns Allow/Deny with a reason code ([`code/pdp`](code/pdp)) |
| Policy Enforcement Point (PEP) | OPNsense firewall routing between three VLAN zones, default-deny and logged per zone; Windows host firewall controlled only by Group Policy |
| Role-based access control | Role groups + Group Policy logon rights; a versioned policy matrix ([`design/policy-matrix.md`](design/policy-matrix.md)) that matches the firewall exactly |
| Device validation | Reservation-only DHCP (unknown MACs get no address), a registered-MAC firewall gate, and domain membership checked by the PDP |
| Continuous monitoring | Windows Event Forwarding to the domain controller, PDP decision events, and the firewall log |

## Test-bed

Five virtual machines on Proxmox VE, separated by a VLAN-aware bridge:

| VM | Role |
|---|---|
| DC01: Windows Server 2022 | AD DS, Group Policy, PDP, event collector (Server zone, VLAN 30) |
| OPNsense 26.7 | PEP, router between zones, DHCP (VLAN trunk) |
| Instructor1: Windows 11 | Instructor zone, VLAN 20 |
| Student1, Student2: Windows 11 | Student zone, VLAN 11 |

All user accounts are synthetic. No real person's data was used.

## Results

Each indicator was measured in **5 independent trials of 100 events**, and the five-trial mean was compared with
the threshold. The first run (2026-11-14) passed all six, but its results came from successive refinement cycles.
After the final defense, every scenario was **re-run on the final configuration** (2026-12-04), and that run is the
one reported:

| Indicator | Threshold | First run (Nov 14) | **Final configuration (Dec 4)** |
|---|---|---|---|
| Authentication latency (end-to-end at the workstation) | ≤ 300 ms, mean and p95 | 17.6 ms (p95 19.8) | **19.0 ms** (p95 22.2) ✔ |
| Policy decision latency | ≤ 200 ms | 4.36 ms | **4.42 ms** ✔ |
| RBAC enforcement accuracy (PDP decisions) | ≥ 99% | 100% | **100%** ✔ |
| Unauthorized authentication blocking | ≥ 99% | 100% | **100%** ✔ |
| Micro-segmentation: cross-zone attempts dropped | ≥ 99% | 100% | **100%** (757 packets) ✔ |
| Logging completeness (granted and denied events) | 100% | 100% | **99.6%** ✘ |

**The logging miss.** In trial 2, two allowed connections from Student2 to the domain controller had no inbound
entry in the firewall log. There was no unlogged rule, the firewall reported no dropped log messages, and 10
reproductions were all logged, so the cause is unresolved. It is reported as a failure, not re-run away. The
readiness verdict is therefore **ready for a controlled pilot, not yet for production**. The pilot condition is
central log collection with verified completeness.

**Load test (Dec 4).** With 1, 10, 20, 30 and 40 simultaneous clients (3 repetitions each), mean sign-in latency
went from 21.6 to 39.6 ms (p95 68.5 ms), and PDP decisions from 5.9 to 13.8 ms. A linear model fitted on 1–30
clients predicts 42.5 ms at 40 ([`results/LOAD-latency-projection.csv`](results/LOAD-latency-projection.csv)).

**Dynamic enforcement (added Dec 4).** The PDP now quarantines a risky workstation through the firewall API: 3.6 s
from lockout to isolation, with 460/460 probes blocked ([`design/dynamic-pep.md`](design/dynamic-pep.md)).

Per-trial tables: [`results/`](results) (`*-final.csv` = final configuration).

## Making the numbers trustworthy

Getting to 100% is easy if the test grades itself. These safeguards prevent that:

- **Fixed case files** were written before each test. The expected answers were derived from the policy
  document, not from the system under test ([`code/tests/gen_cases.py`](code/tests/gen_cases.py)).
- **Every trial ran as a fresh process**, with the case order shuffled (seed = trial number) and times measured
  inside the VMs.
- **Every table was recomputed from the raw per-event records** (for example
  [`code/tests/sop3_s5.py`](code/tests/sop3_s5.py)), not from the test scripts' own summaries.
- **Independent evidence sources**: the firewall log, the forwarded Windows events and host firewall logs were
  matched on exact keys (source port, user, case ID) within time windows
  ([`code/tests/s5_count.py`](code/tests/s5_count.py), [`code/tests/s6_count.py`](code/tests/s6_count.py)).
- **Negative controls**: deliberately broken records were reported as missing, which proves the counters can
  fail.
- **Cache check**: the domain controller logged exactly one Kerberos request per measured logon, so no logon
  was served from cached credentials.

## What went wrong, and how it was fixed

The first RBAC run scored **95%**. Every request originating from the domain controller was denied. The cause
was a subtle bug: reading `.Value` on an AD `ResultPropertyValueCollection` silently returned nothing. That
made the account flags look like 0, which also hid disabled and locked accounts from the PDP. After the fix,
which was unit-tested on the failing cases first, accuracy reached 100%. That used two of the three refinement
cycles the method allowed.

Testing also exposed two configuration gaps: lockout events were not audited, and host-firewall drop logging was
never active (wrong policy key, missing log folder on the image). Both were fixed under VM snapshots and became
recommendations for a production rollout.

## Evidence

| | |
|---|---|
| ![PDP decisions](docs/assets/shots/40-dc01-pdp-decisions.png) **Live PDP decisions with reason codes** | ![Lockout](docs/assets/shots/14-dc01-lockout-in-action.png) **Brute force stopped by lockout, recorded in the audit trail** |
| ![Rogue device](docs/assets/shots/51-student2-unregistered-mac.png) **Unregistered device: no address, all traffic blocked** | ![Segmentation trials](docs/assets/shots/66-dc01-s5-segmentation.png) **Micro-segmentation trials: 500/500 dropped** |

## Limitations

- Five VMs and synthetic users; the load test ran 40 clients on three virtual workstations, not 40 PCs.
- Logging completeness was 99.6% on the final run (see Results).
- Lateral movement was tested with TCP connection attempts only.
- A MAC gate can be fooled by spoofing; domain membership is the second factor, and IEEE 802.1X is the
  production recommendation.

## Repository contents

| Folder | Contents |
|---|---|
| [`code/pdp`](code/pdp) | The policy decision engine and the PDP-triggered quarantine (PowerShell) |
| [`code/windows`](code/windows) | Group Policy (logon rights, lockout, audit, host firewall) and Windows Event Forwarding |
| [`code/tests`](code/tests) | Case generation, network trial runner, log counters, SOP 3 table generators, load test |
| [`design`](design) | Policy matrix, firewall rule set, test designs, dynamic enforcement |
| [`results`](results) | Per-trial result tables |
| [`docs`](docs) | Case-study website, plain-language walkthrough (`how-it-works.html`), evaluator review page (`evaluation.html`, frozen 2026-11-19) and screenshots |
| [`tools`](tools) | Generator for the evaluator page |

Lab-specific paths and addresses are left as they were in the test-bed. Credentials and configuration backups are
not included.

## Tools

Proxmox VE · Windows Server 2022 (AD DS, Group Policy, WEF) · Windows 11 · OPNsense · PowerShell · Python ·
Bash. AI pair-programming assistants (opencode, Claude Code) were used to configure, test and document the lab
under the team's direction.
