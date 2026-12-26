# Azure SOC Home Lab – Project Documentation

Dec, 2026

## Overview & Metadata

**Project:** Cloud-hosted SOC home lab built end-to-end in Microsoft Azure, modeled on a multi-site enterprise network, used to practice and document the full SOC analyst workflow: build detections, generate real attacker telemetry, investigate it in a SIEM, and map findings to MITRE ATT&CK.

| Field | Value |
| --- | --- |
| Environment | Simulated / lab, not production |
| Domain | soclab.local (NetBIOS: SOCLAB) |
| Role framing | SOC Tier 1 Analyst — detection, triage, and response validation |
| Primary case | Simulated RDP brute-force against a domain workstation, carried through full containment and control validation |
| Secondary case | Local account discovery (T1087.001) observed on the same workstation, separate account |
| Severity (simulated) | Medium — single internal host, contained lab network |
| SIEM | Splunk Enterprise (self-managed) |
| Detection sources | Windows Security Event Log, Sysmon (sysmon-modular/Olaf Hartong config) |
| Status | **Case 1 closed** — detection, containment, and control validation all completed with evidence. Case 2 (discovery) investigated; detection-rule authoring in progress. Atomic Red Team technique coverage in progress. |

## Architecture & Scope

Two peered Azure regions, modeling a headquarters/branch-office topology — chosen deliberately to practice multi-site AD and cross-site log forwarding.

```mermaid
flowchart LR
  subgraph DE["Germany West Central — 172.16.0.0/24"]
    SPLUNK["splunk-srv<br/>Ubuntu 24.04 · 172.16.0.4<br/>Splunk Enterprise (SIEM)"]
    DC01["dc01<br/>Windows Server · 172.16.0.5<br/>Domain Controller + DNS"]
  end
  subgraph FR["France Central — 172.17.0.0/24"]
    WKS["Workstation<br/>Windows · 172.17.0.4<br/>Domain-joined, user bsmith"]
    KALI["kali<br/>Kali Linux · 172.17.0.5<br/>Attacker-simulation host"]
  end
  DE <-- VNet Peering --> FR
  WKS -- DNS --> DC01
  WKS -- Sysmon + Security logs --> SPLUNK
  DC01 -- Security logs --> SPLUNK
  KALI -- RDP brute force --> WKS
```

**Domain:** soclab.local (SOCLAB), functional-level Windows Server 2016.

**In scope for this case:**

- **SIEM:** Splunk Enterprise, index `endpoint`, data forwarded via Splunk Universal Forwarder (port 9997)
- **Endpoint telemetry:** Windows Security/Application/System Event Log + Sysmon (sysmon-modular config, Olaf Hartong)
- **Field extraction:** Splunk Add-on for Microsoft Windows (TA-windows) and Splunk Add-on for Microsoft Sysmon, installed partway through the project (see *Retrospective*)
- **Detection stack (EDR-equivalent):** Windows Defender + Sysmon + Splunk correlation — no separate commercial EDR deployed; this combination is documented and treated as the lab's endpoint detection layer
- **Network controls:** per-VM Network Security Groups, scoped inbound access
- **Attack simulation tooling:** Hydra (credential brute force), Atomic Red Team (MITRE ATT&CK technique emulation)

---

## CASE 1: Simulated RDP Brute-Force Attack — CLOSED

### 1. Preparation

Built a targeted password list (seeded from a standard wordlist, with the real credential appended); confirmed network reachability from `kali` (172.17.0.5) to `Workstation` (172.17.0.4) across the peered VNets; validated that the target's RDP service used NLA (Network Level Authentication) — an earlier attempt with Crowbar failed outright because Crowbar's underlying client doesn't support NLA, which itself was a useful negative-result finding.

![](../images/password-list.png)


### 2. Execution

Ran a credential-brute-force attack against the domain account `bsmith` over RDP using Hydra:

```
hydra -l bsmith -P passwords.txt -t 4 rdp://172.17.0.4
```

![](../images/brute-force-kali.png)

Hydra reported a valid credential match at runtime, confirmed independently of SIEM visibility.

### 3. Detection & Triage

Correlated the attack window in Splunk against the Workstation's forwarded Security Event Log (EventCode 4625 = failed logon, 4624 = successful logon). Binning events in 5-minute windows (`timechart span=5m count by EventCode`) surfaced two distinct clusters: an early burst of successful logons with almost no failures (consistent with routine service/account activity at machine start-up, Logon Type 5), and a later cluster with a high ratio of failures to successes — the actual attack window. Isolating the real attacker-sourced events required **field-level triage** (user, source IP, logon type), not time-window filtering alone, since both clusters fell inside the same broad search window.

**Full timestamped correlation** (attacker IP → failed attempts → successful logon, tied together in one view):

```
index=endpoint host="workstation" (EventCode=4624 OR EventCode=4625) src="kali"
| sort 0 _time
| streamstats count as attempt_number
| eval status=if(EventCode=4624,"SUCCESS","FAILED")
| table attempt_number _time status user src Logon_Type
```

This produced a single sequential table: a run of `FAILED` attempts from `src=kali`, `user=bsmith`, `Logon_Type=3`, ending in a `SUCCESS` row from the same source and account — the complete brute-force-then-compromise signature in one Splunk view.

![](../images/Full-timestamped-correlation.png)

### 4. Verdict

**True Positive (simulated)** — an unauthorized actor (`kali`, 172.17.0.5) obtained valid domain credentials for `bsmith` via RDP brute force and established an authenticated session (Logon Type 3).

### 5. Containment & Response — Actually Performed and Validated

Unlike a typical lab write-up that lists containment steps "as would apply in production," each of the following was **executed in the lab and verified against its own log evidence**.

**a. Password reset on `bsmith`**

![](../images/password-reset-log.png)

Validated: EventCode 4724 (password reset attempt) and 4738 (user account changed) on `dc01`, timestamped to the remediation action.

**b. Network-layer block of the attacker IP**

Added an NSG Deny rule on the Workstation's NSG: source `172.17.0.5/32`, all ports, all protocols, priority lower than existing Allow rules. Initial version scoped only to destination port 3389 (RDP) was deliberately widened to **all ports/protocols**, since the source IP belongs exclusively to the attacker-simulation host with no legitimate traffic to preserve — the least-disruptive containment action here is also the most complete one.

![](../images/Network-layer-block-of-the-attacker-IP.png)

Validated with a before/after comparison: Hydra, which had previously found a valid credential, now fails outright:

```
[ERROR] freerdp: The connection failed to establish.  (×4, one per thread)
[ERROR] all children were disabled due too many connection errors
0 of 1 target completed, 0 valid password found
```

![](../images/The-connection-failed-to-establish.png)

No corresponding Windows Security events were generated for this later attempt — consistent with a network-layer drop that never reaches the authentication stack, rather than an authentication-layer rejection.

**c. Lateral-movement / further-access review**

```
index=endpoint user="bsmith" earliest=<time of confirmed compromise>
| stats count by EventCode, host
```

![](../images/remediation-events-logs.png)

Result: only the analyst's own remediation events (4724, 4738 on `dc01`) appeared after the compromise window — no evidence of further authentication, process execution, or network activity by `bsmith` on any other host. Documented as a checked, negative finding rather than an assumption.

**d. Account Lockout Policy (compensating control for MFA)**

True MFA (Conditional Access) was out of scope for a non-Entra-ID-joined lab on a limited budget. Implemented a free, equivalent compensating control instead: Default Domain Policy → Computer Configuration → Policies → Windows Settings → Security Settings → Account Policies → Account Lockout Policy:

| Setting | Value |
| --- | --- |
| Account lockout threshold | 5 invalid attempts |
| Account lockout duration | 15 minutes |
| Reset account lockout counter after | 15 minutes |

![](../images/Account-Lockout-Policy.png)

Configured via the Group Policy Management Editor GUI on `dc01`. `gpupdate /force` was **not** run manually on either machine; by the time the policy was re-tested, enough real time had elapsed for Windows' default background Group Policy refresh cycle (every 90–120 minutes, with a randomized offset) to apply the setting on its own — confirmed working by the lockout test below. Lesson: for a tight, deterministic test cycle, explicitly running `gpupdate /force` on both `dc01` and `Workstation` is the more reliable choice; relying on the refresh interval worked here only because enough time happened to pass first.

**Validated with a live re-test** (domain-qualified logon, `SOCLAB\bsmith`, intentionally wrong password, repeated manually):

![](../images/intentionally-wrong-password.png)

| EventCode | host | Sub_Status | Meaning |
| --- | --- | --- | --- |
| 4625 ×4 | Workstation | `0xC000006A` | Bad password |
| **4740** | **dc01** | — | **Account locked out**, on the 5th attempt |
| 4625 | Workstation | `0xC000006A` | The 5th attempt itself (concurrent with the lockout event) |
| 4625 | Workstation | **`0x0`** | A 6th attempt, rejected for a **different reason** — the account was already locked, not because the password was wrong |

![](../images/Re-test-logs.pn)

The change in `Sub_Status` on the final row is the proof that the control is actively enforcing, not just logged: the same EventCode (4625) with two different underlying causes before and after the threshold was crossed.

### 6. Escalation Checklist (Tier 1 → Tier 2)

Confirmed brute-force pattern + confirmed successful logon from an untrusted/unexpected source → escalate immediately; do not wait for a full timeline before containing the account.

## Incident Report
[Incident Report - Case #001](part-1-brute-force/incident-report.md)
