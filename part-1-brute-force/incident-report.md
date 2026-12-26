# Incident Report: Case #001

**Analyst:** Bizu · **Date:** 2026-12-24 · **Classification:** Internal / Lab Exercise

---

## Executive Summary

A brute-force attack against the domain account `bsmith` via RDP was detected on host `Workstation` (172.17.0.4), originating from an internal host (172.17.0.5). The attack succeeded in obtaining valid credentials and establishing an authenticated session. The compromised account was contained, the source was blocked at the network layer, and a compensating control (account lockout policy) was implemented and validated.

---

## Timeline

| Time | Event |
| --- | --- |
| 24/12/26 16:32:48 | Repeated failed RDP logon attempts (EventCode 4625) against `bsmith` from 172.17.0.5 |
| 24/12/26 16:32:58 | Successful logon (EventCode 4624) from the same source/account — credential compromise confirmed |
| Same day, over the following ~2 hours | Triage, containment (password reset, NSG block), and the compensating control (account lockout policy) were implemented — see soc-case-01-rdp-bruteforce.md for each action's supporting evidence |
| 2026-12-24 21:37:50 | Account Lockout Policy validated live: 4625 ×4 (bad password) → 4740 (account locked) → 4625 (different Sub_Status — rejected because the account was already locked) |

---

## Evidence
### Attack correlation
![SCREENSHOT 1 — Attack correlation](../images/Full-timestamped-correlation.png)

### Containment: password reset confirmed
![SCREENSHOT 2 — Containment: password reset confirmed](../images/password-reset-log.png)

### Containment: network block validated
![SCREENSHOT 3 — Containment: network block validated](../images/Network-layer-block-of-the-attacker-IP.png)

![SCREENSHOT 4](../images/The-connection-failed-to-establish.png)

### Lateral movement review
![SCREENSHOT 5 — Lateral movement review](../images/password-reset-log.png)

### Lockout policy validated
![SCREENSHOT 6 — Lockout policy validated](../images/Account-Lockout-Policy.png)

---

## Analysis

- **Verdict:** True Positive
- **Attack pattern:** Credential brute force (T1110.001) → successful authentication (T1021.001)
- **Confirmation method:** Single-source, single-account failed-logon pattern, immediately followed by a successful logon from the same source/account/logon type — the classic brute-force-then-compromise signature.

## Severity Assessment

**Medium.** Single internal host, single standard (non-privileged) domain account, contained within the same network segment. No evidence of lateral movement or privilege escalation. Would be rated higher if the compromised account held elevated privileges or if the source were external/untrusted.

## Actions Taken

1. Password reset on `bsmith` (forced, immediate)
2. Source IP blocked at the network layer (all ports/protocols — no legitimate traffic expected from this host)
3. Reviewed `bsmith` activity post-compromise for lateral movement — none found
4. Implemented and validated Account Lockout Policy (5 attempts / 15 min) as a compensating control

## Recommendations

- Enforce MFA for RDP-exposed accounts where technically feasible (out of scope for this lab's budget/licensing)
- Extend account lockout policy review to confirm it is the **domain default**, not host-specific
- Consider restricting standard user RDP access to a jump-host/bastion pattern rather than direct exposure
- Continue monitoring `bsmith` account activity for [X days] post-incident as a precaution

---

*Full investigation narrative, methodology, and lessons learned: see `soc-case-01-rdp-bruteforce.md`.*
