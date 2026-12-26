# Detection Engineering Journal — Part 1 (RDP Brute Force)

## From incident to reusable alert

Closing this case with containment didn't end the work — a real incident should also leave behind a *detection*, so the next occurrence doesn't depend on a human noticing it manually by chance. This is that story.

### Building the alert

Translated the triage logic from this case (the same source/account failing to authenticate repeatedly within a short window) into a standing Splunk alert, **DET-001**, scheduled to run every 5 minutes:

```
index=endpoint EventCode=4625 earliest-15m
| bucket _time span=5m
| stats count by _time, src, user
| where count >= 5
```

The threshold (5 failures) was chosen deliberately to match the lab's Account Lockout Policy threshold from this case, so the detection rule and the compensating control agree on what counts as "an attack."

![](../images/RDP-Alert-creation.png)
![](../images/Alert-saved.png)

### Testing it — and finding a tuning problem

Re-ran a manual failed-logon burst against `bsmith` specifically to confirm the alert actually fires — an alert that has never been watched fire is unverified, not working. It did fire, but **three times in a row** for what was a single incident. Root cause: the alert's lookback window (`earliest=-15m`, a deliberate safety margin against events that get indexed a little late) was three times wider than the 5-minute schedule interval, so the same burst of failed logons fell inside three consecutive scheduled evaluations of the search.

![](../images/3-alerts.png)

### Tuning: Throttle

Fixed by enabling Splunk's built-in **Throttle** (suppress re-firing for 20 minutes after the first alert fires). Re-tested with a fresh failed-logon burst: the alert fired once, at the next scheduled cycle, and then stayed silent through two further scheduled cycles that still technically "saw" the same underlying data — confirming the fix worked as intended, not just that the alert happened to fire once.

![](../images/aleart-tunning.png)
![](../images/tunning-results.png)
*(The full rule definition, known false-positive sources, tuning notes, and both validation tests — including exact timestamps — are tracked in `./detection-rule-catalog.md`.)*
