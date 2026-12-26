# Azure SOC Home Lab

A SOC lab in Microsoft Azure: attack simulation, detection in Splunk,
investigation, containment and MITRE ATT&CK mapping.

## Architecture
(diagram)
Domain Controller, Windows workstation, Splunk server and Kali,
in two peered VNets. Telemetry: Windows Event Logs and Sysmon.

## Part 1: RDP Brute Force (completed)
Hydra attack from Kali, detected in Splunk, contained and validated.
- [Full investigation](part-1-brute-force/README.md)
- [Incident report](part-1-brute-force/incident-report.md)

## Part 2: Atomic Red Team (in progress)
| Technique | ID | Status |
|---|---|---|
| Local Account Discovery | T1087.001 | Investigated |
| Create Local Account | T1136.001 | Planned |
| PowerShell | T1059.001 | Planned |
| Clear Windows Event Logs | T1685.005 | Planned |

## Key Lessons
- Install the Splunk add-ons for Windows and Sysmon before building detections.
- Test domain account controls with a domain-qualified username.
