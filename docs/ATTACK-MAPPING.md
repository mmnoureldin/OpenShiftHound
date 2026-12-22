# ATT&CK mapping (approximate)

How OpenShiftHound's edges relate to MITRE ATT&CK (Containers matrix). This is a
guide for triage and reporting, not a precise claim — one edge can enable
several techniques.

| Edge | Tactic | Technique (approx.) |
|---|---|---|
| `OSHCanEscapeToNode` | Privilege Escalation | T1611 Escape to Host |
| `OSHCanWriteNodeConfig` | Persistence / PrivEsc | T1611, T1543 |
| `OSHCanCreatePods` / `OSHCanManageWorkload` | Execution | T1610 Deploy Container |
| `OSHCanExec` | Execution | T1609 Container Administration Command |
| `OSHCanReadSecret` / `OSHCanGetToken` | Credential Access | T1552 Unsecured Credentials, T1528 Steal App Access Token |
| `OSHCanImpersonate` | Privilege Escalation / Defense Evasion | T1078 Valid Accounts, T1134 Access Token Manipulation |
| `OSHCanEscalate` / `OSHCanBind` | Privilege Escalation | T1098 Account Manipulation |
| `OSHCanPushImage` / `OSHCanTriggerBuild` | Persistence | T1525 Implant Internal Image |
| `OSHCanInstallOperator` | Persistence / PrivEsc | T1543 Create or Modify System Process |
| `OSHCanMintCloudCred` | Credential Access / Lateral (to cloud) | T1552, T1078.004 Cloud Accounts |
| `OSHCanCreateServiceAccount` / `OSHCanCreateProject` | Privilege Escalation | T1098 (dangling-reference abuse) |
| `OSHRoutesTo` / `OSHTargets` / `OSHAllowsIngress` | Initial Access / Lateral Movement | T1133 External Remote Services, lateral reachability |
| `OSHPulledBy` | Persistence / Supply chain | T1525 Implant Internal Image |
| `OSHHostsPod` | Lateral Movement / Cred Access | node → workload tokens |

Severity (on each edge's `severity` property): `critical` = direct takeover /
node or cluster-admin; `high` = strong privesc or credential theft; `medium` =
meaningful but conditional; `info` = structure/context.
