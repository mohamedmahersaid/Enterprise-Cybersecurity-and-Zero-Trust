---
id: 'se-defender-sentinel'
title: 'Defender XDR & Microsoft Sentinel Operations'
level: 'Enterprise'
forest: 'Cybersecurity'
tree: 'Zero Trust & Microsoft Security Stack'
branch: 'Zero Trust Architecture'
---

# Defender XDR & Microsoft Sentinel Operations

**Level:** Enterprise
**Tree:** [Zero Trust & Microsoft Security Stack](../README.md)
**Branch:** [Zero Trust Architecture](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Defender XDR and Sentinel

Microsoft's detection stack has two coordinated layers. **Defender XDR** is the extended detection and response suite: Defender for Endpoint (EDR on devices), Defender for Identity (AD/domain-controller sensors catching credential attacks), Defender for Office 365 (mail/collab), Defender for Cloud Apps (SaaS), and Defender for Cloud (workload protection for servers, containers, PaaS). Its core value is **automatic correlation**: related alerts across products merge into a single **incident** with a mapped attack story, and automated investigation can remediate endpoints (isolate device, quarantine file) with analyst approval.

**Microsoft Sentinel** is the cloud-native SIEM/SOAR above it: it ingests Defender incidents plus everything else — Entra sign-in and audit logs, Azure activity, firewalls via Syslog/CEF through the AMA agent, AWS/GCP connectors, custom sources via the ingestion API — into Log Analytics, where **KQL** powers hunting and **analytics rules** (scheduled KQL, near-real-time, ML-based UEBA) generate alerts. **Playbooks** (Logic Apps) automate response: enrich with threat intel, notify, disable accounts, open tickets. The unified security operations platform now surfaces Sentinel inside the Defender portal, giving one queue.

Architecture decisions that define cost and capability: **data tiering** (analytics tier for detection-relevant data; auxiliary/basic tiers for high-volume verbose logs kept for compliance), retention versus archive, and which sources justify per-GB cost — ingestion strategy is the SIEM architect's primary economic lever. Operationally, success is measured by MTTD/MTTR, alert fidelity (tuning out noise before analysts drown), coverage mapped against MITRE ATT&CK, and automation rate — the percentage of incidents closed or enriched without human touch. SOC processes (tiering, escalation, post-incident review) matter as much as tooling; Sentinel's watchlists, UEBA, and threat intelligence platform features only pay off inside a disciplined operating model.

## Architecture and flow

```mermaid
flowchart TD
  E1[Defender for Endpoint] --> XDR[Defender XDR incident correlation]
  E2[Defender for Identity] --> XDR
  E3[Defender for O365] --> XDR
  XDR --> SENT[Microsoft Sentinel]
  L1[Entra logs] --> SENT
  L2[Azure Activity] --> SENT
  L3[Firewall Syslog/CEF via AMA] --> SENT
  L4[AWS CloudTrail connector] --> SENT
  SENT --> AR[Analytics rules KQL + UEBA]
  AR --> INC[Incident queue]
  INC --> PB[Playbooks: enrich, notify, disable account]
  INC --> HUNT[Threat hunting KQL + MITRE mapping]
```

## Commands

### Command 1

KQL: users signing in successfully from 3+ countries in 24h (impossible travel candidates)

```text
SigninLogs | where TimeGenerated > ago(24h) | where ResultType == 0 | summarize Countries = dcount(tostring(LocationDetails.countryOrRegion)) by UserPrincipalName | where Countries > 2
```

### Command 2

KQL: incident volume by severity and source over the last week

```text
SecurityIncident | where TimeGenerated > ago(7d) | summarize count() by Severity, ProviderName | order by count_ desc
```

### Command 3

List deployed Sentinel analytics rules

```text
az sentinel alert-rule list --resource-group rg-soc --workspace-name law-sentinel --output table
```

### Command 4

KQL: hunt for encoded PowerShell execution across the endpoint estate

```text
DeviceProcessEvents | where FileName =~ 'powershell.exe' | where ProcessCommandLine has_any ('-enc', '-EncodedCommand') | project TimeGenerated, DeviceName, InitiatingProcessAccountName, ProcessCommandLine
```

## Automation scripts

### sentinel-rule-encoded-ps.json

```yaml
# Sentinel scheduled analytics rule (deploy via API/IaC): encoded PowerShell
# Severity Medium, maps to ATT&CK T1059.001 (PowerShell)
displayName: Encoded PowerShell execution detected
description: >
  Detects powershell.exe launched with encoded command switches,
  a common defense-evasion and initial-execution technique.
severity: Medium
enabled: true
query: |
  DeviceProcessEvents
  | where FileName =~ 'powershell.exe' or FileName =~ 'pwsh.exe'
  | where ProcessCommandLine has_any ('-enc', '-EncodedCommand', '-e ')
  | where not(InitiatingProcessAccountName in ('svc-approved-deploy'))
  | project TimeGenerated, DeviceName, InitiatingProcessAccountName,
            ProcessCommandLine, InitiatingProcessFileName
queryFrequency: PT15M
queryPeriod: PT30M
triggerOperator: GreaterThan
triggerThreshold: 0
tactics:
  - Execution
  - DefenseEvasion
techniques:
  - T1059
incidentConfiguration:
  createIncident: true
  groupingConfiguration:
    enabled: true
    matchingMethod: Selected
    groupByEntities: [Host]
    lookbackDuration: PT4H
eventGroupingSettings:
  aggregationKind: SingleAlert
```

## Lab

**Objective:** Stand up a working detection pipeline: onboard signals, author a mapped analytics rule, and automate first-response.

### Steps

1. Enable Sentinel on a Log Analytics workspace and connect Entra sign-in logs and a test VM via AMA.
2. Onboard the VM to Defender for Endpoint and confirm DeviceProcessEvents telemetry flows.
3. Deploy the encoded-PowerShell analytics rule with entity mapping (Host, Account) and ATT&CK tags.
4. On the VM, run a benign encoded PowerShell command and confirm an incident is created with the right entities.
5. Build a playbook: on incident creation, enrich with a watchlist lookup and post to a Teams channel.
6. Attach the playbook via an automation rule and re-trigger; verify the enriched notification.

### Validation

Incident appears with mapped Host and Account entities and technique T1059.,Playbook run history shows success with the Teams message delivered.,Workspace usage query shows ingestion from all connected sources.

## Operational automation

## Detection engineering as code

- Manage analytics rules, watchlists, and automation rules in a git repo deployed via Sentinel repositories or Bicep/Terraform — versioned detections with PR review.
- CI validates KQL syntax and runs rules against captured sample logs (detection unit tests).
- Auto-tune: scheduled query reports rules with zero hits in 90 days and rules exceeding false-positive thresholds.
- SOAR tiering: enrichment playbooks run on every incident; containment playbooks (disable account, isolate device) require analyst approval steps in the Logic App.
- Export MITRE coverage from rule tags to a dashboard tracking gaps against priority techniques.

## Troubleshooting

### Scenario 1: Analytics rule never fires though matching events exist

**Likely cause:** Query window/frequency mismatch dropping events, or the rule queries a table the connector does not actually populate

**Resolution:** Align queryPeriod to at least the frequency with overlap, run the KQL manually over the same window, and verify the source table has fresh rows via a Heartbeat/usage check

### Scenario 2: Ingestion costs spike after connecting firewalls

**Likely cause:** Verbose Syslog/CEF streams (deny logs, DNS) flowing to the analytics tier

**Resolution:** Filter at the AMA data collection rule level, route high-volume compliance-only logs to the auxiliary/basic tier, and summarize where full fidelity is unneeded

### Scenario 3: SOC drowning in low-fidelity incidents

**Likely cause:** Default-enabled rule templates without environment tuning; no grouping

**Resolution:** Baseline noisiest rules, add entity grouping and suppression, tune thresholds with allowlists via watchlists, and enforce a rule-quality gate: every rule ships with an expected-volume estimate and a tuning owner

## Interview questions

### 1. How do Defender XDR and Sentinel divide responsibilities?

Defender XDR provides deep telemetry, first-party detections, and automated response inside the Microsoft estate, correlating cross-product alerts into incidents. Sentinel is the estate-wide SIEM/SOAR: it adds third-party and multi-cloud sources, custom detections in KQL, hunting, UEBA, and orchestrated response. XDR is depth; Sentinel is breadth plus custom logic — unified now in one portal experience.

### 2. What drives Sentinel cost and how do you architect for it?

Per-GB ingestion into the analytics tier dominates. Levers: DCR-level filtering before ingestion, tier selection (analytics for detection data, auxiliary/basic for verbose compliance logs), commitment tiers for predictable volume, retention versus archive split, and periodic review of table-level usage. The architecture question for every source is: does this data serve a detection, an investigation, or only an auditor — and route accordingly.

### 3. Walk through responding to an impossible-travel incident.

Validate the signal (VPN egress? known traveler?), check both sign-ins' device, MFA method, and app; pull the account's recent activity and any risky-user score; if credible, contain — revoke sessions, reset credentials or require re-registration, disable if active compromise; hunt laterally for the same source IP/user-agent across other accounts; document and feed tuning (known VPN ranges to a watchlist) back into the rule.

### 4. What distinguishes a mature detection engineering practice?

Detections in version control with review, mapped to ATT&CK with coverage tracking, unit-tested against sample logs, measured on fidelity (true-positive rate) with tuning owners, deployed via pipeline not portal, and retired when stale. Alerts are treated as a product with SLOs for the SOC consumer, not an accumulating pile of templates.

## Certification alignment

- SC-200 - Configure Sentinel, author detections, and respond to threats
- SC-100 - Design security operations strategy
- AZ-500 - Configure security monitoring and Defender for Cloud

## References

- Microsoft Learn: Sentinel documentation - analytics rules, automation, data tiers
- Microsoft Learn: Defender XDR incident correlation
- Kusto Query Language reference and Sentinel GitHub detections repository

## Suggested video search

Microsoft Sentinel KQL analytics rules Defender XDR SOC operations

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
