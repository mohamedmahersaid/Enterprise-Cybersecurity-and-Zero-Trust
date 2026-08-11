---
id: 'se-awareness-insider-risk'
title: 'Security Awareness & Insider Risk'
level: 'Intermediate'
forest: 'Cybersecurity'
tree: 'Endpoint, Email & Human Layer'
branch: 'Security Awareness & Third-Party Risk'
---

# Security Awareness & Insider Risk

**Level:** Intermediate
**Tree:** [Endpoint, Email & Human Layer](../README.md)
**Branch:** [Security Awareness & Third-Party Risk](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Security Awareness and Insider Risk

Security awareness has moved from annual compliance-checkbox training toward continuous, behavior-driven programs measured by outcomes (phishing simulation click/report rates, time-to-report) rather than completion percentages, since completing a training module is a weak proxy for actual behavior change.

Effective phishing simulation programs are calibrated, not punitive: difficulty should scale realistically to current threat trends, results should feed targeted just-in-time coaching for repeat clickers rather than public shaming, and simulation content must be clearly distinguishable from legal/HR liability (never simulate topics like layoffs or benefits changes, which erodes trust in real organizational communication).

**Insider risk** is a distinct discipline from awareness: it addresses both malicious insiders (a departing employee exfiltrating data, a disgruntled employee sabotaging systems) and unintentional insider risk (well-meaning employees mishandling sensitive data through ignorance or convenience-seeking workarounds). Insider risk programs correlate signals across HR events (resignation, performance issues), data movement (mass downloads, unusual external sharing), and endpoint/DLP telemetry, generating a risk score rather than any single indicator triggering an investigation alone — an over-index on any single signal produces high false-positive rates and morale-damaging false accusations.

Governance is critical: insider risk programs must operate under close legal/HR partnership with clearly defined, narrowly scoped data collection, strict access controls limiting who can view flagged user activity, and jurisdiction-aware privacy compliance (works councils, GDPR, employee monitoring laws vary significantly by region) — an insider risk program perceived as indiscriminate surveillance destroys the trust culture it depends on to function.

## Architecture and flow

```mermaid
flowchart TD
  A[HR Signal: resignation notice] --> D[Insider Risk Score]
  B[Data Movement: mass download, external share] --> D
  C[Endpoint/DLP Telemetry] --> D
  D -->|score exceeds threshold| E[Legal/HR reviewed investigation]
  D -->|below threshold| F[No action, avoid single-signal trigger]
  G[Phishing Simulation] --> H{Clicked?}
  H -->|yes, repeat| I[Targeted just-in-time coaching]
  H -->|reported| J[Positive reinforcement + detection tuning feed]
```

## Commands

### Command 1

List connected data sources feeding an insider risk / UEBA analytics workspace

```text
az sentinel data-connector list --resource-group <rg> --workspace-name <ws>
```

### Command 2

Retrieve DLP policy match details across the tenant for a reporting period, feeding insider risk signal correlation

```text
Get-DlpDetailReport -StartDate 2026-07-01 -EndDate 2026-07-21
```

### Command 3

List insider risk alert policies and whether each is actually enabled - a disabled policy generates no signal and looks identical to one that found nothing

```text
Get-ProtectionAlert | Where-Object { $_.Category -eq 'InsiderRiskManagement' } | Select-Object Name,Severity,Disabled
```

### Command 4

List attack simulation training campaigns, which is the awareness half of this topic rather than the monitoring half

```text
az rest --method get --url "https://graph.microsoft.com/v1.0/security/attackSimulation/simulations" --query "value[].{Name:displayName,Status:status,Launched:launchDateTime}" -o table
```

### Command 5

Identify who actually clicked in a simulation, since a completion rate measures attendance and a click rate measures susceptibility

```text
az rest --method get --url "https://graph.microsoft.com/v1.0/security/attackSimulation/simulations/<id>/report/simulationUsers" --query "value[?clickedPayload].userName"
```

## Automation scripts

### insider_risk_scorer.py

```python
def score_user(signals: dict) -> int:
    score = 0
    if signals.get('resignation_submitted'):
        score += 30
    if signals.get('mass_download_last_7d', 0) > 500:
        score += 25
    if signals.get('external_share_spike'):
        score += 20
    if signals.get('after_hours_access_anomaly'):
        score += 15
    if signals.get('dlp_policy_matches', 0) > 3:
        score += 20
    return min(score, 100)

def triage(score: int) -> str:
    if score >= 60:
        return 'Escalate to Legal/HR reviewed investigation'
    if score >= 30:
        return 'Monitor: elevated but below investigation threshold'
    return 'No action'

if __name__ == '__main__':
    example = {'resignation_submitted': True, 'mass_download_last_7d': 800, 'dlp_policy_matches': 5}
    s = score_user(example)
    print(f'Score: {s} -> {triage(s)}')
```

## Lab

**Objective:** Design a multi-signal insider risk scoring model and a phishing simulation coaching workflow that avoids single-signal false positives and punitive framing.

### Steps

1. Define at least four distinct signal categories (HR, data movement, endpoint/DLP, access anomaly) contributing to a risk score
2. Set an investigation threshold requiring multiple correlated signals, not any single indicator alone
3. Draft an escalation workflow requiring legal/HR sign-off before any user activity review
4. Design a phishing simulation coaching flow for repeat clickers that is educational, not punitive
5. Document data access restrictions: who can view flagged user details and under what approval

### Validation

Scoring model requires correlated multi-signal evidence before triggering investigation, avoiding single-signal triggers,Escalation workflow includes mandatory legal/HR review before any user-level investigation proceeds,Coaching workflow for repeat phishing clickers is documented as supportive/educational, not disciplinary by default

## Operational automation

Automate multi-signal correlation into a single risk score feeding a case management queue reviewed only by authorized, legally-briefed investigators, rather than exposing raw signals broadly. Automate phishing simulation cadence and targeted coaching assignment for repeat clickers, and automatically suppress simulations during sensitive organizational events (layoffs, major incidents) to protect trust.

## Troubleshooting

### Scenario 1: Insider risk program triggers frequent false accusations, damaging trust

**Likely cause:** Investigations are triggered on a single signal (e.g. one large download) without correlation across multiple independent indicators

**Resolution:** Require a correlated risk score crossing a defined threshold across multiple signal categories before any investigation is opened

### Scenario 2: Phishing simulation program causes employees to distrust legitimate company emails

**Likely cause:** Simulations used realistic but sensitive topics (layoffs, benefits changes) blurring the line with real communications

**Resolution:** Establish a strict content policy excluding sensitive HR/legal topics from simulation content

### Scenario 3: Security team cannot access insider risk case data when legitimately needed

**Likely cause:** Access controls were either too loose (privacy/legal risk) or too strict (operational bottleneck) without a clear approval workflow

**Resolution:** Define a documented access-approval process with legal/HR co-sign-off, balancing operational need against employee privacy protections

## Interview questions

### 1. Why should insider risk investigations require multiple correlated signals rather than one?

Any single signal (a large download, an after-hours login) has many benign explanations, so acting on it alone produces high false-positive rates and can result in damaging, unwarranted accusations; requiring correlation across independent signal categories substantially improves precision.

### 2. Why is completion rate a weak metric for security awareness training effectiveness?

Completing a training module measures exposure to content, not behavior change; outcome metrics like phishing simulation click rate, report rate, and time-to-report directly measure whether the training actually influences real user behavior.

### 3. What governance safeguards should an insider risk program have given its sensitivity?

Close legal/HR partnership, narrowly scoped and documented data collection, strict role-based access to flagged user activity, and compliance with region-specific employee monitoring and privacy law, since a program perceived as indiscriminate surveillance undermines the organizational trust it depends on.

## Certification alignment

- SC-100 - Security operations and governance strategy
- SC-200 - Insider risk investigation

## References

- Microsoft Purview Insider Risk Management documentation
- SANS Security Awareness Report
- CERT Insider Threat Center guidance

## Suggested video search

insider risk management security awareness phishing simulation program

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
