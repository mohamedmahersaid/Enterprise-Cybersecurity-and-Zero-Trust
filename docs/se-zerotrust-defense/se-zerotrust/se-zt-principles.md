---
id: 'se-zt-principles'
title: 'Zero Trust Principles & Conditional Access'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Zero Trust & Microsoft Security Stack'
branch: 'Zero Trust Architecture'
---

# Zero Trust Principles & Conditional Access

**Level:** Advanced
**Tree:** [Zero Trust & Microsoft Security Stack](../README.md)
**Branch:** [Zero Trust Architecture](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Zero Trust and Conditional Access

Zero Trust replaces perimeter thinking with three operating principles: **verify explicitly** (authenticate and authorize on every access using all available signals), **least privilege** (just-in-time, just-enough access), and **assume breach** (segment, encrypt, monitor as if the attacker is already inside). NIST SP 800-207 formalizes the model: a **policy decision point** evaluates subject, device, and context against policy; **policy enforcement points** gate each resource access. Identity becomes the primary control plane because network location no longer implies trust.

In the Microsoft stack, **Entra Conditional Access (CA)** is that policy engine. Each policy is an if-then statement over signals — user/group, application, device compliance (from Intune), sign-in and user risk (from Identity Protection), location, client app — yielding grant controls (require MFA, require compliant device, require phishing-resistant authentication) or session controls (sign-in frequency, app-enforced restrictions). A sound enterprise baseline: require phishing-resistant MFA for administrators, block legacy authentication tenant-wide, require compliant devices for corporate apps, require MFA for all users with risk-based step-up, and restrict admin portals to PAWs or compliant devices. Every tenant should also protect against lockout with **break-glass accounts** excluded from all policies, monitored for use.

Rollout discipline matters as much as policy design: use **report-only mode** to measure impact before enforcement, stage by ring, and review the sign-in log's CA evaluation detail for every unexpected block. Pair CA with **PIM** for standing-privilege elimination and **access reviews** for recertification. The architecture extends beyond identity: microsegmentation, private endpoints, and end-to-end encryption implement assume-breach at the network and data pillars — Conditional Access is the front door of Zero Trust, not the whole house.

## Architecture and flow

```mermaid
flowchart TD
  U[User + Device] --> SIG[Signals: identity, device compliance, location, risk]
  SIG --> PDP[Policy Decision: Conditional Access]
  PDP -->|grant + MFA| APP[Application / Resource]
  PDP -->|require compliant device| APP
  PDP -->|block| DENY[Access Denied]
  RISK[Identity Protection risk engine] --> SIG
  INTUNE[Intune compliance] --> SIG
  PDP --> SESS[Session controls: sign-in frequency, CAE]
  BG[Break-glass accounts - excluded, monitored] -.-> PDP
```

## Commands

### Command 1

Export all Conditional Access policies via Graph for review

```text
az rest --method GET --url 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' --resource-type ms-graph
```

### Command 2

List CA policies and whether they are enabled, disabled, or report-only

```text
Get-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State | Sort-Object State
```

### Command 3

Find recent sign-ins blocked by Conditional Access

```text
Get-MgAuditLogSignIn -Filter "conditionalAccessStatus eq 'failure'" -Top 25 | Select-Object UserPrincipalName, AppDisplayName, CreatedDateTime
```

### Command 4

Verify break-glass account usage (should normally be empty)

```text
Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'breakglass1@corp.onmicrosoft.com'"
```

## Automation scripts

### Export-CaPolicyBaseline.ps1

```powershell
# Exports Conditional Access policies to JSON for git-based change tracking
[CmdletBinding()]
param(
    [string]$OutDir = ".\ca-baseline"
)
$ErrorActionPreference = 'Stop'
try {
    Connect-MgGraph -Scopes 'Policy.Read.All' -NoWelcome
    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
    $policies = Get-MgIdentityConditionalAccessPolicy -All
    if (-not $policies) { Write-Warning 'No CA policies found.'; return }
    foreach ($p in $policies) {
        $safe = ($p.DisplayName -replace '[^\w\-]', '_')
        $p | ConvertTo-Json -Depth 12 | Out-File -FilePath (Join-Path $OutDir "$safe.json") -Encoding utf8
    }
    $summary = $policies | Group-Object State | ForEach-Object { "$($_.Name): $($_.Count)" }
    Write-Host ("Exported {0} policies. States - {1}" -f $policies.Count, ($summary -join ', '))
}
catch {
    Write-Error "Export failed: $($_.Exception.Message)"
    exit 1
}
```

## Lab

**Objective:** Implement a Zero Trust identity baseline in a test tenant with staged, report-only-first rollout.

### Steps

1. Create two break-glass cloud-only accounts with phishing-resistant credentials; document and exclude them from all policies.
2. Create a report-only policy requiring MFA for all users on all apps.
3. Create a policy blocking legacy authentication protocols.
4. Create an admin policy requiring phishing-resistant MFA for directory roles.
5. Review report-only results in sign-in logs after generating test sign-ins, then enable the policies.
6. Attempt legacy auth (IMAP basic) and a non-MFA admin sign-in; confirm both are blocked with the expected CA policy named in the log.

### Validation

Sign-in log shows reportOnlySuccess/reportOnlyFailure entries before enforcement.,Legacy auth attempt shows failure with the blocking policy identified.,Break-glass sign-in bypasses all policies and triggers the configured alert.

## Operational automation

## Policy as code for identity

- Manage CA policies declaratively (Microsoft Graph API via Terraform azuread provider or M365DSC); PRs and review replace portal edits.
- Alert on any CA policy change and any break-glass usage via Sentinel analytics rules on AuditLogs/SignInLogs.
- Weekly drift job compares exported policies against the git baseline and opens issues on mismatch.
- Auto-generate a coverage matrix: users/apps not protected by MFA policies reported to the identity team.

## Troubleshooting

### Scenario 1: Users locked out after enabling a new CA policy

**Likely cause:** Policy scoped too broadly, excluded groups misconfigured, or all-cloud-apps policy caught the Intune enrollment flow

**Resolution:** Use the What If tool and sign-in log CA details to identify the blocking policy; add proper exclusions (break-glass, service accounts with alternatives) and stage via report-only next time

### Scenario 2: MFA prompt fatigue and users approving attacker pushes

**Likely cause:** Simple push approval without context enables MFA-fatigue attacks

**Resolution:** Enable number matching and additional context (Authenticator), move admins to phishing-resistant methods (FIDO2/passkeys), and add risk-based sign-in frequency

### Scenario 3: Service accounts break when legacy auth is blocked

**Likely cause:** Scripts using basic auth protocols (SMTP/IMAP/POP or older PowerShell modules)

**Resolution:** Inventory legacy-auth sign-ins from logs before enforcement, migrate workloads to OAuth (Graph, modern modules, app registrations), and use per-app exceptions only with expiry

## Interview questions

### 1. Summarize Zero Trust in operational terms, beyond the slogan.

Every access request is authenticated, authorized, and encrypted per session using identity, device, and context signals — regardless of network origin. Standing privilege is replaced by JIT elevation; the network is segmented assuming compromise; and telemetry from every layer feeds continuous verification. Practically: strong identity + device compliance + conditional policy + microsegmentation + pervasive monitoring.

### 2. How does Conditional Access implement NIST 800-207 concepts?

CA is the policy engine/administrator (decision point): it aggregates signals — user, group, app, device compliance, risk scores, location — and issues per-session decisions enforced at the token issuance point. Resources behind Entra-integrated auth make the token gate the enforcement point. Continuous Access Evaluation extends this toward mid-session revocation.

### 3. Why are break-glass accounts essential and how are they secured?

A misconfigured CA policy or an MFA service outage can lock every administrator out of the tenant. Break-glass accounts are excluded from CA, use phishing-resistant credentials stored under physical control, have no standing role assignments beyond what recovery needs, and any sign-in fires a high-severity alert — usage should be a documented incident.

### 4. What is the correct rollout process for a restrictive CA policy in a 50,000-user tenant?

Model with the What If tool, deploy in report-only mode for one to two weeks, analyze the report-only outcomes in sign-in logs for false blocks, remediate exclusions, then enforce by rings (pilot, IT, department waves) with rollback being a one-click disable. Communication and helpdesk readiness are part of the deployment, not afterthoughts.

## Certification alignment

- SC-100 - Design a Zero Trust strategy and architecture
- SC-300 - Plan and implement Conditional Access
- AZ-305 - Design authentication and authorization solutions

## References

- NIST SP 800-207 Zero Trust Architecture
- Microsoft Learn: Conditional Access design and templates
- Microsoft Zero Trust adoption framework (RaMP)

## Suggested video search

Zero Trust conditional access design NIST 800-207 Entra deep dive

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
