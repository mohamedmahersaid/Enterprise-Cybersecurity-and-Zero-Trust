---
id: 'se-entra-token-theft'
title: 'Entra ID Attack Paths: Token Theft, Consent Phishing and MFA Bypass'
level: 'Expert'
forest: 'Cybersecurity'
tree: 'Entra ID Attack Paths and Hardening'
branch: 'Cloud Identity Compromise and Defence'
---

# Entra ID Attack Paths: Token Theft, Consent Phishing and MFA Bypass

**Level:** Expert
**Tree:** [Entra ID Attack Paths and Hardening](../README.md)
**Branch:** [Cloud Identity Compromise and Defence](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Entra ID Attack Paths: Token Theft, Consent Phishing and MFA Bypass

Multi-factor authentication substantially raised the cost of password attacks, so attackers moved past authentication entirely. The dominant cloud identity attacks now target what happens **after** a successful sign-in.

## Token theft bypasses authentication rather than defeating it

After sign-in, the user holds tokens - a refresh token and access tokens - that prove the session already passed every check. An attacker who steals those never needs the password or the second factor, because the authentication already happened.

Theft routes are mundane: **infostealer malware** scraping browser cookies and token caches, an **adversary-in-the-middle proxy** relaying a genuine sign-in page and capturing the resulting session cookie, or a malicious browser extension.

This is why MFA alone is no longer sufficient, and why the defences that matter are ones that constrain the token: **token binding to a device**, **continuous access evaluation** so a risk signal revokes an in-flight session, **shorter session lifetimes**, and **compliant-device requirements** so a stolen token replayed from an unmanaged machine fails a condition the attacker cannot satisfy.

## Consent phishing steals authorisation, not credentials

A consent phishing attack invites a user to authorise an application. The consent page is genuine, hosted by Microsoft, and the user does authenticate legitimately - so nothing about the flow looks fraudulent, and MFA is completed correctly.

What the user grants is **delegated permission** to an attacker-controlled application: read their mail, read files, send as them. The attacker then holds a refresh token and retains access **even after a password reset**, because no credential was involved. Password reset is the standard incident response and it does not work here, which is what makes this attack particularly effective.

The controls are **restricting user consent** to verified publishers and low-impact permissions, an **admin consent workflow** for anything beyond that, and reviewing **existing consent grants** - because grants made before the restriction remain in force.

## Device code phishing abuses a legitimate flow

The device code flow exists for input-constrained devices. An attacker initiates it, sends the user a genuine Microsoft code prompt, and the user authenticates - handing the resulting tokens to the attacker. Because every component is legitimate, it is hard to distinguish from normal use, which is why the flow should be **restricted to where it is actually needed** rather than left broadly enabled.

## Conditional Access gaps are usually exclusions, not missing policy

Most bypasses exploit something deliberately excluded. Break-glass accounts excluded from MFA are the obvious target. **Legacy authentication protocols** that cannot present a second factor are another, which is why blocking them is high-value. Policies scoped to specific applications leave everything unscoped uncovered, and a **report-only** policy that was never promoted to enforcement provides no protection while appearing in the policy list.

## Detection focuses on session anomalies rather than failed sign-ins

Because these attacks produce successful authentications, alerting on failures misses them. The useful signals are **impossible travel**, a **token used from a different device or address than it was issued to**, **new consent grants**, and **anomalous application usage**.

## Architecture and flow

```mermaid
flowchart TD
    A["MFA raised the cost of password attacks"] --> B["Attackers moved PAST authentication"]
    B --> C[TOKEN THEFT]
    B --> D[CONSENT PHISHING]
    B --> E[DEVICE CODE PHISHING]
    C --> F["Steal refresh/access tokens after sign-in"]
    F --> G["Session already passed every check"]
    G --> H["No password or second factor needed"]
    C --> I["Routes: infostealer, AiTM proxy, malicious extension"]
    F --> J["Defences constrain the TOKEN, not the login"]
    J --> K["Token binding to device"]
    J --> L["Continuous access evaluation - revoke in-flight"]
    J --> M["Compliant-device requirement"]
    D --> N["User authenticates LEGITIMATELY, MFA completed"]
    N --> O["Consent page is genuine, hosted by Microsoft"]
    O --> P["Grants delegated permission to attacker app"]
    P --> Q["Attacker holds refresh token"]
    Q --> R["SURVIVES PASSWORD RESET - no credential involved"]
    R --> S["Standard IR response does not work"]
    E --> T["Legitimate flow for input-constrained devices"]
    T --> U["Every component genuine - hard to distinguish"]
    V[CA bypass is usually an EXCLUSION] --> W["Break-glass accounts"]
    V --> X["Legacy auth that cannot present MFA"]
    V --> Y["Report-only policy never promoted"]
    Z[Detection] --> AA["These produce SUCCESSFUL sign-ins"]
    AA --> AB["Alerting on failures misses them entirely"]
```

## Commands

### Command 1

Existing delegated consent grants - the persistence mechanism after consent phishing

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" --query "value[].{client:clientId,scope:scope}"
```

### Command 2

Whether ordinary users can consent to applications at all

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/policies/authorizationPolicy" --query "defaultUserRolePermissions.permissionGrantPoliciesAssigned"
```

### Command 3

Risk detections including token anomalies, which are the signals that matter here

```text
az rest --method GET --uri "https://graph.microsoft.com/beta/identityProtection/riskDetections" --query "value[].{type:riskEventType,user:userPrincipalName,level:riskLevel}"
```

### Command 4

SUCCESSFUL sign-ins - these attacks succeed, so failure-based alerting misses them

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=status/errorCode eq 0" --query "value[].{user:userPrincipalName,app:appDisplayName,ip:ipAddress}"
```

### Command 5

Policy states - a report-only policy protects nothing while appearing in the list

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" --query "value[].{name:displayName,state:state}"
```

### Command 6

Excluded users, which is where most Conditional Access bypasses actually live

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" --query "value[].conditions.users.excludeUsers"
```

### Command 7

Accounts without MFA registered, which legacy authentication paths can still reach

```text
az rest --method GET --uri "https://graph.microsoft.com/beta/reports/authenticationMethods/userRegistrationDetails" --query "value[].{user:userPrincipalName,mfa:isMfaRegistered}" -o tsv | grep -i false
```

### Command 8

Revoke a malicious consent grant - the step a password reset does not perform

```text
az rest --method DELETE --uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/GRANT_ID"
```

## Automation scripts

### Entra ID consent grant and CA exclusion auditor

```bash
#!/usr/bin/env bash
# Audits the two things that actually enable cloud identity compromise: standing
# consent grants that survive password resets, and Conditional Access exclusions.
set -uo pipefail
rc=0

command -v az >/dev/null 2>&1 || { echo "azure cli not installed"; exit 2; }

echo "== can ordinary users consent to applications? =="
pol=$(az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/policies/authorizationPolicy" 2>/dev/null || echo "")

if printf %s "$pol" | grep -q "ManagePermissionGrantsForSelf.microsoft-user-default-legacy"; then
  echo "  RISK: legacy default - users can consent broadly"
  echo "        consent phishing grants an attacker app delegated access to mail and files"
  echo "        and the resulting refresh token SURVIVES A PASSWORD RESET"
  rc=1
else
  echo "  user consent appears restricted"
fi

echo
echo "== existing delegated consent grants =="
grants=$(az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" 2>/dev/null || echo "")

total=$(printf %s "$grants" | grep -o "\"clientId\"" | grep -c . || true)
echo "  total grants: ${total:-0}"

# High-impact scopes are the ones worth reviewing by hand.
for scope in Mail.Read Mail.ReadWrite Mail.Send Files.ReadWrite.All Directory.ReadWrite.All User.ReadWrite.All; do
  n=$(printf %s "$grants" | grep -c "$scope" || true)
  [ "${n:-0}" -gt 0 ] && {
    echo "    ${scope}: ${n} grant(s)"
    rc=1
  }
done
echo "  NOTE: grants made BEFORE consent was restricted remain in force"

echo
echo "== Conditional Access policy state =="
cap=$(az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" 2>/dev/null || echo "")

enabled=$(printf %s "$cap" | grep -o "\"state\":\"enabled\"" | grep -c . || true)
reportonly=$(printf %s "$cap" | grep -o "\"state\":\"enabledForReportingButNotEnforced\"" | grep -c . || true)
disabled=$(printf %s "$cap" | grep -o "\"state\":\"disabled\"" | grep -c . || true)

echo "  enabled: ${enabled:-0}   report-only: ${reportonly:-0}   disabled: ${disabled:-0}"

if [ "${reportonly:-0}" -gt 0 ]; then
  echo "  WARN: ${reportonly} report-only policy(ies) enforce NOTHING"
  echo "        they appear in the policy list and provide no protection"
  rc=1
fi

echo
echo "== exclusions - where bypasses actually live =="
excl=$(printf %s "$cap" | grep -o "\"excludeUsers\":\[[^]]*\]" | grep -vc "\[\]" || true)
echo "  policies with user exclusions: ${excl:-0}"
[ "${excl:-0}" -gt 0 ] && {
  echo "    every exclusion is a bypass by design - confirm each is a break-glass"
  echo "    account that is monitored, and not a convenience exemption"
  rc=1
}

echo
echo "== legacy authentication =="
echo "  legacy protocols cannot present a second factor, so they bypass MFA entirely"
echo "  blocking them is one of the highest-value Conditional Access policies available"
exit $rc
```

## Lab

**Objective:** Demonstrate that a stolen token bypasses MFA, that consent phishing survives a password reset, and that continuous evaluation is what closes both.

### Steps

1. Sign in normally with MFA enforced and capture the resulting session token from the browser.
2. Replay that token from a different browser or machine and confirm access is granted without any password or MFA prompt.
3. Apply a Conditional Access policy requiring a compliant device, replay the token from a non-compliant machine, and confirm it now fails.
4. Register a test application requesting delegated mail permissions, have a test user consent to it, and confirm the application can read mail using its refresh token.
5. Reset that user password, then confirm the application still has access - demonstrating that the standard incident response does not revoke consent.
6. Revoke the consent grant explicitly, confirm access stops, then enable continuous access evaluation and confirm a risk signal terminates an in-flight session.

### Validation

You have bypassed MFA with a stolen token and closed it with device compliance, and shown that consent-based access survives a password reset until the grant itself is revoked.

## Operational automation

## Automating cloud identity defence

**Restrict user consent and run an admin consent workflow.** Consent phishing produces an entirely legitimate-looking flow in which the user authenticates correctly and completes MFA, so user awareness is a weak control - the mechanism has to be restricted rather than explained.

**Revoke consent grants during incident response, because a password reset does not.** The attacker holds a refresh token obtained through authorisation rather than a credential, so the standard response leaves access intact.

**Require compliant devices and enable continuous access evaluation.** A stolen token proves authentication already succeeded, so the controls that work are the ones a replaying attacker cannot satisfy - device state - and the ones that shorten the window.

**Alert on successful sign-in anomalies, not failures.** These attacks all produce successful authentications, so failure-based alerting misses them entirely; the useful signals are impossible travel, token replay from a new address, and new consent grants.

## Troubleshooting

### Scenario 1: An attacker retained mailbox access after the user password was reset

**Likely cause:** Access was obtained through a consent grant to a malicious application, which holds a refresh token independent of the user credential

**Resolution:** Revoke the OAuth permission grant and the application service principal explicitly; password reset does not affect consent-based access

### Scenario 2: An account was compromised despite MFA being enforced

**Likely cause:** A session token was stolen and replayed, so authentication was never attempted - the session had already passed MFA

**Resolution:** Require compliant devices so a replayed token fails a condition the attacker cannot meet, and enable continuous access evaluation to shorten the window

### Scenario 3: A Conditional Access policy exists but did not apply during an incident

**Likely cause:** The policy is in report-only state, or the account was in an exclusion group

**Resolution:** Promote report-only policies to enabled after validating impact, and audit every exclusion to confirm it is a monitored break-glass account

### Scenario 4: Sign-in alerting produced nothing during a confirmed compromise

**Likely cause:** Alerting is based on failed sign-ins, but token theft and consent phishing both produce successful authentications

**Resolution:** Alert on successful sign-in anomalies - impossible travel, new device or address for an existing token, and newly created consent grants

## Interview questions

### 1. Why is MFA no longer sufficient on its own?

Because the dominant attacks no longer target authentication at all - they target what exists after authentication succeeds. Once a user signs in, they hold tokens that prove the session already passed every check including MFA. An attacker who steals those tokens, through infostealer malware scraping the browser token cache or an adversary-in-the-middle proxy that relays a genuine sign-in page and captures the session cookie, never needs the password or the second factor, because from the platform perspective authentication already happened correctly. MFA raised the cost of password attacks enormously, and the result was that attackers moved past that step rather than trying to defeat it. That changes which controls matter: the effective defences are the ones that constrain the token rather than the login. Requiring a compliant device means a replayed token fails a condition the attacker cannot satisfy from their own machine. Continuous access evaluation means a risk signal can revoke a session in flight rather than waiting for expiry. Token binding ties the token to the device it was issued to. Shorter session lifetimes reduce how long a theft is useful. None of those are about making authentication stronger, because authentication was not the weak point.

### 2. Why does a password reset fail to remediate consent phishing?

Because no credential was ever involved in the attacker access path. In consent phishing the user is invited to authorise an application, and everything about the flow is legitimate - the consent page is genuine and hosted by Microsoft, the user authenticates properly, MFA is completed correctly. What the user grants is delegated permission to an attacker-controlled application: read my mail, read my files, send as me. The attacker then holds a refresh token issued to that application, and refresh tokens are not tied to the user password. So the standard first move in incident response - reset the password, force re-authentication - does nothing at all here. The application keeps refreshing its access and the attacker retains mailbox access while everyone believes the incident is contained, which is what makes this attack so effective in practice. Remediation requires explicitly revoking the OAuth permission grant and the application service principal. The preventive control is restricting user consent so ordinary users cannot grant anything beyond low-impact permissions to verified publishers, with an admin consent workflow for the rest - and importantly, auditing grants that already exist, because restricting consent going forward does not remove grants made before the restriction.

### 3. Where do Conditional Access bypasses usually come from?

From exclusions rather than from missing policies. Most organisations that have invested in Conditional Access have reasonable policies; what gets exploited is what was deliberately carved out of them. Break-glass accounts excluded from MFA are the obvious example and a legitimate need, but they become the highest-value target in the tenant and are frequently not monitored closely enough to justify that exposure. Legacy authentication protocols are another - they cannot present a second factor at all, so any path still permitting them bypasses MFA entirely regardless of what policy says, which is why blocking legacy auth is consistently one of the highest-value single policies available. Then there are scope gaps: a policy applied to specific named applications leaves everything not named uncovered, and as new applications are added they are outside it by default. And report-only policies are a particular trap, because they appear in the policy list and look like protection while enforcing nothing - a policy created for impact assessment and never promoted is functionally absent. So the productive audit is not does a policy exist, it is which identities, protocols and applications fall outside every enabled policy.

## Certification alignment

- Microsoft SC-300 - Identity and Access Administrator
- Microsoft SC-200 - Security Operations Analyst
- Microsoft SC-100 - Cybersecurity Architect Expert
- CISSP - identity and access management domain

## References

- Microsoft documentation - Token theft playbook and mitigations
- Microsoft documentation - Illicit consent grant attack investigation
- Microsoft documentation - Continuous access evaluation
- MITRE ATT&CK - Steal Application Access Token (T1528) and Steal Web Session Cookie (T1539)

## Suggested video search

Entra ID token theft AiTM adversary in the middle consent phishing device code phishing conditional access bypass continuous access evaluation tutorial

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
