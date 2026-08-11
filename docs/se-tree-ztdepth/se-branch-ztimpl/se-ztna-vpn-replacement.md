---
id: 'se-ztna-vpn-replacement'
title: 'ZTNA Replacing VPN: Device Trust, Continuous Evaluation and Brokered Application Access'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Zero Trust Implementation and Cloud Identity Attack Paths'
branch: 'Microsegmentation and ZTNA in Practice'
---

# ZTNA Replacing VPN: Device Trust, Continuous Evaluation and Brokered Application Access

**Level:** Advanced
**Tree:** [Zero Trust Implementation and Cloud Identity Attack Paths](../README.md)
**Branch:** [Microsegmentation and ZTNA in Practice](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# ZTNA Replacing VPN: Device Trust, Continuous Evaluation and Brokered Application Access

A traditional remote-access VPN authenticates a user once and then places their device **on the network**. Zero Trust Network Access replaces that with brokered, per-application access evaluated continuously.

## The structural problem with VPN

VPN grants network reachability rather than application access. Once connected, the device can reach whatever the network segment permits, which is usually far more than the user needs - so a compromised laptop becomes a foothold inside the network with broad reachability.

Authentication is also a **point-in-time event**. The check happens at connection, and the session then persists for hours regardless of what changes afterwards - the device falling out of compliance, the user credentials being flagged, the session being hijacked.

## ZTNA inverts the model

Access is **brokered per application** rather than granted to a network. The user connects to a broker, the broker evaluates identity, device posture and context, and then proxies the connection to that specific application. The device never joins the network, so there is nothing to move laterally across.

This also enables **application invisibility**: internal applications need no public listener, because the broker connects outward and stitches sessions together. An application that cannot be reached cannot be scanned or attacked directly, which removes a large class of exposure.

## Device trust is what distinguishes it from a proxy with SSO

If access depends only on identity, ZTNA is a nicer VPN. The additional signal is **device posture** - is it managed, encrypted, patched, running required protection, not jailbroken.

This is also where deployments strain in practice: contractors, personal devices and unmanaged systems cannot always meet the posture bar, and the honest options are limiting them to lower-sensitivity applications, providing managed devices, or brokering into an isolated environment rather than the real one. Simply exempting them recreates the VPN problem while claiming ZTNA.

## Continuous evaluation is the substantive change

The genuinely different property is that access is re-evaluated **during** a session, not just at its start. If the device falls out of compliance, risk signals rise, or the user location changes implausibly, access can be revoked mid-session.

This narrows the window a stolen session token is useful for, which matters because token theft has become a common way to bypass strong authentication entirely - the attacker never needs the password or the second factor if they can replay a valid session.

## What ZTNA does not solve

It handles user-to-application access. It does **not** address workload-to-workload traffic, which is microsegmentation, and it does not protect an application from an authorised user who is malicious or compromised in a way posture checks cannot see. The broker also becomes critical infrastructure and a high-value target: if it is unavailable, nobody works, and if it is compromised, it is positioned in front of every application behind it.

## Migration is rarely a cutover

Most organisations run both for a period, moving applications behind the broker in order of suitability - web applications first, then thick clients, with legacy protocols often last or never. The failure is leaving the VPN running indefinitely as a fallback, because an alternative path with the old properties means the old exposure remains.

## Architecture and flow

```mermaid
flowchart TD
    A[Traditional VPN] --> B["Authenticates once, puts the device ON THE NETWORK"]
    B --> C["Reaches whatever the segment permits - usually far more than needed"]
    C --> D["Compromised laptop = foothold with broad reachability"]
    A --> E["Auth is POINT-IN-TIME"]
    E --> F["Session persists for hours regardless of what changes"]
    G[ZTNA] --> H["Brokered PER APPLICATION, not to a network"]
    H --> I["Broker evaluates identity + device posture + context"]
    I --> J["Proxies to that specific application"]
    J --> K["Device never joins the network - nothing to move across"]
    H --> L["Application INVISIBILITY - no public listener needed"]
    L --> M["Cannot be scanned or attacked directly"]
    N[Device trust] --> O["Managed, encrypted, patched, protected, not jailbroken"]
    O --> P["Without it, ZTNA is just a nicer VPN"]
    N --> Q["Strain: contractors and unmanaged devices cannot meet the bar"]
    Q --> R["Exempting them recreates the VPN problem under a new name"]
    S[CONTINUOUS EVALUATION] --> T["Re-evaluated DURING the session, not only at start"]
    T --> U["Posture drops or risk rises = revoke mid-session"]
    U --> V["Narrows the window a STOLEN TOKEN is useful"]
    V --> W["Token theft bypasses strong auth entirely - no password needed"]
    X[Does NOT solve] --> Y["Workload-to-workload - that is microsegmentation"]
    X --> Z["Broker is critical infra and a high-value target"]
```

## Commands

### Command 1

Confirm the identity context an access broker would evaluate

```text
az ad signed-in-user show --query "{upn:userPrincipalName,id:id}"
```

### Command 2

Conditional access policies, the evaluation layer in a Microsoft-based ZTNA design

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" --query "value[].{name:displayName,state:state}"
```

### Command 3

Device compliance state, the posture signal that distinguishes ZTNA from SSO alone

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices" --query "value[].{name:deviceName,compliance:complianceState}"
```

### Command 4

Risk signals that should drive continuous evaluation during a session

```text
az rest --method GET --uri "https://graph.microsoft.com/beta/identityProtection/riskyUsers" --query "value[].{user:userPrincipalName,level:riskLevel}"
```

### Command 5

Remaining VPN gateways - a live fallback path preserves the exposure ZTNA removed

```text
az network vnet-gateway list --query "[].{name:name,type:gatewayType,sku:sku.name}" -o table
```

### Command 6

Sign-in records showing which applications are actually accessed and how

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$top=20" --query "value[].{user:userPrincipalName,app:appDisplayName,status:status.errorCode}"
```

### Command 7

Routing table on a client - a VPN adds broad routes, ZTNA should not

```text
netstat -rn | head -20
```

### Command 8

Whether an internal application is reachable without the broker, which it should not be

```text
curl -s -o /dev/null -w "%{http_code}" https://internal-app.example.com
```

## Automation scripts

### ZTNA readiness and VPN fallback auditor

```bash
#!/usr/bin/env bash
# Checks whether ZTNA is genuinely replacing VPN or merely running alongside it,
# and whether device posture is actually part of the access decision.
set -uo pipefail
rc=0

command -v az >/dev/null 2>&1 || { echo "azure cli not installed"; exit 2; }

echo "== remaining VPN paths =="
gw=$(az network vnet-gateway list --query "length([?gatewayType==\"Vpn\"])" -o tsv 2>/dev/null || echo 0)
echo "  VPN gateways still deployed: ${gw:-0}"

if [ "${gw:-0}" -gt 0 ]; then
  echo "  NOTE: a live VPN fallback preserves the exposure ZTNA was meant to remove"
  echo "        an alternative path with the old properties means the old risk remains"
  rc=1
fi

echo
echo "== is device posture part of the decision? =="
policies=$(az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" 2>/dev/null || echo "")

if [ -z "${policies:-}" ]; then
  echo "  could not read conditional access policies"
else
  enabled=$(printf %s "$policies" | grep -o "\"state\":\"enabled\"" | grep -c . || true)
  compliant=$(printf %s "$policies" | grep -c "compliantDevice" || true)
  mfa=$(printf %s "$policies" | grep -c "mfa" || true)

  echo "  enabled policies: ${enabled:-0}"
  echo "  requiring compliant device: ${compliant:-0}"
  echo "  requiring MFA: ${mfa:-0}"

  if [ "${compliant:-0}" -eq 0 ]; then
    echo "  GAP: access depends on identity alone"
    echo "       without a device posture signal this is a nicer VPN, not ZTNA"
    rc=1
  fi
fi

echo
echo "== device compliance coverage =="
devices=$(az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices" 2>/dev/null || echo "")

if [ -n "${devices:-}" ]; then
  totald=$(printf %s "$devices" | grep -o "\"complianceState\"" | grep -c . || true)
  noncomp=$(printf %s "$devices" | grep -o "\"complianceState\":\"noncompliant\"" | grep -c . || true)
  echo "  managed devices: ${totald:-0}   non-compliant: ${noncomp:-0}"

  if [ "${noncomp:-0}" -gt 0 ]; then
    echo "  non-compliant devices should be losing access CONTINUOUSLY, not at next login"
    echo "  point-in-time evaluation leaves a stolen session valid for its full lifetime"
  fi
fi

echo
echo "== continuous evaluation =="
echo "  verify that a device falling out of compliance mid-session loses access,"
echo "  rather than retaining it until the token expires - that difference is the"
echo "  main protection against session token theft, which bypasses MFA entirely"
exit $rc
```

## Lab

**Objective:** Compare VPN and ZTNA reachability, then prove continuous evaluation limits a stolen session.

### Steps

1. Connect a client over VPN and enumerate what is reachable on the internal network beyond the intended application.
2. Place the same application behind a ZTNA broker, connect, and confirm only that application is reachable and the client holds no broad routes.
3. Confirm the application has no public listener and cannot be reached directly without the broker.
4. Configure access to require a compliant device, then mark the device non-compliant and confirm access is refused at next authentication.
5. With a session already established, mark the device non-compliant again and observe whether access persists until token expiry.
6. Enable continuous evaluation, repeat, and confirm the session is revoked mid-flight rather than surviving to expiry.

### Validation

You have shown VPN granting far broader reachability than needed, and demonstrated that only continuous evaluation revokes an in-flight session when device posture changes.

## Operational automation

## Automating ZTNA adoption

**Decommission VPN rather than leaving it as a fallback.** An alternative path with the old properties preserves the exposure ZTNA was adopted to remove, and under pressure people will use the path that works.

**Require a device posture signal, not identity alone.** Without it the deployment is effectively a proxy with single sign-on, and it inherits the assumption that a valid credential implies a trustworthy endpoint.

**Enable continuous evaluation, because point-in-time checks leave stolen sessions valid.** Token theft bypasses multi-factor authentication entirely - the attacker never needs the password or the second factor - so the length of time a stolen session stays useful is the control that matters.

**Plan explicitly for devices that cannot meet the posture bar.** Contractors and unmanaged endpoints are a real case, and the workable answers are lower-sensitivity access, managed devices, or an isolated environment - a blanket exemption reinstates the VPN problem under a new name.

## Troubleshooting

### Scenario 1: ZTNA was deployed but a compromised laptop still reached multiple internal systems

**Likely cause:** The VPN was left running as a fallback, so the broad-reachability path still exists alongside the broker

**Resolution:** Decommission the VPN once applications are migrated, since a remaining alternative path preserves the original exposure

### Scenario 2: A user retained access for hours after their device was marked non-compliant

**Likely cause:** Access is evaluated only at authentication, so the existing session persists until the token expires

**Resolution:** Enable continuous access evaluation so posture and risk changes revoke sessions in flight rather than at next sign-in

### Scenario 3: An attacker accessed applications without ever defeating multi-factor authentication

**Likely cause:** A session token was stolen and replayed, which bypasses authentication entirely because the session is already established

**Resolution:** Shorten session lifetimes, bind tokens to device where supported, and rely on continuous evaluation to cut the window of usefulness

### Scenario 4: Contractors cannot work because their devices fail posture requirements

**Likely cause:** The posture bar was set for managed corporate devices with no defined path for unmanaged ones

**Resolution:** Provide a deliberate route - lower-sensitivity application access, a managed device, or a brokered isolated environment - rather than exempting them from posture checks

## Interview questions

### 1. What is structurally different about ZTNA compared with a VPN?

A VPN grants network reachability; ZTNA grants application access. When a VPN connects, the device is placed on the network and can reach whatever that segment permits, which in practice is almost always far more than the user actually needs - so a compromised laptop becomes a foothold inside the network with broad reachability, which is exactly the position an attacker wants. ZTNA brokers access per application instead: the user connects to a broker, the broker evaluates identity, device posture and context, and then proxies the connection to that one specific application. The device never joins the network at all, so there is no lateral surface to move across. There is a second structural benefit that follows from the brokered model - application invisibility. Because the broker connects outward and stitches the session together, internal applications need no public listener, so they cannot be scanned or attacked directly by anyone who has not already been authorised through the broker. That removes an entire class of exposure that a VPN concentrator, which must itself be publicly reachable, cannot.

### 2. Why is continuous evaluation the important part?

Because it is the only part that addresses session token theft, which has become one of the most common ways strong authentication gets bypassed. With point-in-time authentication - which is what a VPN does and what a lot of ZTNA deployments effectively still do - all the checks happen at connection time, and the session then persists for its full lifetime regardless of what changes afterwards. That means an attacker who steals a valid session token never has to defeat the password or the second factor at all; they simply replay a session that has already passed every check. It also means a device that falls out of compliance an hour into a session keeps its access until the token expires. Continuous evaluation re-assesses the decision during the session, so if device posture degrades, risk signals rise, or the user appears in an implausible location, access can be revoked mid-flight. The practical effect is to shrink the window in which a stolen session is useful, which is the variable that actually determines the damage from token theft. Without it, ZTNA improves the topology but leaves the timing problem exactly as it was.

### 3. What does ZTNA not solve?

Three things worth being explicit about. First, it addresses user-to-application access only - it says nothing about workload-to-workload traffic, which is a different problem solved by microsegmentation. An organisation that deploys ZTNA and believes it has done zero trust still has a flat east-west network where a compromised service can reach everything. Second, it does not protect an application from an authorised user who is malicious, or who is compromised in a way that device posture cannot detect - the broker confirms the request comes from an approved identity on a healthy device, not that the request is legitimate. Third, and most importantly operationally, the broker becomes critical infrastructure and a very high-value target. If it is unavailable, nobody can work, which makes its availability a business continuity concern in a way a VPN concentrator usually was too but with a wider blast radius. And if it is compromised, the attacker is positioned in front of every application behind it, with the ability to observe and potentially manipulate access decisions. So it needs to be treated as tier-zero infrastructure, with the monitoring and hardening that implies.

## Certification alignment

- Microsoft SC-100 - Cybersecurity Architect Expert
- CISSP - Certified Information Systems Security Professional
- Microsoft SC-300 - Identity and Access Administrator
- NIST SP 800-207 Zero Trust Architecture

## References

- NIST SP 800-207 - Zero Trust Architecture and access brokering
- Microsoft documentation - Continuous Access Evaluation
- Google BeyondCorp - device trust and context-aware access
- CISA Zero Trust Maturity Model

## Suggested video search

ZTNA zero trust network access VPN replacement device posture continuous access evaluation token theft application invisibility tutorial

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
