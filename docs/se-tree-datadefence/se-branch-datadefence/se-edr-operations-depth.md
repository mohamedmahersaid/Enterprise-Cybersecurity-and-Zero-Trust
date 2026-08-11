---
id: 'se-edr-operations-depth'
title: 'Endpoint Detection and Response Operations: Telemetry Gaps, ASR Rules and Response Actions'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Data Protection and Endpoint Defence in Depth'
branch: 'Key Management and Endpoint Response'
---

# Endpoint Detection and Response Operations: Telemetry Gaps, ASR Rules and Response Actions

**Level:** Advanced
**Tree:** [Data Protection and Endpoint Defence in Depth](../README.md)
**Branch:** [Key Management and Endpoint Response](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Endpoint Detection and Response Operations: Telemetry Gaps, ASR Rules and Response Actions

Deploying EDR is straightforward. Operating it so that it actually detects and contains an intrusion is a different discipline, and most of the difficulty is in coverage and tuning rather than in the product.

## Coverage gaps are the first and largest problem

An EDR agent reports on the devices it runs on. The devices that matter most in an intrusion are frequently the ones without it: an unmanaged contractor laptop, a legacy server nobody wanted to touch, a device that fell out of management months ago and still reports healthy in an inventory that was never reconciled.

The critical property is that **absence of alerts from a device is indistinguishable from absence of the agent**. A silent endpoint looks exactly like a clean endpoint. That makes **agent coverage against a known device inventory** a more important metric than alert volume, and it is measured far less often.

## Prevention and detection are separate modes with different failure costs

EDR products run controls in **block** or **audit** mode. Audit records what would have happened; block prevents it.

Deployments frequently stall in audit indefinitely, because moving to block risks breaking something and nobody owns that risk. The result is a product bought for prevention operating as an expensive logging system. The workable path is the same as any policy rollout - run in audit, review what would have been blocked, exclude the legitimate cases explicitly, then enforce - with the important discipline that **exclusions are narrow and reviewed**, because a broad exclusion silently removes protection from everything matching it.

## Attack surface reduction rules address technique, not signature

**ASR rules** block behaviours attackers rely on rather than specific malware: Office applications spawning child processes, executable content from email or webmail, credential theft from LSASS, obfuscated script execution, executables running from unsigned USB media.

These are effective because they target technique, so they do not require prior knowledge of the specific tool - but each has a legitimate use somewhere in a large estate, which is why they need per-rule audit before enforcement rather than being enabled wholesale.

## Response actions are the point, and they are frequently untested

Detection without response is monitoring. The actions that matter are **network isolation** of a device while keeping the management channel alive, **process termination**, **file quarantine**, and **live response** for investigation.

Each needs to have been exercised before an incident. Isolation in particular has a failure mode worth rehearsing: isolating a device that someone is working on, or isolating a server that other systems depend on, converts a contained incident into an outage - so the decision needs a documented owner and a rollback path, not an improvised judgement at three in the morning.

## EDR is one telemetry source, not the whole picture

Endpoint telemetry shows process, file and local network activity. It does not show what happened in the identity plane, in SaaS applications, or in cloud control planes. An intrusion that begins with a stolen token and proceeds entirely through cloud APIs may never touch an endpoint at all.

That is why endpoint telemetry needs correlating with identity and cloud signals rather than being treated as the primary detection surface - and why an organisation with excellent EDR and no identity monitoring has a large blind spot precisely where modern attacks operate.

## Architecture and flow

```mermaid
flowchart TD
    A[EDR deployment] --> B[COVERAGE is the first problem]
    B --> C["Agent reports only on devices it runs on"]
    C --> D["Unmanaged contractor laptop, legacy server, lapsed device"]
    D --> E["Absence of alerts = indistinguishable from absence of AGENT"]
    E --> F["A silent endpoint looks exactly like a clean endpoint"]
    F --> G["Measure coverage vs device inventory, not alert volume"]
    H[Mode] --> I["AUDIT - records what would have happened"]
    H --> J["BLOCK - prevents it"]
    I --> K["Deployments stall in audit indefinitely"]
    K --> L["Product bought for prevention runs as expensive logging"]
    L --> M["Path: audit, review, narrow exclusions, then enforce"]
    M --> N["Broad exclusion silently removes protection from all it matches"]
    O[ASR rules target TECHNIQUE not signature] --> P["Office spawning child processes"]
    O --> Q["Executable content from email"]
    O --> R["Credential theft from LSASS"]
    O --> S["Obfuscated script execution"]
    P --> T["Each has a legitimate use somewhere - audit per rule first"]
    U[Response actions] --> V["Network isolation, keep management channel"]
    U --> W["Process termination, file quarantine, live response"]
    V --> X["Isolating a depended-on server = contained incident becomes OUTAGE"]
    X --> Y["Needs a documented owner and rollback, not a 3am judgement"]
    Z["EDR is ONE telemetry source"] --> AA["Shows process, file, local network"]
    AA --> AB["Does NOT show identity, SaaS or cloud control plane"]
    AB --> AC["A token-theft intrusion may never touch an endpoint"]
```

## Commands

### Command 1

Managed devices with compliance and last sync - a stale sync often means the agent stopped reporting

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices" --query "value[].{name:deviceName,compliance:complianceState,sync:lastSyncDateTime}" -o table
```

### Command 2

Managed device count, to compare against the authoritative inventory for coverage

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices" --query "value[].deviceName" -o tsv | wc -l
```

### Command 3

Device configuration profiles including ASR rule assignments

```text
az rest --method GET --uri "https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations" --query "value[].{name:displayName}" -o table
```

### Command 4

ASR rule IDs applied on a Windows endpoint

```text
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids
```

### Command 5

Per-rule action - value 1 is block, 2 is audit, so this shows what is actually enforcing

```text
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Actions
```

### Command 6

Whether protection is actually running and how stale its signatures are

```text
Get-MpComputerStatus | Select-Object AMRunningMode,RealTimeProtectionEnabled,AntivirusSignatureAge
```

### Command 7

ASR block (1121) and audit (1122) events, which show what rules would or did prevent

```text
Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 30 | Where-Object Id -in 1121,1122
```

### Command 8

Current security alerts with severity and triage status

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/security/alerts_v2" --query "value[].{title:title,severity:severity,status:status}" -o table
```

## Automation scripts

### EDR coverage and enforcement-mode auditor

```bash
#!/usr/bin/env bash
# The two questions that decide whether EDR is real: is it actually ON every device,
# and is it BLOCKING or merely auditing. Alert volume answers neither.
set -uo pipefail
rc=0
INVENTORY="${1:-}"

command -v az >/dev/null 2>&1 || { echo "azure cli not installed"; exit 2; }

echo "== agent coverage =="
managed=$(az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices" \
  --query "value[].deviceName" -o tsv 2>/dev/null || echo "")

mcount=$(printf %s "$managed" | grep -c . || true)
echo "  devices reporting to management: ${mcount:-0}"

if [ -n "${INVENTORY:-}" ] && [ -f "$INVENTORY" ]; then
  icount=$(grep -c . "$INVENTORY" 2>/dev/null || true)
  echo "  devices in authoritative inventory: ${icount:-0}"

  # The gap is the blind spot - silent devices look identical to clean ones.
  printf %s "$managed" | sort > /tmp/edr_managed.$$ 2>/dev/null
  sort "$INVENTORY" > /tmp/edr_inv.$$ 2>/dev/null
  missing=$(comm -23 /tmp/edr_inv.$$ /tmp/edr_managed.$$ 2>/dev/null | grep -c . || true)

  if [ "${missing:-0}" -gt 0 ]; then
    echo "  UNCOVERED: ${missing} device(s) in inventory with no agent reporting"
    comm -23 /tmp/edr_inv.$$ /tmp/edr_managed.$$ 2>/dev/null | head -10 | sed "s/^/    /"
    echo "    these produce no alerts - which is indistinguishable from being clean"
    rc=1
  fi
  rm -f /tmp/edr_managed.$$ /tmp/edr_inv.$$ 2>/dev/null
else
  echo "  (pass an inventory file as \$1 to measure coverage - without it, coverage is unknown)"
  echo "  NOTE: agent count alone cannot reveal devices that were never enrolled"
  rc=1
fi

echo
echo "== stale agents (reporting, but not recently) =="
az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices" \
  --query "value[].{n:deviceName,s:lastSyncDateTime,c:complianceState}" -o tsv 2>/dev/null \
| while read -r name sync compliance; do
    [ -n "${sync:-}" ] || continue

    ts=$(date -d "$sync" +%s 2>/dev/null || echo 0)
    [ "${ts:-0}" -eq 0 ] && continue

    days=$(( ( $(date +%s) - ts ) / 86400 ))
    if [ "$days" -gt 14 ]; then
      echo "  ${name}: last sync ${days}d ago (compliance=${compliance:-?})"
      echo "    a device that stopped reporting still appears in the console"
      rc=1
    fi
  done

echo
echo "== enforcement mode =="
echo "  ASR action values: 1 = BLOCK, 2 = AUDIT, 0 = disabled"
echo "  On a Windows endpoint run:"
echo "    Get-MpPreference | Select -Expand AttackSurfaceReductionRules_Actions"
echo
echo "  A deployment sitting entirely on 2 (audit) is an expensive logging system -"
echo "  it records what would have been prevented and prevents nothing."
echo
echo "== response readiness =="
echo "  Isolation, process termination and live response must be REHEARSED."
echo "  Isolating a depended-on server turns a contained incident into an outage,"
echo "  so the decision needs a documented owner and a rollback path in advance."
exit $rc
```

## Lab

**Objective:** Prove a silent endpoint is indistinguishable from a clean one, tune an ASR rule from audit to block, and rehearse isolation.

### Steps

1. Reconcile the EDR device list against an authoritative inventory and identify devices with no agent reporting at all.
2. Remove the agent from a test device, generate malicious-looking activity on it, and confirm the console shows nothing - indistinguishable from a clean device.
3. Enable an ASR rule in audit mode, perform an activity it targets, and confirm the audit event records what would have been blocked.
4. Review audit events across a representative sample and identify legitimate activity that the rule would break.
5. Add a narrow exclusion for the legitimate case, switch the rule to block, and confirm the malicious activity is now prevented while the legitimate case still works.
6. Isolate a test device, confirm the management channel remains available for investigation, then release isolation and document the owner and rollback path.

### Validation

You have demonstrated that a missing agent produces the same signal as a clean device, moved an ASR rule to enforcement without breaking legitimate use, and rehearsed isolation and release.

## Operational automation

## Automating endpoint defence

**Measure agent coverage against an authoritative inventory, not agent count.** A device with no agent produces no alerts, which is indistinguishable from a clean device - so coverage is a more meaningful metric than alert volume and is monitored far less.

**Alert on agents that stop reporting.** A device that fell out of management still appears in the console and still looks healthy, so silence needs to be an alert rather than an absence.

**Move ASR rules from audit to block deliberately, one rule at a time.** Each rule targets a technique with a legitimate use somewhere in a large estate, so wholesale enablement causes breakage and wholesale audit means the product prevents nothing.

**Rehearse response actions before an incident.** Isolating a device that other systems depend on converts a contained incident into an outage, so the decision needs a documented owner and rollback path rather than an improvised judgement under pressure.

## Troubleshooting

### Scenario 1: A compromised device generated no EDR alerts throughout an intrusion

**Likely cause:** The agent was not installed or had stopped reporting, and a silent device is indistinguishable from a clean one in the console

**Resolution:** Reconcile agent coverage against an authoritative device inventory and alert on agents that stop reporting rather than relying on alert volume

### Scenario 2: EDR has been deployed for a long time but has never prevented anything

**Likely cause:** Controls are running in audit mode, recording what would have happened without blocking it

**Resolution:** Review audit events, add narrow exclusions for legitimate activity, and move rules to block one at a time

### Scenario 3: Enabling attack surface reduction rules broke a business application

**Likely cause:** Rules were enabled wholesale rather than audited individually, and one targets a technique the application legitimately uses

**Resolution:** Return to audit, identify the specific rule and activity, add a narrow exclusion, then re-enforce that rule alone

### Scenario 4: Isolating a compromised server caused a wider outage

**Likely cause:** The server had dependent systems and isolation was applied without assessing blast radius

**Resolution:** Document isolation decision ownership and dependency impact in advance, and rehearse both isolation and release outside an incident

## Interview questions

### 1. What is the most under-measured aspect of an EDR deployment?

Agent coverage against an authoritative device inventory. Almost every organisation measures alert volume, mean time to triage, and detection counts - all of which describe the devices that have an agent. What far fewer measure is which devices do not have one, and that is where intrusions concentrate: the unmanaged contractor laptop, the legacy server that was excluded because someone was worried about performance, the device that fell out of management six months ago and still appears healthy in an inventory nobody reconciles. The property that makes this dangerous is that absence of alerts from a device is completely indistinguishable from absence of the agent. A silent endpoint looks exactly like a clean endpoint in every dashboard. So an organisation can have excellent detection metrics and a serious blind spot at the same time, and nothing in the tooling surfaces the contradiction. Reconciling the agent list against an authoritative inventory, and alerting when an agent stops reporting rather than treating silence as good news, is a small amount of work that addresses a disproportionate share of real risk.

### 2. Why do EDR deployments stall in audit mode?

Because moving to block creates a specific, attributable risk that nobody wants to own, while staying in audit creates a diffuse risk that nobody is accountable for. If you enable blocking and it breaks a business application, that is a visible incident with your name on it. If you leave everything in audit and an intrusion succeeds that blocking would have prevented, the causal chain is much less direct and the failure is shared. That asymmetry pushes deployments toward permanent audit, and the result is an expensive product bought for prevention operating as a logging system - it faithfully records what it would have stopped. The way out is the same as any policy rollout: run in audit deliberately and for long enough to capture infrequent legitimate activity, review what would have been blocked, add narrow and reviewed exclusions for the genuine cases, and then enforce one rule at a time so that if something does break, the cause is unambiguous and the rollback is a single change. The discipline that matters most is keeping exclusions narrow, because a broad exclusion added under time pressure silently removes protection from everything it matches, and nobody revisits it.

### 3. What are the limits of endpoint telemetry?

It sees process execution, file activity and local network connections on devices where the agent runs - and that is genuinely valuable, but it is one plane of several, and increasingly not the one where intrusions operate. An attack that begins with a stolen session token and proceeds entirely through cloud APIs and SaaS applications may never touch a managed endpoint at all: the attacker authenticates from their own infrastructure using a token they replayed, reads mail through Graph, exfiltrates files from cloud storage, and creates persistence via an application consent grant. None of that generates endpoint telemetry, because no endpoint of yours was involved. So an organisation with mature EDR and no identity or cloud control-plane monitoring has invested heavily in one plane while leaving the one that modern attacks actually favour unwatched. The correct posture is correlation rather than substitution - endpoint signals combined with identity signals, cloud audit logs and SaaS activity, so that an intrusion is visible regardless of which plane it moves through. It also reframes what a coverage gap means: it is not only devices without an agent, it is entire planes of activity with no telemetry at all.

## Certification alignment

- Microsoft SC-200 - Security Operations Analyst
- Microsoft MD-102 - Endpoint Administrator
- CompTIA CySA+
- CISSP - security operations domain

## References

- Microsoft documentation - Attack surface reduction rules reference
- Microsoft documentation - Defender for Endpoint response actions and live response
- MITRE ATT&CK - endpoint techniques and detection guidance
- NIST SP 800-61 - Computer Security Incident Handling Guide

## Suggested video search

Microsoft Defender for Endpoint EDR operations attack surface reduction rules audit mode device isolation live response telemetry coverage tutorial

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
