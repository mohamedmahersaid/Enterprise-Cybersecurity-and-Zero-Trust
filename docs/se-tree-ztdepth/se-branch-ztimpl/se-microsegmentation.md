---
id: 'se-microsegmentation'
title: 'Zero Trust Microsegmentation: East-West Containment, Policy Models and Rollout'
level: 'Expert'
forest: 'Cybersecurity'
tree: 'Zero Trust Implementation and Cloud Identity Attack Paths'
branch: 'Microsegmentation and ZTNA in Practice'
---

# Zero Trust Microsegmentation: East-West Containment, Policy Models and Rollout

**Level:** Expert
**Tree:** [Zero Trust Implementation and Cloud Identity Attack Paths](../README.md)
**Branch:** [Microsegmentation and ZTNA in Practice](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Zero Trust Microsegmentation: East-West Containment, Policy Models and Rollout

Traditional network security concentrated on the perimeter, which meant that once something was inside, it could reach almost everything. Microsegmentation attacks that directly: it constrains **east-west traffic** so a compromised workload cannot simply pivot across the estate.

## The threat it addresses is lateral movement, not initial access

Microsegmentation does not stop an attacker getting in. It limits what getting in is worth. In most significant breaches the initial foothold is modest - a workstation, a low-value web server - and the damage comes from moving laterally to reach domain controllers, databases and backup systems.

A flat internal network makes that movement trivial. Segmentation means each hop must be explicitly permitted, so the attacker is either blocked or forced into activity that detection has a chance of catching.

## Identity-based policy outperforms address-based policy

Classic firewall rules are written in terms of IP addresses and subnets. In a dynamic estate that decays quickly - addresses are reassigned, workloads move, and a rule permitting a range gradually permits things nobody intended.

**Identity-based segmentation** writes policy in terms of what a workload **is** - its label, tag, service account or attested identity - so the rule survives rescheduling and scaling. This is the same shift Kubernetes NetworkPolicy makes by selecting pods by label rather than IP, and it is why microsegmentation and workload identity are closely coupled.

## Enforcement point determines what you can express and what you can bypass

**Host-based agents** enforce at the workload itself, which gives visibility into process context and works regardless of network topology - but the agent is on the machine an attacker may control. **Network enforcement** through the fabric or a firewall is harder to tamper with from a compromised host but sees less context. **Service mesh** enforcement operates on service identity with mTLS and is very expressive, at the cost of only covering mesh traffic - anything outside the mesh bypasses it entirely.

Most real estates use a combination, and the important design question is what falls outside every enforcement point.

## Rollout fails when it starts with enforcement

The reliable sequence is **observe, model, simulate, then enforce**. Deploying policy without first learning actual traffic guarantees breaking flows nobody documented - the batch job that runs monthly, the monitoring probe, the legacy integration that predates everyone involved.

Starting in **monitor mode** and building the policy from observed flows converts an outage into a review exercise. Segmenting the **most valuable assets first** rather than attempting the estate at once also concentrates benefit early, since containing the crown jewels delivers most of the value.

## Failure mode matters and is a deliberate choice

If the policy system becomes unavailable, does traffic **fail open** or **fail closed**? Fail open preserves availability and silently removes the control - which is precisely the state an attacker benefits from and nobody notices. Fail closed preserves the control and can take an application down. The answer differs per segment, and the dangerous situation is not having chosen.

## Segmentation without monitoring wastes most of the value

A denied connection is a high-quality signal. Legitimate traffic rarely gets denied once policy is tuned, so denials tend to indicate either a missed dependency or something genuinely attempting to move laterally. Enforcing without alerting on denials means the control blocks the attack and nobody learns it happened.

## Architecture and flow

```mermaid
flowchart TD
    A[Perimeter model] --> B["Inside = reaches almost everything"]
    C[Microsegmentation] --> D["Constrains EAST-WEST traffic"]
    D --> E["Does NOT stop initial access"]
    E --> F["Limits what getting in is WORTH"]
    F --> G["Foothold is usually modest - damage comes from LATERAL MOVEMENT"]
    G --> H["Each hop must be explicitly permitted"]
    H --> I["Attacker blocked, or forced into detectable activity"]
    J[Policy model] --> K["Address-based: IPs and subnets"]
    K --> L["Decays - addresses reassigned, workloads move"]
    L --> M["A permitted range gradually permits the unintended"]
    J --> N["IDENTITY-based: label, tag, service account"]
    N --> O["Survives rescheduling and scaling"]
    O --> P["Same shift as K8s NetworkPolicy selecting by label"]
    Q[Enforcement point] --> R["HOST agent - process context, but on a machine the attacker may own"]
    Q --> S["NETWORK fabric - tamper-resistant, less context"]
    Q --> T["SERVICE MESH - service identity + mTLS, very expressive"]
    T --> U["Only covers MESH traffic - outside it bypasses entirely"]
    U --> V["Key question: what falls outside EVERY enforcement point?"]
    W[Rollout] --> X["observe, model, simulate, THEN enforce"]
    X --> Y["Enforcing first breaks flows nobody documented"]
    Z[Failure mode is a CHOICE] --> AA["Fail open: control silently gone - what an attacker wants"]
    Z --> AB["Fail closed: control held, application may drop"]
```

## Commands

### Command 1

Kubernetes-layer segmentation policy, the label-based form of identity segmentation

```text
kubectl get networkpolicy -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,TYPES:.spec.policyTypes
```

### Command 2

Policy coverage per namespace - a namespace with none is fully open east-west

```text
kubectl get namespaces -o json | jq -r ".items[].metadata.name" | while read n; do echo "$n: $(kubectl get netpol -n $n --no-headers 2>/dev/null | wc -l)"; done
```

### Command 3

Observed outbound peers from a host, the raw input to modelling policy from real traffic

```text
ss -tanp | awk "{print \$5}" | cut -d: -f1 | sort | uniq -c | sort -rn | head -20
```

### Command 4

Host-based enforcement rules currently in effect with packet counts

```text
iptables -L -n -v --line-numbers | head -40
```

### Command 5

nftables ruleset where host enforcement uses nftables rather than iptables

```text
nft list ruleset | head -40
```

### Command 6

Service mesh policy problems, including traffic that would not be covered as expected

```text
istioctl analyze -A
```

### Command 7

Actively test whether a path is permitted - the only reliable proof segmentation enforces

```text
kubectl exec POD -- curl -m 3 -s -o /dev/null -w "%{http_code}" http://TARGET
```

### Command 8

Recent denials, which are the high-value signal segmentation produces

```text
journalctl -u firewalld --since "1 hour ago" | grep -i reject | tail -20
```

## Automation scripts

### Segmentation coverage and denial-visibility auditor

```bash
#!/usr/bin/env bash
# Checks the three things that decide whether microsegmentation is real: coverage,
# whether policy is identity-based or address-based, and whether denials are seen.
set -uo pipefail
rc=0

command -v kubectl >/dev/null 2>&1 || { echo "kubectl not installed"; exit 2; }

echo "== east-west coverage by namespace =="
open=0; total=0
kubectl get namespaces --no-headers -o custom-columns=NAME:.metadata.name 2>/dev/null \
| while read -r ns; do
    [ -n "${ns:-}" ] || continue
    case "$ns" in kube-system|kube-public|kube-node-lease) continue ;; esac
    total=$((total + 1))

    n=$(kubectl get networkpolicy -n "$ns" --no-headers 2>/dev/null | grep -c . || true)
    if [ "${n:-0}" -eq 0 ]; then
      echo "  ${ns}: NO policy - every workload here is reachable from every other workload"
      open=$((open + 1))
      rc=1
    else
      echo "  ${ns}: ${n} policy object(s)"
    fi
  done

echo
echo "== policy written by identity or by address? =="
ipblocks=$(kubectl get networkpolicy -A -o json 2>/dev/null | grep -c "ipBlock" || true)
selectors=$(kubectl get networkpolicy -A -o json 2>/dev/null | grep -c "podSelector\|namespaceSelector" || true)
echo "  selector-based rules: ${selectors:-0}"
echo "  ipBlock (address) rules: ${ipblocks:-0}"

if [ "${ipblocks:-0}" -gt "${selectors:-0}" ] 2>/dev/null; then
  echo "  WARN: mostly address-based - these decay as addresses are reassigned"
  echo "        identity-based rules survive rescheduling and scaling"
  rc=1
fi

echo
echo "== egress control (limits lateral movement outward) =="
egress=$(kubectl get networkpolicy -A -o json 2>/dev/null | grep -c "Egress" || true)
echo "  policies declaring Egress: ${egress:-0}"
[ "${egress:-0}" -eq 0 ] && {
  echo "  none - inbound is constrained but workloads can reach anywhere outward"
  rc=1
}

echo
echo "== is enforcement real? =="
cni=$(kubectl get pods -n kube-system -o name 2>/dev/null \
  | grep -oiE "calico|cilium|antrea|weave" | sort -u | tr "\n" " ")
if [ -z "${cni:-}" ]; then
  echo "  CRITICAL: no policy-enforcing CNI detected"
  echo "            policy objects may be stored and enforce NOTHING"
  rc=1
else
  echo "  enforcing CNI: ${cni}"
  echo "  still verify behaviourally - test that a DENIED path actually fails"
fi

echo
echo "== denial visibility =="
echo "  a denied connection is a high-quality signal: once policy is tuned, legitimate"
echo "  traffic is rarely denied, so denials mean a missed dependency or lateral movement"
echo "  enforcing WITHOUT alerting on denials means the control works and nobody learns"
exit $rc
```

## Lab

**Objective:** Demonstrate lateral movement on a flat network, contain it with identity-based policy, and prove the rollout order matters.

### Steps

1. Deploy several workloads across namespaces with no policy and confirm any workload can reach any other, demonstrating flat east-west reachability.
2. From one compromised workload, enumerate and connect to a database in another namespace to demonstrate lateral movement.
3. Apply address-based rules permitting a subnet, then reschedule a workload so it receives a different address and confirm the rule no longer expresses the intent.
4. Replace with identity-based policy selecting by label, reschedule again, and confirm the policy still applies correctly.
5. Apply a restrictive policy directly to a working namespace without observing traffic first, and record which legitimate flows break.
6. Roll back, run in observation mode to model real traffic, generate policy from observed flows, and confirm enforcement now succeeds without breaking those flows.

### Validation

You have performed lateral movement on a flat network, contained it with identity-based policy that survives rescheduling, and shown that enforcing before observing breaks undocumented flows.

## Operational automation

## Automating segmentation

**Roll out as observe, model, simulate, then enforce.** Applying policy before learning real traffic reliably breaks undocumented flows - the monthly batch job, the monitoring probe, the legacy integration nobody remembers - and turns a security improvement into an outage.

**Write policy against workload identity rather than addresses.** Address-based rules decay as workloads move and scale, gradually permitting things nobody intended, whereas label or service-account rules survive rescheduling.

**Choose the failure mode deliberately per segment.** Fail open silently removes the control at exactly the moment an attacker benefits, fail closed can take an application down - the dangerous position is not having decided which applies where.

**Alert on denials, not just on policy existing.** Once tuned, legitimate traffic is rarely denied, so a denial is a strong signal of either a missed dependency or genuine lateral movement - enforcing without alerting means the control blocks an attack and nobody ever knows.

## Troubleshooting

### Scenario 1: Applying segmentation policy broke a batch process that runs infrequently

**Likely cause:** Policy was modelled from observed traffic over a window that did not include the infrequent flow

**Resolution:** Observe over a period long enough to include monthly and quarterly jobs, and treat first enforcement as a monitored change with a fast rollback

### Scenario 2: Segmentation rules became progressively more permissive over time

**Likely cause:** Policy is written against IP ranges, and as addresses are reassigned the permitted range now covers workloads it was never meant to

**Resolution:** Rewrite policy in terms of workload identity - labels, tags or service accounts - so rules express intent rather than current addressing

### Scenario 3: An attacker moved between workloads despite a service mesh enforcing mTLS policy

**Likely cause:** The traffic path bypassed the mesh entirely, since mesh enforcement only covers traffic that goes through the mesh

**Resolution:** Identify what falls outside every enforcement point and add host or network-layer controls to cover those paths

### Scenario 4: A policy system outage was not noticed for some time

**Likely cause:** The failure mode is fail open, so traffic continued to flow normally with the control silently absent

**Resolution:** Alert on policy system health as a control-availability signal, and choose fail closed for segments where the control matters more than availability

## Interview questions

### 1. What does microsegmentation actually protect against?

Lateral movement, not initial access - and being precise about that matters because it sets the expectation correctly. Microsegmentation does nothing to stop an attacker gaining a foothold; phishing still works, an unpatched web server is still exploitable. What it changes is what that foothold is worth. In most significant breaches the initial access is fairly unremarkable - a workstation, a low-value edge server - and the serious damage comes from moving laterally from there to reach domain controllers, databases, and backup systems. On a flat internal network that movement is close to trivial, because once you are inside the perimeter almost everything is reachable. Segmentation means every hop has to be explicitly permitted, so the attacker either cannot make the move at all, or is forced into noisy behaviour like scanning and repeated denied connections, which detection has a genuine chance of catching. That second effect is underrated: segmentation converts quiet lateral movement into a detectable event, which is why denials are worth alerting on rather than merely blocking.

### 2. Why is identity-based policy better than address-based policy?

Because it expresses intent in terms that stay true. A firewall rule permitting traffic from one subnet to another encodes an assumption about which workloads live at those addresses, and in any dynamic estate that assumption starts decaying immediately - workloads are rescheduled, addresses are reassigned from a pool, autoscaling adds instances, and a range that was carefully scoped to three application servers eventually covers whatever else has been placed there. Nothing announces that decay; the rule still looks correct, it just permits more than anyone intended. Identity-based policy writes the rule against what the workload is - its label, tag, service account or attested identity - so when it is rescheduled onto a different node with a different address, the policy still applies to it and still excludes everything else. This is exactly the shift Kubernetes NetworkPolicy makes by selecting pods with label selectors rather than IPs, and it is why microsegmentation and workload identity end up tightly coupled: the quality of your segmentation is limited by how reliably you can identify a workload as something other than an address.

### 3. Why do microsegmentation projects fail?

Almost always because they start with enforcement rather than observation. The intuition is that you know your architecture, so you can write the policy from the design and apply it. In practice no estate matches its diagram - there is a monthly batch job that talks to a database nobody documented, a monitoring probe reaching into a namespace, a legacy integration that predates everyone currently working there, and a backup agent connecting to things it was never listed as touching. Enforce first and you break several of those simultaneously, at which point the project is remembered as the thing that caused an outage and the political capital to continue is gone. The sequence that works is observe, model, simulate, then enforce: run in monitor mode long enough to capture infrequent flows, build policy from what actually happens rather than from the design, simulate to see what would have been denied, and only then enforce. It is also much more successful to segment the highest-value assets first rather than attempting the whole estate, because containing the crown jewels delivers most of the risk reduction and demonstrates value before the effort becomes exhausting.

## Certification alignment

- CISSP - Certified Information Systems Security Professional
- Certified Kubernetes Security Specialist (CKS)
- Microsoft SC-100 - Cybersecurity Architect Expert
- NIST SP 800-207 Zero Trust Architecture

## References

- NIST SP 800-207 - Zero Trust Architecture
- Kubernetes documentation - Network Policies as identity-based segmentation
- Illumio and Guardicore microsegmentation deployment guidance
- Google BeyondProd - service identity and workload segmentation

## Suggested video search

zero trust microsegmentation east-west traffic identity based policy host agent service mesh monitor mode rollout tutorial

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
