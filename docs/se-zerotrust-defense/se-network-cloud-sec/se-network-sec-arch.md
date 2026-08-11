---
id: 'se-network-sec-arch'
title: 'Network Segmentation and Microsegmentation Security Architecture'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Zero Trust & Microsoft Security Stack'
branch: 'Network & Cloud Security'
---

# Network Segmentation and Microsegmentation Security Architecture

**Level:** Advanced
**Tree:** [Zero Trust & Microsoft Security Stack](../README.md)
**Branch:** [Network & Cloud Security](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Network Security Architecture

Modern network security design assumes the perimeter is porous and builds containment inward. **Segmentation** splits the network into zones by trust and function (workload tiers, environments, business units) so a breach in one zone cannot freely reach another; **micro-segmentation** pushes this to the workload level, using host-based firewalls, hypervisor policy (NSX, Azure Network Security Groups/Application Security Groups), or service-mesh mTLS policy so that east-west traffic between individual VMs or pods is default-deny and explicitly allowed only for required flows. This directly implements the Zero Trust assume-breach principle at the network layer.

**Firewall policy design** should be intent-based rather than an accumulated rule list: define allowed application flows first (who talks to whom, on what port, for what purpose), generate rules from that model, and retire anything not traceable to a business need. Centralized policy management (Azure Firewall Policy, Palo Alto Panorama, or a cloud-native hub-and-spoke with a shared inspection point) keeps rule sprawl auditable. Egress filtering deserves equal attention to ingress — most breaches exfiltrate or call out to C2 outward, so default-deny egress with explicit allow-lists for required destinations meaningfully raises attacker cost.

**Secure remote access** has shifted from network-level VPN to identity-aware, per-application access: Zero Trust Network Access (ZTNA) brokers (Entra Private Access, Azure Bastion for management, or third-party ZTNA) authenticate and authorize each application session individually rather than dropping a remote user onto the flat corporate LAN. Where VPN remains, split-tunnel decisions, MFA enforcement, and device posture checks are mandatory. A layered hub-and-spoke or Virtual WAN topology with a central inspection hub, spoke isolation via NSGs/route tables, and forced tunneling of spoke-to-spoke traffic through the hub firewall is the standard enterprise cloud network security architecture.

## Architecture and flow

```mermaid
flowchart TD
  INET[Internet] --> HUB[Hub VNet: Azure Firewall / NVA]
  HUB --> SPOKE1[Spoke: Prod tier - NSG deny by default]
  HUB --> SPOKE2[Spoke: Dev tier - isolated]
  SPOKE1 --> ASG1[App Security Group: Web tier]
  ASG1 -->|allow 443 only| ASG2[App Security Group: App tier]
  ASG2 -->|allow 1433 only| ASG3[App Security Group: DB tier]
  REMOTE[Remote user] --> ZTNA[ZTNA broker: per-app auth]
  ZTNA -->|scoped session| ASG2
  HUB --> EGRESS[Egress filtering: default-deny, allow-listed FQDNs]
```

## Commands

### Command 1

Review effective NSG rules for a subnet/tier to validate least-privilege flows

```text
az network nsg rule list --resource-group rg-net --nsg-name nsg-app-tier -o table
```

### Command 2

Confirm NSG flow logs are enabled for east-west traffic visibility

```text
az network watcher flow-log show --resource-group rg-net --nsg nsg-app-tier
```

### Command 3

List centralized firewall policy rule collections in the hub

```text
az network firewall policy rule-collection-group list --policy-name fw-hub-policy --resource-group rg-net -o table
```

### Command 4

Validate that only the expected tier can reach the database port (should fail from web tier)

```text
Test-NetConnection -ComputerName db01.internal -Port 1433
```

## Automation scripts

### Test-SegmentationBoundaries.ps1

```powershell
# Validates east-west segmentation by attempting disallowed flows between tiers
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$SourceHosts,
    [Parameter(Mandatory)][string]$TargetHost,
    [Parameter(Mandatory)][int[]]$ExpectedBlockedPorts
)
$ErrorActionPreference = 'Stop'
$results = @()
try {
    foreach ($src in $SourceHosts) {
        foreach ($port in $ExpectedBlockedPorts) {
            $test = Test-NetConnection -ComputerName $TargetHost -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
            $results += [pscustomobject]@{
                Source = $src
                Target = $TargetHost
                Port = $port
                Reachable = $test
                Expected = 'Blocked'
                Pass = -not $test
            }
        }
    }
    $failures = $results | Where-Object { -not $_.Pass }
    $results | Format-Table -AutoSize
    if ($failures) {
        Write-Error "$($failures.Count) segmentation boundary violation(s) detected."
        exit 1
    }
    Write-Host 'All segmentation boundaries validated as expected.'
}
catch {
    Write-Error "Segmentation test failed: $($_.Exception.Message)"
    exit 1
}
```

## Lab

**Objective:** Build a hub-and-spoke topology with default-deny micro-segmentation between application tiers.

### Steps

1. Deploy a hub VNet with Azure Firewall and two spoke VNets peered to the hub with forced tunneling.
2. In one spoke, create web, app, and database subnets with Application Security Groups per tier.
3. Apply NSGs that deny all traffic by default and explicitly allow only web-to-app (443) and app-to-db (1433).
4. Enable NSG flow logs and Traffic Analytics for east-west visibility.
5. From a web-tier VM, attempt to reach the database tier directly and confirm the connection is blocked.
6. Confirm the same request succeeds when routed through the app tier as designed.

### Validation

Direct web-to-database connection attempt fails and is logged in NSG flow logs.,Web-to-app-to-database path succeeds end to end.,Traffic Analytics shows denied flow count consistent with the negative test.

## Operational automation

## Segmentation as code

- Define NSGs, ASGs, and firewall policy rule collections in Terraform/Bicep so every allowed flow is reviewable in a pull request and traceable to a business justification.
- CI pipeline runs a policy-as-code check (e.g., Open Policy Agent) that rejects any rule using 'Any' source/destination/port without an explicit exception tag and expiry.
- Scheduled job diffs live NSG/firewall state against the git baseline and alerts on drift (portal edits outside the pipeline).
- Automated segmentation test suite (see script above) runs post-deployment and on a schedule to continuously verify boundaries have not eroded.

## Troubleshooting

### Scenario 1: Application breaks after tightening NSGs

**Likely cause:** Undocumented dependency (health probes, monitoring agents, DNS) not included in the allow-list model

**Resolution:** Use NSG flow logs / Traffic Analytics before enforcement to build a complete dependency map, then author explicit allow rules for each required flow including infrastructure traffic

### Scenario 2: Firewall rule base has grown to thousands of ungoverned rules

**Likely cause:** Years of ad hoc portal additions with no expiry or ownership

**Resolution:** Export and cluster rules by hit count and source, retire zero-hit rules after a validation window, and require an owner and justification field for all new rules going forward

### Scenario 3: Remote access users can reach far more than the one application they need

**Likely cause:** Legacy full-tunnel VPN dropping users onto a flat network segment

**Resolution:** Migrate to a ZTNA/per-application access broker that authorizes each application session individually instead of granting network-level reachability

### Scenario 4: Egress traffic to a malicious C2 domain went undetected

**Likely cause:** No egress filtering; firewall only inspected inbound traffic

**Resolution:** Implement default-deny egress with an allow-list of required FQDNs/IPs and route all egress through an inspected hub with threat-intelligence-based filtering

## Interview questions

### 1. What is the difference between segmentation and micro-segmentation?

Segmentation divides the network into coarse zones (e.g., DMZ, prod, dev) typically enforced at subnet or VLAN boundaries. Micro-segmentation enforces policy at the individual workload level — VM-to-VM or pod-to-pod — using host firewalls, cloud-native NSGs/ASGs, or service-mesh mTLS, so lateral movement within a zone is also constrained, not just movement between zones.

### 2. Why is egress filtering as important as ingress filtering?

Most modern attacks succeed at initial access and then rely on outbound C2 callbacks or data exfiltration. Default-deny egress with an explicit allow-list forces attacker infrastructure to either use approved destinations (rare) or trigger a block/alert, meaningfully raising the cost and detectability of post-compromise activity.

### 3. How would you design secure remote access for a hybrid workforce without a traditional VPN?

Use a Zero Trust Network Access broker that authenticates identity and checks device posture per application session, exposing only the specific app rather than the network. Pair with Conditional Access for MFA/compliant-device requirements, and reserve VPN, if kept at all, for narrow legacy cases with strict split-tunnel and posture checks.

### 4. How do you prevent firewall rule sprawl in a large enterprise?

Treat firewall policy as code with mandatory owner, justification, and expiry metadata per rule, generate rules from an intent model of allowed application flows rather than ad hoc requests, and run periodic hit-count reviews that retire unused rules.

## Certification alignment

- AZ-500 - Implement network security and secure connectivity
- SC-100 - Design network security strategy for Zero Trust
- CISSP - Domain 4: Communication and Network Security

## References

- Microsoft Learn: Azure network security and hub-spoke reference architecture
- NIST SP 800-207 Zero Trust Architecture - network pillar
- Microsoft Learn: Entra Private Access and Zero Trust Network Access

## Suggested video search

network segmentation micro-segmentation zero trust firewall architecture design

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
