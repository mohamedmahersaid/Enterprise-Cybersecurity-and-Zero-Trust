---
id: 'se-thirdparty-supplychain-risk'
title: 'Third-Party & Supply-Chain Risk Management'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Endpoint, Email & Human Layer'
branch: 'Security Awareness & Third-Party Risk'
---

# Third-Party & Supply-Chain Risk Management

**Level:** Advanced
**Tree:** [Endpoint, Email & Human Layer](../README.md)
**Branch:** [Security Awareness & Third-Party Risk](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Third-Party and Supply-Chain Risk Management

Modern breaches increasingly originate not from an organization's own systems but from a vendor, software dependency, or managed service provider in its supply chain (as seen in major incidents involving compromised build systems and widely-used software updates). Third-party risk management (TPRM) treats every vendor and dependency as an extension of the organization's own attack surface requiring assessment and ongoing monitoring, not a one-time procurement checkbox.

A mature TPRM program tiers vendors by risk (data sensitivity handled, system access granted, business criticality) and applies proportional due diligence: high-tier vendors require security questionnaires, evidence of certifications (SOC 2, ISO 27001), the right to audit, and contractual breach-notification SLAs, while low-tier vendors get lighter-weight review. Due diligence must be continuous, not a one-time pre-signing assessment — vendor security postures change, and periodic re-assessment plus continuous external attack-surface monitoring of key vendors catches drift between formal reviews.

On the software supply-chain side, the same discipline applies to dependencies: SBOMs (Software Bill of Materials) provide visibility into every third-party and open-source component in an application, vulnerability scanning of dependencies must run continuously (not just at initial adoption), and a defined process must exist for evaluating and responding when a critical vulnerability is disclosed in a widely-used dependency, including identifying every affected internal system quickly.

Contractual and offboarding controls close the loop: contracts should mandate timely breach notification and defined data-return/destruction obligations at contract termination, and vendor offboarding must include access revocation as rigorous as employee offboarding — a former vendor with lingering access is functionally identical to a former employee with lingering access.

## Architecture and flow

```mermaid
flowchart TD
  A[New Vendor] --> B{Risk Tier: data sensitivity + access + criticality}
  B -->|High| C[Full due diligence: questionnaire, SOC2/ISO cert, audit rights, breach SLA]
  B -->|Low| D[Lightweight review]
  C --> E[Onboarding + contractual controls]
  E --> F[Continuous monitoring: external attack surface, re-assessment cadence]
  F -->|posture degrades| G[Escalate / remediate / offboard]
  H[Software Dependency] --> I[SBOM + continuous vuln scanning]
  I -->|critical CVE disclosed| J[Rapid impact assessment across systems]
  G --> K[Offboarding: revoke access, enforce data return/destruction]
```

## Commands

### Command 1

Generate a CycloneDX SBOM for a codebase to track third-party and open-source dependencies

```text
syft packages dir:. -o cyclonedx-json > sbom.json
```

### Command 2

Scan a generated SBOM for known vulnerabilities across all listed dependencies

```text
grype sbom:./sbom.json
```

### Command 3

Review the permissions granted to a third-party application registered against the tenant, as part of vendor access review

```text
az ad app show --id <appId> --query "requiredResourceAccess"
```

## Automation scripts

### vendor_risk_tiering.py

```python
def tier_vendor(data_sensitivity: str, system_access: str, criticality: str) -> str:
    score = {'low': 1, 'medium': 2, 'high': 3}
    total = score[data_sensitivity] + score[system_access] + score[criticality]
    if total >= 8:
        return 'Tier 1: full due diligence, audit rights, continuous monitoring'
    if total >= 5:
        return 'Tier 2: standard questionnaire, annual re-assessment'
    return 'Tier 3: lightweight review, self-attestation'

if __name__ == '__main__':
    result = tier_vendor(data_sensitivity='high', system_access='high', criticality='medium')
    print(result)
```

## Lab

**Objective:** Build a vendor risk-tiering model, generate and scan an SBOM for a sample application, and design a critical-CVE rapid-response process.

### Steps

1. Define risk-tiering criteria across data sensitivity, system access level, and business criticality
2. Classify three sample vendors into tiers and specify the due diligence required for each
3. Generate an SBOM for a sample application and run a vulnerability scan against it
4. Simulate a critical CVE disclosure in a common dependency and identify every internal system using it
5. Draft an offboarding checklist for a departing vendor including access revocation and data destruction confirmation

### Validation

Vendor tiering model produces proportional due diligence requirements, not a one-size-fits-all checklist,SBOM accurately lists all direct and transitive dependencies with scan results,Critical CVE response process identifies affected systems within a defined time target,Offboarding checklist explicitly includes access revocation and data-return/destruction verification

## Operational automation

Automate SBOM generation and dependency vulnerability scanning as a mandatory CI pipeline stage for every build, with alerting the moment a newly disclosed CVE matches any component in an already-deployed SBOM inventory. Integrate vendor risk questionnaires and re-assessment scheduling into a TPRM platform that automatically flags vendors overdue for periodic review or showing degraded external attack-surface signals.

## Troubleshooting

### Scenario 1: A critical vulnerability is disclosed in a widely-used library and the organization cannot quickly determine impact

**Likely cause:** No SBOM inventory exists across deployed applications, so affected systems must be manually searched for

**Resolution:** Generate and continuously maintain SBOMs for all applications so impact assessment on disclosure is a fast SBOM query, not a manual audit

### Scenario 2: A former vendor's integration still has active access months after contract termination

**Likely cause:** Vendor offboarding lacked the same rigor as employee offboarding, with no access-revocation checklist enforced at contract end

**Resolution:** Treat vendor offboarding with equivalent process rigor to employee offboarding, including a mandatory access-revocation and confirmation step

### Scenario 3: A low-risk vendor turns out to have extensive system access no one accounted for

**Likely cause:** Risk tiering was based only on data sensitivity at initial review and never re-evaluated as the vendor's system access expanded over time

**Resolution:** Re-assess vendor tier periodically and whenever system access or integration scope changes materially, not only at initial onboarding

## Interview questions

### 1. Why is third-party risk management now considered part of an organization's own attack surface, not just a procurement concern?

High-profile breaches have repeatedly originated from compromised vendors, managed service providers, or software supply-chain components rather than the organization's own systems directly, so a vendor's security posture and every dependency effectively extend the organization's actual attack surface.

### 2. Why must vendor due diligence be continuous rather than a one-time pre-signing assessment?

A vendor's security posture, access scope, and threat exposure can change significantly after onboarding; periodic re-assessment and continuous external attack-surface monitoring catch this drift, whereas a one-time review only reflects the vendor's state at the moment of signing.

### 3. What does an SBOM enable during a critical CVE disclosure that would otherwise be very slow?

It provides a queryable inventory of every component in every application, so when a CVE is disclosed in a specific library, affected systems can be identified almost immediately by querying the SBOM data rather than manually auditing every codebase.

## Certification alignment

- SC-100 - Third-party and supply-chain risk strategy
- AZ-400 - Secure supply chain and dependency management

## References

- NIST SP 800-161: Cybersecurity Supply Chain Risk Management Practices
- CISA Software Supply Chain Security Guidance
- SLSA framework and CycloneDX/SPDX SBOM standards

## Suggested video search

third party risk management supply chain security SBOM vendor risk tiering

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
