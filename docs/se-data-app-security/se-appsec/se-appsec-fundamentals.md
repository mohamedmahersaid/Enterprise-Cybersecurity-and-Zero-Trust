---
id: 'se-appsec-fundamentals'
title: 'Application Security Fundamentals'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Data & Application Security'
branch: 'Application Security'
---

# Application Security Fundamentals

**Level:** Advanced
**Tree:** [Data & Application Security](../README.md)
**Branch:** [Application Security](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Application Security Fundamentals

Application security shifts risk left: it is cheaper to design out a vulnerability class than to patch it in production. The **OWASP Top 10** catalogs the most impactful recurring web application risk categories — broken access control, cryptographic failures, injection, insecure design, security misconfiguration, vulnerable components, authentication failures, data integrity failures, insufficient logging, and server-side request forgery. Its value is not the list itself but what it signals: **broken access control** and **insecure design** now outrank injection, meaning architecture and authorization decisions matter more than input-sanitization tricks alone.

A **secure SDLC** embeds security at every phase rather than as a pre-release gate: security requirements gathered alongside functional ones, threat modeling during design, static/dynamic analysis and dependency scanning during build, penetration testing before release, and a defined vulnerability disclosure and patch process after release. **Threat modeling with STRIDE** (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege) systematically walks a data-flow diagram of the application, asking for each element and trust boundary which STRIDE categories apply and what mitigates them — turning security review from an unstructured code read into a repeatable design exercise that catches architectural flaws no scanner would find.

Practically, this means: parameterized queries and ORM usage to eliminate injection classes, centralized authorization checks (not scattered per-endpoint logic) to prevent broken access control, dependency scanning (Software Composition Analysis) gating builds against known-vulnerable libraries, and structured logging of security-relevant events (auth failures, privilege changes) feeding the SOC rather than living only in local application logs. Security-by-design succeeds when it is a shared engineering practice with tooling in the pipeline, not a separate team's late-stage review.

## Architecture and flow

```mermaid
flowchart TD
  REQ[Requirements: security stories] --> DESIGN[Design: STRIDE threat model]
  DESIGN --> BUILD[Build: SAST + SCA in CI]
  BUILD --> TEST[Test: DAST + manual pentest]
  TEST --> RELEASE[Release gate: no critical findings open]
  RELEASE --> OPS[Operate: security logging to SIEM]
  OPS --> DISCLOSE[Vulnerability disclosure + patch process]
  DISCLOSE -.feedback.-> REQ
  DESIGN --> STRIDE{STRIDE per trust boundary}
  STRIDE --> S[Spoofing -> auth]
  STRIDE --> T[Tampering -> integrity checks]
  STRIDE --> E[Elevation -> authorization checks]
```

## Commands

### Command 1

Scan Node.js dependencies for known high/critical vulnerabilities (SCA)

```text
npm audit --audit-level=high
```

### Command 2

Scan a repository filesystem for vulnerable dependencies and misconfigurations

```text
trivy fs --severity HIGH,CRITICAL .
```

### Command 3

Run static analysis rules mapped to OWASP Top 10 categories against source code

```text
semgrep --config p/owasp-top-ten .
```

### Command 4

Run an automated dynamic application security test (DAST) baseline scan

```text
zap-cli quick-scan --self-contained http://localhost:8080
```

## Automation scripts

### stride_threat_model_checklist.py

```python
#!/usr/bin/env python3
"""Generates a STRIDE threat-modeling checklist for a list of application components.
Usage: python stride_threat_model_checklist.py components.txt
"""
import sys

STRIDE = {
    "Spoofing": "Is identity verified before this component acts on a request?",
    "Tampering": "Can data in transit or at rest be modified undetected?",
    "Repudiation": "Are security-relevant actions logged with non-repudiable identity?",
    "Information Disclosure": "Could this component leak data to an unauthorized party?",
    "Denial of Service": "Can this component be exhausted or crashed by a hostile input?",
    "Elevation of Privilege": "Could a low-privilege caller reach a high-privilege action here?",
}

def main():
    if len(sys.argv) != 2:
        print("Usage: stride_threat_model_checklist.py <components_file>")
        sys.exit(1)
    try:
        with open(sys.argv[1], "r", encoding="utf-8") as f:
            components = [line.strip() for line in f if line.strip()]
    except OSError as exc:
        print(f"Error reading components file: {exc}")
        sys.exit(1)
    if not components:
        print("No components found in input file.")
        sys.exit(1)
    for component in components:
        print(f"\n=== Component: {component} ===")
        for category, question in STRIDE.items():
            print(f"[{category}] {question}")
    print(f"\nGenerated STRIDE checklist for {len(components)} component(s).")

if __name__ == "__main__":
    main()
```

## Lab

**Objective:** Threat model a sample three-tier application with STRIDE and remediate one identified access-control flaw.

### Steps

1. Draw a data-flow diagram of a sample web app: browser, API, database, with trust boundaries marked.
2. For each component, apply STRIDE using the checklist script above and record findings.
3. Identify a broken access control finding, such as an API endpoint checking authentication but not authorization for object ownership.
4. Fix the endpoint to enforce centralized authorization (verify the caller owns or is entitled to the requested object).
5. Add a SAST rule or unit test that would have caught the missing authorization check.
6. Run an SCA scan on the app's dependencies and remediate any critical findings.

### Validation

STRIDE checklist produced for every component and trust boundary in the diagram.,Previously vulnerable endpoint now returns 403 for a request to another user's object.,SCA scan shows zero unresolved critical vulnerabilities.

## Operational automation

## Secure SDLC in the pipeline

- Gate CI on SAST (Semgrep/CodeQL) and SCA (npm audit, Trivy, Dependabot) with build failure on critical/high findings above an agreed threshold.
- Run DAST baseline scans against ephemeral staging environments on every release candidate.
- Require a documented STRIDE threat model artifact for any new service or major architectural change, reviewed alongside the design document.
- Ship authentication failures, authorization denials, and privilege changes as structured security events to the SIEM, not only to application logs.

## Troubleshooting

### Scenario 1: Broken access control found in production despite passing authentication checks

**Likely cause:** Authorization logic scattered per-endpoint instead of centralized, missing an object-ownership check on one path

**Resolution:** Centralize authorization in a shared middleware/policy layer that checks object-level entitlement, not just role, and add regression tests per endpoint

### Scenario 2: SCA scan blocks every build with dozens of transitive dependency findings

**Likely cause:** No triage process; every finding treated as equally blocking regardless of exploitability or reachability

**Resolution:** Triage findings by severity and reachability (is the vulnerable code path actually invoked), set a realistic threshold, and track accepted-risk exceptions with expiry

### Scenario 3: Threat modeling sessions produce long lists nobody acts on

**Likely cause:** No owner or tracking assigned to findings; treated as a one-time compliance exercise

**Resolution:** Convert each STRIDE finding into a tracked backlog item with an owner and target sprint, and revisit the model whenever the architecture changes materially

### Scenario 4: Security review only happens right before release, causing delays

**Likely cause:** Security engaged only at the gate instead of during design

**Resolution:** Move threat modeling and security requirements into the design phase, and use automated SAST/SCA gates continuously in CI rather than a manual late-stage review

## Interview questions

### 1. Why has broken access control overtaken injection as the top OWASP risk?

Modern frameworks and ORMs have made classic injection significantly harder to introduce accidentally, while authorization logic remains largely custom, scattered across endpoints, and rarely tested as rigorously as authentication. Attackers find it easier to reach another user's data by manipulating an object identifier than to inject SQL through a parameterized query.

### 2. Walk through applying STRIDE to a new microservice.

Draw its data-flow diagram including every trust boundary (client to API, API to database, API to downstream service). For each element, ask the six STRIDE questions — can identity be spoofed here, can data be tampered with, is there sufficient audit logging, could data be disclosed, can it be denied service, could privilege be elevated — and record and prioritize the credible findings as design changes, not just as a report.

### 3. What is the difference between SAST, DAST, and SCA, and when do you use each?

SAST analyzes source code for known-bad patterns without running the app, catching issues early in the pipeline. DAST tests the running application from the outside, finding runtime and configuration issues SAST misses. SCA scans dependencies for known-vulnerable library versions. A mature pipeline runs all three at different stages: SAST/SCA on every commit, DAST against staging before release.

### 4. How do you keep a secure SDLC from becoming a bottleneck that teams route around?

Automate the checks into the existing CI/CD pipeline rather than a manual separate gate, give fast and actionable feedback (specific finding plus fix guidance), triage by real exploitability instead of blocking on every low-severity item, and make threat modeling a lightweight design-review artifact rather than a heavyweight document.

## Certification alignment

- SC-100 - Design a strategy for secure application development
- AZ-500 - Implement security for applications
- CISSP - Domain 8: Software Development Security

## References

- OWASP Top 10 (owasp.org)
- Microsoft Threat Modeling Tool and STRIDE methodology
- NIST SP 800-218 Secure Software Development Framework (SSDF)

## Suggested video search

OWASP Top 10 secure SDLC STRIDE threat modeling application security architect

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
