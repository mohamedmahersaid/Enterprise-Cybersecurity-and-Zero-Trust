---
id: 'se-email-collab-security'
title: 'Email & Collaboration Security (Phishing Defence)'
level: 'Intermediate'
forest: 'Cybersecurity'
tree: 'Endpoint, Email & Human Layer'
branch: 'Endpoint Protection & Email Security'
---

# Email & Collaboration Security (Phishing Defence)

**Level:** Intermediate
**Tree:** [Endpoint, Email & Human Layer](../README.md)
**Branch:** [Endpoint Protection & Email Security](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Email and Collaboration Security

Email remains the single most common initial access vector, and defending it requires layered controls rather than any one silver bullet. **Authentication protocols** — SPF (which servers may send for a domain), DKIM (cryptographic signing proving message integrity/origin), and DMARC (policy tying SPF/DKIM together with a reporting and enforcement action) — prevent domain spoofing when properly configured with an enforcement policy (p=reject), not just monitoring mode (p=none).

Beyond authentication, modern email security platforms apply **link and attachment sandboxing** (detonating attachments/rewriting links to check destination reputation at click-time, not just at delivery-time, since attackers weaponize benign-looking links after initial scanning passes), **impersonation detection** (flagging display-name spoofing and lookalike domains targeting executives or finance staff — business email compromise), and **anomaly detection** on mailbox behavior (impossible travel logins, mass forwarding rule creation, which is a classic post-compromise persistence technique).

Collaboration platforms (Teams, Slack, SharePoint) extend the same attack surface: external sharing controls, guest access review, and file-sharing link expiration are now core to 'email security' scope since attackers pivot to these channels once inside a tenant, and DLP must extend there too, not just to email.

Human-facing controls close the loop: a visible, one-click 'Report Phishing' button embedded in the mail client feeds real user reports back into detection tuning, and metrics like report rate and time-to-detection-from-report are strong leading indicators of program health, distinct from and complementary to security awareness training.

## Architecture and flow

```mermaid
flowchart TD
  A[Inbound Email] --> B{SPF/DKIM/DMARC pass?}
  B -->|fail, p=reject| C[Blocked at gateway]
  B -->|pass| D[Link/Attachment Sandboxing]
  D --> E[Impersonation/BEC Detection]
  E --> F[Delivered to inbox]
  F --> G[User clicks Report Phishing]
  G --> H[SOC triage + detection tuning]
  F -->|compromised anyway| I[Mailbox Rule Anomaly Detection]
  I --> J[Mass-forwarding rule found: alert]
```

## Commands

### Command 1

Query the DMARC policy record for a domain to check enforcement level (p=reject vs p=none)

```text
nslookup -type=TXT _dmarc.example.com
```

### Command 2

List mailbox forwarding rules to detect post-compromise persistence via auto-forwarding

```text
Get-InboxRule -Mailbox user@example.com | Where-Object {$_.ForwardTo -ne $null}
```

### Command 3

Review the anti-phishing policy configuration in Microsoft Defender for Office 365

```text
Get-PhishFilterPolicy -Identity Default
```

## Automation scripts

### detect_mass_forwarding.ps1

```powershell
$mailboxes = Get-Mailbox -ResultSize Unlimited
$suspicious = foreach ($mbx in $mailboxes) {
    $rules = Get-InboxRule -Mailbox $mbx.PrimarySmtpAddress -ErrorAction SilentlyContinue
    foreach ($rule in $rules) {
        if ($rule.ForwardTo -or $rule.RedirectTo) {
            [PSCustomObject]@{
                Mailbox   = $mbx.PrimarySmtpAddress
                RuleName  = $rule.Name
                Forward   = $rule.ForwardTo -join ';'
                Redirect  = $rule.RedirectTo -join ';'
            }
        }
    }
}
$suspicious | Export-Csv -Path .\forwarding_rules_audit.csv -NoTypeInformation
Write-Output "$($suspicious.Count) forwarding/redirect rules found - review forwarding_rules_audit.csv"
```

## Lab

**Objective:** Validate DMARC enforcement for a domain and build a detection query for suspicious mailbox forwarding rules.

### Steps

1. Query the SPF, DKIM, and DMARC DNS records for a test domain
2. Confirm whether DMARC policy is set to none, quarantine, or reject
3. If not at reject, review DMARC aggregate reports to identify legitimate senders needing SPF/DKIM alignment first
4. Run a script or query to enumerate all mailbox forwarding/redirect rules in a test tenant
5. Flag any external-domain forwarding rule as a high-priority investigation candidate

### Validation

DMARC record and enforcement level are correctly identified from DNS,A clear plan exists to progress from p=none to p=reject without breaking legitimate mail flow,Forwarding rule audit correctly surfaces any rule redirecting to an external domain

## Operational automation

Schedule a recurring job that reviews DMARC aggregate reports and mailbox forwarding rules tenant-wide, auto-flagging any external-domain forwarding rule created outside change control for immediate SOC review. Integrate the 'Report Phishing' button telemetry directly into the security platform so reported messages automatically trigger a retroactive search-and-purge across all mailboxes that received the same message.

## Troubleshooting

### Scenario 1: DMARC is configured but spoofed emails from the domain still reach recipients elsewhere

**Likely cause:** DMARC policy is set to p=none (monitor only) rather than p=quarantine or p=reject

**Resolution:** Progress the DMARC policy to enforcement after confirming all legitimate sending sources are properly aligned via aggregate report review

### Scenario 2: A compromised account is not detected until a customer complains about phishing emails from it

**Likely cause:** No anomaly detection on mailbox behavior such as impossible travel or new forwarding rule creation

**Resolution:** Enable and alert on sign-in risk and mailbox rule anomaly detection so compromise is caught from behavioral signals, not customer reports

### Scenario 3: Users stop reporting phishing emails

**Likely cause:** The 'Report Phishing' button provides no feedback, so users feel reports go into a void

**Resolution:** Provide automated acknowledgment and periodic recognition/feedback on report outcomes to sustain user engagement with the reporting mechanism

## Interview questions

### 1. What is the difference between SPF, DKIM, and DMARC, and why do you need all three?

SPF authorizes which mail servers may send for a domain, DKIM cryptographically signs messages to prove integrity and origin, and DMARC ties both together with a policy (monitor, quarantine, reject) and reporting; without DMARC's enforcement policy, SPF/DKIM failures do not actually stop spoofed mail from being delivered.

### 2. Why is link sandboxing done at click-time rather than only at delivery-time?

Attackers commonly host benign content at a URL when it is first scanned at delivery, then weaponize it afterward, so re-evaluating the link's reputation at the moment the user clicks catches this delayed-weaponization technique that delivery-time-only scanning misses.

### 3. Why is mailbox forwarding rule creation a significant post-compromise indicator?

It is a classic persistence technique: once an attacker compromises a mailbox, a hidden forwarding or redirect rule exfiltrates future mail even after the password is reset, so monitoring for new external-domain forwarding rules is a strong compromise indicator.

## Certification alignment

- SC-200 - Investigate and mitigate email threats
- SC-100 - Security operations strategy

## References

- M3AAWG / NIST guidance on DMARC deployment
- Microsoft Defender for Office 365 documentation
- Verizon Data Breach Investigations Report: phishing statistics

## Suggested video search

email security DMARC SPF DKIM phishing defence business email compromise

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
