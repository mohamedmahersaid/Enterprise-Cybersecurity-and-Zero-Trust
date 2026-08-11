---
id: 'se-encryption-key-mgmt'
title: 'Encryption & Key Management'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Data & Application Security'
branch: 'Data Protection'
---

# Encryption & Key Management

**Level:** Advanced
**Tree:** [Data & Application Security](../README.md)
**Branch:** [Data Protection](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Encryption and Key Management

Encryption protects confidentiality at two distinct states, each with its own architecture. **Encryption at rest** protects stored data — disks, databases, blobs — typically via platform-managed keys by default, upgradeable to **customer-managed keys (CMK)** stored in a dedicated key vault/HSM when compliance or sovereignty requires the customer to control the key lifecycle independently of the cloud provider. **Encryption in transit** protects data moving across networks via TLS, with architecture decisions around minimum TLS version, certificate management, and mutual TLS for service-to-service authentication in zero-trust designs.

**Key management services** (Azure Key Vault, AWS KMS, HashiCorp Vault) centralize secrets, keys, and certificates so applications never embed credentials in code or config. Key Vault distinguishes vaults (software-protected, shared) from **Managed HSM** (dedicated, FIPS 140-2 Level 3 hardware, required for the highest compliance tiers). Access is governed by RBAC (or the older access-policy model) scoped to least privilege — an application identity should only have get/list on the specific secrets it needs, never manage permissions on the vault. **Certificate lifecycle management** — issuance, auto-renewal before expiry, and revocation — is a frequent operational failure point; expired certificates cause outages more often than they cause breaches, making automated renewal and expiry alerting a core reliability control, not just a security one.

**Key rotation** policy should be automated and tested, not merely documented: Key Vault supports rotation policies that generate a new key version on a schedule or on-demand, with applications resolving to the current version via versionless URIs so rotation does not require a redeploy. For CMK scenarios, the blast radius of key compromise or accidental deletion is severe, so soft-delete and purge protection must be enabled, and break-glass recovery procedures for the key vault itself need the same rigor as break-glass identity accounts — if the vault is unavailable, everything encrypted under its keys becomes unavailable too.

## Architecture and flow

```mermaid
flowchart TD
  APP[Application] -->|managed identity, least-privilege RBAC| KV[Key Vault / Managed HSM]
  KV --> SECRETS[Secrets]
  KV --> KEYS[Encryption keys - CMK]
  KV --> CERTS[Certificates]
  KEYS --> DISK[Disk / DB / Blob encryption at rest]
  CERTS --> AUTORENEW[Auto-renewal before expiry]
  APP -->|TLS 1.2+| SVC[Downstream service - encryption in transit]
  KV --> ROTATE[Rotation policy: scheduled key version bump]
  KV --> SOFTDEL[Soft-delete + purge protection]
  SOFTDEL --> BREAKGLASS[Break-glass vault recovery procedure]
```

## Commands

### Command 1

Find certificates expiring within the next window for proactive renewal

```text
az keyvault certificate list --vault-name kv-prod --query "[?attributes.expires < '2026-09-01'].name" -o table
```

### Command 2

Review the rotation policy configured for a customer-managed key

```text
az keyvault key rotation-policy show --vault-name kv-prod --name cmk-storage
```

### Command 3

Verify soft-delete is enabled on the vault (should be true and non-optional)

```text
az keyvault show --name kv-prod --query "properties.enableSoftDelete"
```

### Command 4

Confirm whether a storage account is using platform-managed or customer-managed keys

```text
az storage account show --name stgprod --query "encryption.keySource"
```

## Automation scripts

### Test-CertificateExpiryAlert.ps1

```powershell
# Alerts on Key Vault certificates approaching expiry
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VaultName,
    [int]$WarningDays = 30
)
$ErrorActionPreference = 'Stop'
try {
    $certs = Get-AzKeyVaultCertificate -VaultName $VaultName
    if (-not $certs) { Write-Warning "No certificates found in vault $VaultName."; return }
    $now = Get-Date
    $expiring = foreach ($c in $certs) {
        $detail = Get-AzKeyVaultCertificate -VaultName $VaultName -Name $c.Name
        $daysLeft = ($detail.Expires - $now).Days
        if ($daysLeft -le $WarningDays) {
            [pscustomobject]@{ Name = $c.Name; Expires = $detail.Expires; DaysLeft = $daysLeft }
        }
    }
    if ($expiring) {
        $expiring | Sort-Object DaysLeft | Format-Table -AutoSize
        Write-Warning ("{0} certificate(s) expiring within {1} days." -f $expiring.Count, $WarningDays)
        exit 1
    }
    Write-Host 'No certificates approaching expiry.'
}
catch {
    Write-Error "Certificate expiry check failed: $($_.Exception.Message)"
    exit 1
}
```

## Lab

**Objective:** Configure customer-managed key encryption for a storage account with automated rotation and certificate expiry monitoring.

### Steps

1. Create a Key Vault with purge protection and soft-delete enabled; assign least-privilege RBAC to a managed identity only.
2. Generate a key in the vault and configure a rotation policy to auto-rotate every 90 days.
3. Configure a storage account to use the customer-managed key via the managed identity.
4. Trigger a manual key rotation and confirm the storage account continues operating without redeployment (versionless reference).
5. Import a certificate into the vault and configure an auto-renewal policy at 80% of its lifetime.
6. Run the certificate expiry script against the vault and confirm it correctly flags a certificate approaching expiry in a test scenario.

### Validation

Storage account encryption status shows customer-managed key with the correct key vault reference.,Manual key rotation produces a new key version with zero application downtime.,Expiry script correctly reports certificates within the warning window and exits non-zero.

## Operational automation

## Key lifecycle automation

- Deploy Key Vault, keys, and RBAC assignments via IaC (Bicep/Terraform) with least-privilege scoped per-application access, never broad vault-level Contributor.
- Automate rotation policies at the vault level rather than relying on manual rotation runbooks; applications must resolve versionless key/secret URIs.
- Run the certificate expiry script (above) on a daily schedule feeding Sentinel/alerting so renewals happen before expiry, not after an outage.
- Enable diagnostic logging on every vault to Log Analytics, and alert on any access-policy or RBAC change plus any unusual volume of key retrieval operations.

## Troubleshooting

### Scenario 1: Production outage traced to an expired TLS certificate

**Likely cause:** No proactive expiry monitoring; renewal was a manual, undocumented process

**Resolution:** Move all certificates into Key Vault-managed lifecycle with auto-renewal, and run scheduled expiry alerts well before the renewal deadline (30-60 days)

### Scenario 2: Key rotation breaks the application

**Likely cause:** Application pinned to a specific key version instead of resolving the versionless (latest) URI

**Resolution:** Update application configuration to reference the versionless key/secret identifier so rotation is transparent, and add an integration test that exercises rotation in a non-production vault

### Scenario 3: Accidentally deleted key vault caused permanent data loss

**Likely cause:** Soft-delete and purge protection were not enabled on the vault

**Resolution:** Enable soft-delete and purge protection as a mandatory policy (enforced via Azure Policy) on every vault, and maintain a documented break-glass recovery procedure

### Scenario 4: Auditors flag that an application's managed identity has excessive Key Vault permissions

**Likely cause:** Access was granted at Contributor/Owner scope for convenience during initial setup and never scoped down

**Resolution:** Reduce to specific get/list data-plane RBAC roles scoped to only the secrets/keys the application actually consumes, and review vault RBAC assignments quarterly

## Interview questions

### 1. When would you choose customer-managed keys over platform-managed keys?

When compliance, sovereignty, or contractual requirements demand the customer independently control the key lifecycle — including the ability to revoke access by disabling the key rather than relying on the provider. CMK also enables demonstrating cryptographic separation of duties for regulators, at the cost of added operational responsibility for rotation and availability.

### 2. What is the operational risk of enabling purge protection, and why enable it anyway?

Purge protection prevents even a Global Administrator from permanently deleting a vault or key before the retention period expires, which can complicate legitimate decommissioning. It is enabled anyway because the alternative — an attacker or mistaken admin permanently destroying keys protecting production data — is catastrophic and irreversible, while purge protection delay is merely inconvenient.

### 3. Why do certificate expiries cause more outages than breaches, and how do you engineer against it?

Certificates are often provisioned once and forgotten, with renewal as a manual, undocumented step; the failure mode is silent until the expiry date arrives and every dependent service breaks simultaneously. The fix is automated renewal tied to the key vault's certificate lifecycle plus proactive expiry alerting well ahead of the deadline, treating it as a reliability SLO.

### 4. How should application code reference secrets to survive key rotation transparently?

Always resolve the versionless (latest) URI for keys and secrets rather than pinning to a specific version, use a managed identity for authentication instead of embedded credentials, and cache with a short TTL so a rotated value is picked up promptly without requiring a redeploy.

## Certification alignment

- AZ-500 - Implement data and key management security
- SC-100 - Design a strategy for data protection and encryption
- CISSP - Domain 3: Security Architecture and Engineering (cryptography)

## References

- Microsoft Learn: Azure Key Vault keys, secrets, and certificates overview
- Microsoft Learn: Customer-managed keys for Azure services
- NIST SP 800-57: Recommendation for Key Management

## Suggested video search

Azure Key Vault encryption at rest in transit customer managed keys certificate lifecycle

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
