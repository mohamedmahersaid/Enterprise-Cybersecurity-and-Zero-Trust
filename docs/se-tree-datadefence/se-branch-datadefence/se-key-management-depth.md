---
id: 'se-key-management-depth'
title: 'Enterprise Key Management: Envelope Encryption, HSM, BYOK and Rotation'
level: 'Expert'
forest: 'Cybersecurity'
tree: 'Data Protection and Endpoint Defence in Depth'
branch: 'Key Management and Endpoint Response'
---

# Enterprise Key Management: Envelope Encryption, HSM, BYOK and Rotation

**Level:** Expert
**Tree:** [Data Protection and Endpoint Defence in Depth](../README.md)
**Branch:** [Key Management and Endpoint Response](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Enterprise Key Management: Envelope Encryption, HSM, BYOK and Rotation

Encryption is easy to enable and hard to operate. Almost every serious failure is a **key management** failure rather than a cryptographic one - keys that cannot be rotated, keys nobody can recover, or keys held by the same party that holds the data.

## Envelope encryption is why rotation is practical

Encrypting large data directly with a master key makes rotation impossible - changing the key means re-encrypting everything.

**Envelope encryption** solves this with two layers. A **data encryption key (DEK)** encrypts the actual data. A **key encryption key (KEK)**, held in the key management service, encrypts the DEK. The encrypted DEK is stored alongside the data.

Rotating the KEK now means re-encrypting only the small DEKs, not the data - which turns rotation from a migration project into a routine operation. This is why cloud storage and database encryption is essentially always envelope-based, and understanding it explains why "rotate the key" is a cheap operation in one design and impossible in another.

## What an HSM actually provides

A **hardware security module** guarantees the private key **never leaves the device in plaintext**. Operations are performed inside the module - you send data in and get a signature or ciphertext back, but you cannot extract the key.

That is the entire value, and it matters for a specific threat: an administrator or an attacker with administrative access cannot copy the key and use it elsewhere. Software key storage cannot make that guarantee, because anything the software can read, a sufficiently privileged process can read.

The cost is operational rigidity - keys that genuinely cannot be extracted also cannot be migrated, backed up conventionally, or recovered if the HSM and its backup are lost. That is not a flaw, it is the property you paid for, and it has to be planned around rather than discovered.

## BYOK, HYOK and what they actually change

**Cloud-managed keys** are generated and held by the provider. Simple, and the provider is technically capable of decrypting your data.

**BYOK (bring your own key)** means you generate the key and import it. It changes provenance - you can prove the key was generated on your hardware - but once imported, the provider still performs operations with it. This is frequently overstated: BYOK is largely a compliance and provenance control rather than a technical barrier to provider access.

**HYOK / external key store** keeps the key entirely outside the provider, which calls out to your key service for every operation. This genuinely prevents provider access, and the cost is real: your key service becomes a hard dependency of data availability, so if it is unreachable the data is unreadable.

Being honest about which of these a regulation actually requires avoids buying HYOK complexity for a BYOK requirement.

## Rotation is not one operation

**Rotating the key** means new data uses a new key version. **Re-encrypting** means existing data is rewritten under the new key. These are different, and confusing them creates false assurance - a rotated key with no re-encryption means old data is still protected by the old key version, which matters if the reason for rotating was suspected compromise.

Rotation for hygiene needs no re-encryption. Rotation after compromise requires it.

## Deletion and the recovery paradox

**Crypto-shredding** - destroying the key to render data unreadable - is an effective deletion mechanism for data spread across backups you cannot practically erase.

It is also indistinguishable from an outage if done accidentally. Key deletion must be **soft-delete with a mandatory retention window**, and access to permanently purge a key must be more tightly controlled than access to read the data it protects - because purging is irreversible in a way that reading is not.

## Architecture and flow

```mermaid
flowchart TD
    A["Serious encryption failures are KEY MANAGEMENT failures"] --> B[Envelope encryption]
    B --> C["DEK encrypts the DATA"]
    B --> D["KEK in the KMS encrypts the DEK"]
    D --> E["Encrypted DEK stored beside the data"]
    E --> F["Rotate KEK = re-encrypt small DEKs only"]
    F --> G["Rotation becomes routine, not a migration project"]
    H[HSM] --> I["Private key NEVER leaves in plaintext"]
    I --> J["Operations happen INSIDE the module"]
    J --> K["An admin or attacker cannot copy it elsewhere"]
    I --> L["Cost: cannot migrate, cannot conventionally back up"]
    L --> M["Not a flaw - the property you paid for"]
    N[Key custody models] --> O["Cloud-managed - provider holds it, provider CAN decrypt"]
    N --> P["BYOK - you generate and import"]
    P --> Q["Changes PROVENANCE, provider still operates with it"]
    Q --> R["Largely a compliance control, not a technical barrier"]
    N --> S["HYOK / external key store - key never enters provider"]
    S --> T["Genuinely prevents provider access"]
    T --> U["Your key service becomes a HARD DEPENDENCY of availability"]
    V[Rotation] --> W["Rotate = new data uses a new key version"]
    V --> X["Re-encrypt = existing data rewritten"]
    X --> Y["Hygiene rotation needs no re-encrypt"]
    X --> Z["Compromise rotation REQUIRES it"]
    AA[Crypto-shredding] --> AB["Destroy key to render data unreadable"]
    AB --> AC["Indistinguishable from an outage if accidental"]
```

## Commands

### Command 1

Keys in a vault with their enabled state

```text
az keyvault key list --vault-name VAULT --query "[].{name:name,enabled:attributes.enabled}" -o table
```

### Command 2

Key type and permitted operations - HSM-backed types are distinguishable here

```text
az keyvault key show --vault-name VAULT --name KEY --query "{type:key.kty,ops:key.keyOps}"
```

### Command 3

Automated rotation policy - absence means rotation depends on someone remembering

```text
az keyvault key rotation-policy show --vault-name VAULT --name KEY
```

### Command 4

Soft delete and purge protection, which are what stop an accidental crypto-shred being permanent

```text
az keyvault show --name VAULT --query "{softDelete:properties.enableSoftDelete,purgeProtect:properties.enablePurgeProtection}"
```

### Command 5

KMS key inventory

```text
aws kms list-keys --query "Keys[].KeyId" --output text
```

### Command 6

Whether automatic annual rotation is enabled for a KMS key

```text
aws kms get-key-rotation-status --key-id KEY_ID
```

### Command 7

Key origin distinguishes cloud-generated from imported BYOK material

```text
aws kms describe-key --key-id KEY_ID --query "KeyMetadata.{origin:Origin,manager:KeyManager,state:KeyState}"
```

### Command 8

GCP key rotation schedule and next rotation time

```text
gcloud kms keys list --keyring RING --location LOC --format="table(name,purpose,rotationPeriod,nextRotationTime)"
```

## Automation scripts

### Key management posture auditor

```bash
#!/usr/bin/env bash
# Checks the controls that decide whether encryption is operable: rotation policy,
# protection against accidental crypto-shredding, and HSM backing where required.
set -uo pipefail
rc=0
VAULT="${1:-}"

if command -v az >/dev/null 2>&1 && [ -n "${VAULT:-}" ]; then
  echo "== Azure Key Vault: ${VAULT} =="

  props=$(az keyvault show --name "$VAULT" \
    --query "{sd:properties.enableSoftDelete,pp:properties.enablePurgeProtection}" -o tsv 2>/dev/null)
  sd=$(printf %s "$props" | awk "{print \$1}")
  pp=$(printf %s "$props" | awk "{print \$2}")

  echo "  soft delete: ${sd:-unknown}   purge protection: ${pp:-unknown}"

  if [ "${sd:-false}" != "true" ]; then
    echo "  CRITICAL: no soft delete - deleting a key permanently destroys access to its data"
    echo "            crypto-shredding is effective deletion and indistinguishable from an outage"
    rc=1
  fi

  if [ "${pp:-false}" != "true" ]; then
    echo "  WARN: no purge protection - a soft-deleted key can still be purged before retention expires"
    rc=1
  fi

  echo
  echo "  -- keys --"
  az keyvault key list --vault-name "$VAULT" \
    --query "[].name" -o tsv 2>/dev/null | while read -r key; do
      [ -n "${key:-}" ] || continue

      kty=$(az keyvault key show --vault-name "$VAULT" --name "$key" \
        --query "key.kty" -o tsv 2>/dev/null)
      pol=$(az keyvault key rotation-policy show --vault-name "$VAULT" --name "$key" 2>/dev/null || echo "")

      echo "  ${key}: type=${kty:-?}"

      case "${kty:-}" in
        *HSM*) ;;
        *) echo "    software-protected - an admin-level process can read this key material" ;;
      esac

      if [ -z "${pol:-}" ]; then
        echo "    NO rotation policy - rotation depends on someone remembering"
        rc=1
      fi
    done
fi

if command -v aws >/dev/null 2>&1; then
  echo
  echo "== AWS KMS =="
  aws kms list-keys --query "Keys[].KeyId" --output text 2>/dev/null | tr "\t" "\n" \
  | head -25 | while read -r kid; do
      [ -n "${kid:-}" ] || continue

      meta=$(aws kms describe-key --key-id "$kid" \
        --query "KeyMetadata.{m:KeyManager,o:Origin,s:KeyState}" --output text 2>/dev/null)
      mgr=$(printf %s "$meta" | awk "{print \$1}")

      # Only customer-managed keys are ours to rotate.
      [ "${mgr:-}" = "AWS" ] && continue

      rot=$(aws kms get-key-rotation-status --key-id "$kid" \
        --query "KeyRotationEnabled" --output text 2>/dev/null || echo "unknown")
      echo "  ${kid}: ${meta}  rotation=${rot}"

      if [ "${rot:-false}" != "True" ] && [ "${rot:-false}" != "true" ]; then
        echo "    rotation not enabled"
        rc=1
      fi
    done
fi

echo
echo "REMINDER: rotating a key and RE-ENCRYPTING existing data are different operations."
echo "          Hygiene rotation needs no re-encrypt; rotation after compromise requires it."
exit $rc
```

## Lab

**Objective:** Prove why envelope encryption makes rotation cheap, and that rotation alone does not protect existing data.

### Steps

1. Encrypt a large dataset directly with a master key, then attempt to rotate that key and measure what re-encryption would require.
2. Re-implement using envelope encryption with a data key wrapped by a key encryption key, and confirm the ciphertext stores the wrapped data key alongside it.
3. Rotate the key encryption key and confirm only the small wrapped keys need re-encrypting, not the data.
4. Read data written before the rotation and confirm it still decrypts, then identify which key version actually protects it.
5. Demonstrate that rotation alone left old data under the old key version, and perform explicit re-encryption to move it.
6. Disable soft delete on a test vault, delete a key, and confirm the encrypted data is now permanently unreadable - then re-enable soft delete and purge protection.

### Validation

You have shown envelope encryption turning rotation into a routine operation, and demonstrated that rotation without re-encryption leaves existing data under the old key.

## Operational automation

## Automating key management

**Enable soft delete and purge protection on every key store.** Crypto-shredding is an effective deletion mechanism and an indistinguishable outage if triggered accidentally, and permanent purge should be harder to perform than reading the data the key protects.

**Set automated rotation policies rather than relying on a calendar.** A key with no policy rotates when someone remembers, which in practice means at audit time or never.

**Distinguish rotation from re-encryption in incident response.** After a suspected key compromise, rotating alone leaves existing data protected by the compromised version - only re-encryption moves it.

**Be precise about which custody model a requirement actually needs.** BYOK changes provenance while the provider still operates with the key; only HYOK or an external key store prevents provider access, and it makes your key service a hard dependency of data availability.

## Troubleshooting

### Scenario 1: A key rotation completed but an auditor found data still protected by the old key version

**Likely cause:** Rotation makes new data use a new version; it does not rewrite existing data, which remains under the version that encrypted it

**Resolution:** Run an explicit re-encryption pass over existing data if the rotation was in response to a suspected compromise rather than routine hygiene

### Scenario 2: Deleting a key made a large volume of data permanently unreadable

**Likely cause:** The key store had no soft delete or purge protection, so key deletion was immediate and irreversible

**Resolution:** Enable soft delete with a retention window and purge protection, and restrict permanent purge more tightly than data read access

### Scenario 3: Data became unavailable when a network path failed, despite the storage being healthy

**Likely cause:** An external key store (HYOK) model was used, making the key service a hard dependency of every decryption operation

**Resolution:** Design the key service for the availability the data requires, or reassess whether the requirement genuinely needed HYOK rather than BYOK

### Scenario 4: A compliance requirement for customer-controlled keys was met with BYOK but rejected on review

**Likely cause:** BYOK changes key provenance but the provider still performs operations with the key, so it does not prevent provider access

**Resolution:** Establish whether the requirement is about provenance or about preventing provider access, and use an external key store only if genuinely required

## Interview questions

### 1. Why is envelope encryption used rather than encrypting data directly with a master key?

Because it makes key rotation practical. If you encrypt a large dataset directly with a master key, then rotating that key means re-encrypting every byte of the data, which for a substantial dataset is a migration project rather than an operation - so in practice it never happens, and organisations end up with keys that have not been rotated in years because rotation is too expensive to contemplate. Envelope encryption introduces two layers: a data encryption key actually encrypts the data, and a key encryption key held in the key management service encrypts that data key, with the wrapped data key stored alongside the ciphertext. Now rotating the key encryption key means re-encrypting only the small wrapped data keys, not the data itself - which is fast and cheap regardless of how much data there is. That is why cloud storage and database encryption is essentially always envelope-based. It is also a useful lens for evaluating any encryption design: if you cannot explain how rotation works without re-encrypting everything, rotation will not happen.

### 2. What does an HSM actually guarantee, and what does it cost?

It guarantees the key never leaves the device in plaintext. All cryptographic operations happen inside the module - you send data in and receive a signature or ciphertext back, but there is no operation that returns the key material. The specific threat this addresses is an administrator or an attacker with administrative access copying the key and using it somewhere else entirely, which software key storage fundamentally cannot prevent, because anything the software can read a sufficiently privileged process can also read. That is the whole value proposition. The cost is operational rigidity, and it is genuine rather than incidental: a key that truly cannot be extracted also cannot be migrated to another provider, cannot be backed up in the conventional sense, and cannot be recovered if the module and its backup module are both lost. People sometimes treat that as a flaw to be worked around, but it is precisely the property being paid for - the moment there is an extraction path, the guarantee is gone. So it has to be planned for with HSM-native backup and recovery mechanisms and a clear understanding of what loss of the module means.

### 3. What is the real difference between BYOK and an external key store?

Whether the provider ever holds the key. With BYOK you generate the key on your own hardware and import it into the provider key management service, which changes the provenance of the key - you can demonstrate it was created under your control, on your equipment, with your entropy. But once imported, the provider holds that key and performs cryptographic operations with it, so the provider remains technically capable of decrypting your data. BYOK is frequently presented as though it prevents that, and it does not; it is largely a compliance and provenance control. An external key store, sometimes called HYOK, is different in kind: the key never enters the provider environment at all, and the provider calls out to your key service for every operation that needs it. That genuinely does prevent provider access to plaintext. The cost is significant and often underestimated - your key service becomes a hard dependency of data availability, so if it is unreachable or slow, the data is unreadable or slow, and you have taken on operating a system with the availability requirements of the storage tier it sits in front of. The practical advice is to establish precisely what a regulation requires, because buying external-key-store complexity to satisfy a provenance requirement is a common and expensive mistake.

## Certification alignment

- CISSP - cryptography and key management domain
- Microsoft AZ-500 - Azure Security Engineer Associate
- AWS Certified Security - Specialty
- CCSP - Certified Cloud Security Professional

## References

- NIST SP 800-57 - Recommendation for Key Management
- Microsoft documentation - Azure Key Vault keys, soft delete and purge protection
- AWS documentation - KMS envelope encryption and key rotation
- Google Cloud documentation - Cloud KMS and Cloud External Key Manager

## Suggested video search

envelope encryption DEK KEK HSM BYOK HYOK external key store key rotation re-encryption crypto shredding tutorial

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
