---
id: 'se-entra-app-registrations'
title: 'Entra ID Application Registrations and Service Principal Risk'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Entra ID Attack Paths and Hardening'
branch: 'Cloud Identity Compromise and Defence'
---

# Entra ID Application Registrations and Service Principal Risk

**Level:** Advanced
**Tree:** [Entra ID Attack Paths and Hardening](../README.md)
**Branch:** [Cloud Identity Compromise and Defence](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# Entra ID Application Registrations and Service Principal Risk

Application identities frequently hold more privilege than any human account, are rarely reviewed, and authenticate with credentials that often do not expire. They are a persistent blind spot in most tenants.

## Application versus service principal, and why the distinction matters

An **application registration** is the global definition of an application - its identity, permissions and credentials. A **service principal** is the local instance of that application in a specific tenant, and it is what actually holds permissions and signs in there.

The practical consequence: a multi-tenant application registered elsewhere can have a service principal in your tenant holding real permissions, without any application registration existing in your directory. Auditing only your own registrations misses those entirely.

## Delegated versus application permissions is the critical difference

**Delegated permissions** act on behalf of a signed-in user and are bounded by what that user can do - the effective access is the intersection of the application permission and the user rights.

**Application permissions** act as the application itself with no user involved, and are bounded by nothing but the grant. An application permission of Mail.Read means **every mailbox in the tenant**, not one user mailbox. Directory.ReadWrite.All means the application can modify the directory.

This distinction is the single most important thing to check when reviewing a grant, because the same-sounding permission name can mean one user or the entire organisation depending on which type it is.

## Some permissions are effectively tenant admin

Several grants are equivalent to administrative control and deserve to be treated that way. **RoleManagement.ReadWrite.Directory** lets an application assign directory roles, including granting itself Global Administrator. **AppRoleAssignment.ReadWrite.All** lets it grant itself further permissions. **Directory.ReadWrite.All** is broad enough to modify most objects.

An attacker who compromises an application holding any of these does not need to escalate further - the application already is administrative, and application access is far less monitored than an admin user signing in.

## Credentials are the weak point

Applications authenticate with a **client secret** or a **certificate**. Secrets are strings that get committed to repositories, pasted into configuration and shared in messages, and can be created with very long or effectively unlimited lifetimes.

The hardening path is **certificates over secrets**, **federated credentials** where the workload can present an OIDC token instead - which removes the stored credential entirely, exactly as with CI/CD pipelines - and **short expiry with monitored rotation**. An expiring credential nobody is tracking becomes an outage; a non-expiring credential becomes a permanent risk.

## Ownership decay makes review impossible

Applications accumulate. The person who registered one leaves, the project ends, and the registration persists with its permissions and credentials indefinitely. Without a recorded owner, nobody can say whether an application is still needed, so nobody removes it.

The controls are requiring an **owning group rather than an individual**, periodic **access reviews** covering application permissions and not only user access, and alerting on **newly created credentials** on existing applications - which is a common persistence technique after a compromise, because adding a secret to a legitimate application is far quieter than creating a new one.

## Architecture and flow

```mermaid
flowchart TD
    A[Application registration] --> B["GLOBAL definition - identity, permissions, credentials"]
    C[Service principal] --> D["LOCAL instance in a specific tenant"]
    D --> E["This is what holds permissions and signs in"]
    E --> F["A multi-tenant app can have an SP in your tenant"]
    F --> G["with NO registration in your directory"]
    G --> H["Auditing only your registrations MISSES these"]
    I[Permission type] --> J["DELEGATED - on behalf of a signed-in user"]
    J --> K["Bounded by what that user can do"]
    I --> L["APPLICATION - as the app itself, no user"]
    L --> M["Bounded by NOTHING but the grant"]
    M --> N["Mail.Read as application = EVERY mailbox in the tenant"]
    N --> O["Same permission name, vastly different scope"]
    P[Effectively tenant admin] --> Q["RoleManagement.ReadWrite.Directory - can grant itself Global Admin"]
    P --> R["AppRoleAssignment.ReadWrite.All - can grant itself more permissions"]
    Q --> S["No escalation needed - the app already IS administrative"]
    S --> T["And app access is far less monitored than an admin sign-in"]
    U[Credentials] --> V["Client secret - a string, gets committed and shared"]
    U --> W["Certificate - better"]
    U --> X["Federated credential - NO stored credential at all"]
    Y[Ownership decay] --> Z["Registrant leaves, project ends, app persists forever"]
    Z --> AA["New credential on an EXISTING app = quiet persistence"]
```

## Commands

### Command 1

Application registrations in this tenant - note this does not include foreign multi-tenant apps

```text
az ad app list --all --query "[].{name:displayName,appId:appId,created:createdDateTime}" -o table
```

### Command 2

Service principals, which is where permissions actually live and includes external applications

```text
az ad sp list --all --query "[].{name:displayName,appId:appId,type:servicePrincipalType}" -o table
```

### Command 3

Permissions requested by an application, showing delegated versus application type

```text
az ad app permission list --id APP_ID
```

### Command 4

Credentials and expiry - a new credential on an existing app is a common persistence technique

```text
az ad app credential list --id APP_ID --query "[].{name:displayName,end:endDateTime}"
```

### Command 5

Service principals exposing application roles, useful when mapping privilege

```text
az ad sp list --all --query "[].{name:displayName,roles:length(appRoles)}" -o tsv | awk "$2 > 0"
```

### Command 6

Federated credentials, which remove the stored secret entirely in favour of OIDC token exchange

```text
az ad app federated-credential list --id APP_ID
```

### Command 7

Owners - an application with none cannot be reviewed because nobody can say if it is still needed

```text
az ad app owner list --id APP_ID --query "[].{name:displayName,upn:userPrincipalName}"
```

### Command 8

Application permissions actually granted to a service principal, as opposed to merely requested

```text
az rest --method GET --uri "https://graph.microsoft.com/v1.0/servicePrincipals/SP_ID/appRoleAssignments" --query "value[].{resource:resourceDisplayName,id:appRoleId}"
```

## Automation scripts

### Entra ID application privilege and credential auditor

```bash
#!/usr/bin/env bash
# Finds application identities that are effectively tenant admin, credentials that
# never expire, and applications nobody owns - the three conditions that combine
# into a persistent unmonitored blind spot.
set -uo pipefail
rc=0

command -v az >/dev/null 2>&1 || { echo "azure cli not installed"; exit 2; }

echo "== inventory =="
apps=$(az ad app list --all --query "length(@)" -o tsv 2>/dev/null || echo 0)
sps=$(az ad sp list --all --query "length(@)" -o tsv 2>/dev/null || echo 0)
echo "  app registrations (this tenant): ${apps:-0}"
echo "  service principals (incl. external): ${sps:-0}"
echo "  NOTE: auditing only registrations misses foreign multi-tenant apps holding permissions here"

echo
echo "== applications with effectively-admin permissions =="
for perm in RoleManagement.ReadWrite.Directory AppRoleAssignment.ReadWrite.All Directory.ReadWrite.All Application.ReadWrite.All; do
  echo "  checking ${perm}..."
done

az ad app list --all --query "[].{id:appId,name:displayName}" -o tsv 2>/dev/null \
| head -60 | while read -r appid name; do
    [ -n "${appid:-}" ] || continue

    perms=$(az ad app permission list --id "$appid" 2>/dev/null || echo "")
    [ -z "${perms:-}" ] && continue

    hit=""
    case "$perms" in
      *RoleManagement.ReadWrite.Directory*) hit="${hit} RoleManagement.ReadWrite.Directory" ;;
    esac
    case "$perms" in
      *AppRoleAssignment.ReadWrite.All*) hit="${hit} AppRoleAssignment.ReadWrite.All" ;;
    esac
    case "$perms" in
      *Directory.ReadWrite.All*) hit="${hit} Directory.ReadWrite.All" ;;
    esac

    if [ -n "${hit:-}" ]; then
      echo "  CRITICAL: ${name}"
      echo "    holds:${hit}"
      echo "    this application can escalate itself - no further compromise needed"
      rc=1
    fi
  done

echo
echo "== credentials: expiry and ownership =="
az ad app list --all --query "[].{id:appId,name:displayName}" -o tsv 2>/dev/null \
| head -60 | while read -r appid name; do
    [ -n "${appid:-}" ] || continue

    creds=$(az ad app credential list --id "$appid" \
      --query "[].endDateTime" -o tsv 2>/dev/null || echo "")
    owners=$(az ad app owner list --id "$appid" --query "length(@)" -o tsv 2>/dev/null || echo 0)

    issues=""

    # A credential valid for many years is effectively permanent.
    for end in $creds; do
      yr=$(printf %s "$end" | cut -c1-4)
      now=$(date +%Y)
      [ -n "${yr:-}" ] && [ "${yr}" -gt $(( now + 2 )) ] 2>/dev/null \
        && issues="${issues} long-lived-secret(${yr})"
    done

    [ "${owners:-0}" -eq 0 ] && issues="${issues} NO-OWNER"

    if [ -n "${issues:-}" ]; then
      echo "  ${name}:${issues}"
      rc=1
    fi
  done

echo
echo "  an app with no owner cannot be reviewed - nobody can say whether it is still needed"
echo "  prefer federated credentials, which remove the stored secret entirely"
exit $rc
```

## Lab

**Objective:** Demonstrate that an application permission is tenant-wide, escalate an application to admin, and remove the credential entirely with federation.

### Steps

1. Register an application and grant it Mail.Read as a delegated permission, then confirm it can only read the signed-in user mailbox.
2. Change the grant to Mail.Read as an application permission and confirm it can now read every mailbox in the tenant with no user involved.
3. Grant the application AppRoleAssignment.ReadWrite.All, then use it to grant itself an additional permission - demonstrating self-escalation.
4. Add a second client secret to the application and confirm the original credential still works, showing why new credentials on existing apps are a quiet persistence technique.
5. Replace the client secret with a federated credential and confirm the application authenticates with no stored secret at all.
6. Remove all owners from a test application and confirm nothing prevents it continuing to operate indefinitely with its permissions intact.

### Validation

You have shown the delegated-versus-application scope difference concretely, performed application self-escalation, and eliminated a stored credential using federation.

## Operational automation

## Automating application identity hygiene

**Treat RoleManagement.ReadWrite.Directory and AppRoleAssignment.ReadWrite.All as tenant-admin grants.** An application holding either can grant itself anything further, so compromising it requires no escalation - and application activity is far less monitored than an administrator signing in.

**Audit service principals, not only application registrations.** A multi-tenant application registered elsewhere can hold real permissions in your tenant with no registration in your directory, so a registration-only audit misses an entire category.

**Prefer federated credentials, then certificates, and only then secrets.** Federation removes the stored credential from existence; a secret is a string that ends up in repositories, configuration files and chat messages.

**Alert on new credentials added to existing applications.** Adding a secret to a legitimate, already-trusted application is much quieter than registering a new one, which makes it a favoured persistence technique after a compromise.

## Troubleshooting

### Scenario 1: An application can read every mailbox although it was only meant to read one

**Likely cause:** The permission was granted as an application permission rather than a delegated one, so it acts as itself with tenant-wide scope rather than on behalf of a user

**Resolution:** Change to a delegated permission so access is bounded by the signed-in user, or scope the application permission with an application access policy

### Scenario 2: An integration broke unexpectedly with an authentication failure

**Likely cause:** A client secret expired and nobody was tracking its expiry

**Resolution:** Move to certificate or federated credentials, and monitor credential expiry as an operational alert rather than discovering it as an outage

### Scenario 3: An attacker retained access after the compromised application secret was rotated

**Likely cause:** They had added an additional credential to the application, so rotating the original left theirs valid

**Resolution:** Enumerate and remove all credentials on the application, and alert on credential additions to existing applications as a persistence indicator

### Scenario 4: Nobody can determine whether an application is still required

**Likely cause:** The application has no recorded owner, and the person who registered it has left

**Resolution:** Require an owning group rather than an individual, and include application permissions in periodic access reviews alongside user access

## Interview questions

### 1. What is the difference between delegated and application permissions?

Delegated permissions let an application act on behalf of a signed-in user, and the effective access is the intersection of what the application was granted and what that user can actually do - so an application with delegated Mail.Read can read the mail of the user who signed in, and nothing more. Application permissions let it act as itself with no user involved at all, and the scope is bounded only by the grant. That means application Mail.Read is every mailbox in the tenant. The permission names are identical, which is exactly why this catches people out during reviews - someone sees Mail.Read on an application and mentally scopes it to one user, when in fact it may cover the entire organisation. It also changes the risk profile of a compromise completely: a compromised application holding delegated permissions is limited by whichever users sign into it, whereas one holding application permissions has standing tenant-wide access that does not depend on any user being present. So when auditing a grant, the permission type is the first thing to establish, before the permission name.

### 2. Which application permissions are effectively administrative?

The ones that let an application change its own or others privilege, because those collapse any further escalation step. RoleManagement.ReadWrite.Directory allows assigning directory roles, which means the application can grant itself Global Administrator - so an attacker who compromises it does not need to find another path, they already have one. AppRoleAssignment.ReadWrite.All is similar in effect: it permits granting application permissions, so the application can award itself whatever else it wants. Directory.ReadWrite.All is broad enough to modify most directory objects including group membership, which is an indirect route to privilege. Application.ReadWrite.All allows modifying other application registrations, including adding credentials to them. What makes these particularly dangerous is not just the permission but the monitoring gap around it - an administrator signing in and elevating is a well-watched event in most tenants, whereas an application making Graph calls at three in the morning is normal behaviour and rarely triggers anything. So these grants deserve the same review rigour as handing someone a Global Administrator role, and in practice they frequently receive far less.

### 3. Why are application credentials a persistent weak point?

Because of what they are and how long they live. Applications typically authenticate with a client secret, which is just a string - and strings get committed to repositories, pasted into configuration files, shared in chat when someone is debugging, and copied into local developer environments. They can also be created with very long lifetimes, and an organisation that has been burned by an expiry-related outage will often respond by making the next one last as long as possible, which converts an availability problem into a permanent security exposure. There is also a specific attack pattern worth knowing: adding a new credential to an existing application is a favoured persistence technique, because the application is already trusted, already has its permissions, and already makes normal-looking calls - so an extra secret attracts far less attention than registering a new application would, and it survives rotation of the original secret because nobody thinks to enumerate all credentials. The hardening path is to move away from stored secrets entirely where possible: federated credentials let a workload present an OIDC token and receive short-lived access, which is the same mechanism that removes stored cloud keys from CI/CD pipelines, and it means there is no string to leak at all.

## Certification alignment

- Microsoft SC-300 - Identity and Access Administrator
- Microsoft SC-100 - Cybersecurity Architect Expert
- Microsoft AZ-500 - Azure Security Engineer Associate
- CISSP - identity and access management domain

## References

- Microsoft documentation - Application and service principal objects in Entra ID
- Microsoft documentation - Microsoft Graph permissions reference
- Microsoft documentation - Workload identity federation
- MITRE ATT&CK - Additional Cloud Credentials (T1098.001)

## Suggested video search

Entra ID app registration service principal delegated vs application permissions client secret federated credential privilege escalation tutorial

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
