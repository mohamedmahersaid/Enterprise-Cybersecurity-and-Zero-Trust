---
id: 'se-api-identity-security'
title: 'API & Identity-Layer Security'
level: 'Advanced'
forest: 'Cybersecurity'
tree: 'Data & Application Security'
branch: 'Application Security'
---

# API & Identity-Layer Security

**Level:** Advanced
**Tree:** [Data & Application Security](../README.md)
**Branch:** [Application Security](README.md)
**Forest:** [Cybersecurity](../../../README.md)

## Explanation

# API and Identity-Layer Security

Most modern applications are collections of APIs, and the identity layer securing those APIs is a common source of critical vulnerabilities when misunderstood. **OAuth 2.0** is an authorization framework, not authentication — it issues access tokens that grant scoped access to a resource on the user's behalf. **OpenID Connect (OIDC)** layers authentication on top of OAuth 2.0, adding the ID token that proves who the user is. The **authorization code flow with PKCE** is the correct grant type for essentially all interactive applications today, including single-page apps and mobile apps — PKCE (Proof Key for Code Exchange) prevents authorization code interception by binding the code exchange to a secret only the legitimate client holds. The implicit flow and resource owner password credentials grant are both deprecated for security reasons and should not appear in new designs.

**Token handling** discipline determines real-world exposure: access tokens should be short-lived, validated on every call (signature, issuer, audience, expiry — never trust an unvalidated JWT), and never stored in local storage where XSS can exfiltrate them; refresh tokens need rotation and reuse detection so a stolen refresh token is invalidated the moment the legitimate client uses its rotated replacement. Scopes should be granular and requested minimally — an API should reject a token with the wrong audience or insufficient scope regardless of what the caller claims.

**API gateway controls** centralize the enforcement that would otherwise be duplicated and inconsistently implemented per service: authentication/token validation, rate limiting and quota enforcement, request schema validation, and mutual TLS for service-to-service calls. **Secrets management** for APIs follows the same discipline as elsewhere — client secrets and API keys belong in a vault with rotation, never in source control or client-side code, and machine-to-machine authentication should prefer workload identity (managed identity, federated credentials) over long-lived static secrets wherever the platform supports it.

## Architecture and flow

```mermaid
flowchart TD
  APP[SPA / Mobile app] -->|Authorization Code + PKCE| IDP[Identity Provider - Entra ID]
  IDP --> IDTOKEN[ID token: authentication - OIDC]
  IDP --> ATOKEN[Access token: scoped authorization - OAuth2]
  APP -->|Bearer access token| GW[API Gateway]
  GW --> VALIDATE[Validate signature, issuer, audience, expiry, scope]
  VALIDATE -->|valid| API[Backend API]
  VALIDATE -->|invalid| REJECT[401/403]
  GW --> RATE[Rate limiting / quota]
  API -->|workload identity, no static secret| SVC[Downstream service]
  IDP --> REFRESH[Refresh token rotation + reuse detection]
```

## Commands

### Command 1

Verify the API correctly rejects a malformed/invalid bearer token with 401

```text
curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer invalidtoken' https://api.example.com/v1/resource
```

### Command 2

Check validity window of a client certificate used for service-to-service mTLS

```text
openssl x509 -in gateway-mtls-client.crt -noout -dates
```

### Command 3

Review the API Management policy (validation, rate limiting) applied to an API

```text
az apim api-policy show --resource-group rg-api --service-name apim-prod --api-id orders-api
```

### Command 4

Inspect (never trust without verify) a JWT's claims during troubleshooting of scope/audience issues

```text
jwt decode $ACCESS_TOKEN --no-verify
```

## Automation scripts

### validate_jwt_middleware.py

```python
"""Minimal JWT validation middleware pattern for an API (illustrative, production
services should use a maintained library such as PyJWT with a JWKS client)."""
import time

class TokenValidationError(Exception):
    pass

def validate_claims(claims: dict, expected_issuer: str, expected_audience: str, required_scope: str) -> None:
    now = int(time.time())
    if claims.get("iss") != expected_issuer:
        raise TokenValidationError("Unexpected issuer")
    aud = claims.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    if expected_audience not in aud_list:
        raise TokenValidationError("Token audience does not match this API")
    if claims.get("exp", 0) < now:
        raise TokenValidationError("Token expired")
    if claims.get("nbf") and claims["nbf"] > now:
        raise TokenValidationError("Token not yet valid")
    scopes = str(claims.get("scp", "")).split()
    if required_scope not in scopes:
        raise TokenValidationError(f"Missing required scope: {required_scope}")

def require_scope(required_scope: str):
    def decorator(handler):
        def wrapped(request, verified_claims):
            validate_claims(
                verified_claims,
                expected_issuer="https://login.microsoftonline.com/tenant-id/v2.0",
                expected_audience="api://orders-api",
                required_scope=required_scope,
            )
            return handler(request, verified_claims)
        return wrapped
    return decorator
```

## Lab

**Objective:** Implement and validate authorization-code-with-PKCE authentication and a hardened API gateway policy.

### Steps

1. Register a single-page application and a backend API in an identity provider (Entra ID), configuring the authorization code flow with PKCE.
2. Configure the API's expected audience and a custom scope, and confirm the SPA requests only that minimal scope.
3. Deploy an API gateway policy that validates token signature, issuer, audience, and required scope before forwarding to the backend.
4. Send a request with a token missing the required scope and confirm the gateway returns 403 without reaching the backend.
5. Send a request with an expired token and confirm it is rejected with 401.
6. Configure rate limiting on the gateway and confirm excess requests receive a 429 response.

### Validation

SPA successfully authenticates using authorization code + PKCE with no implicit flow fallback.,Gateway rejects insufficient-scope and expired tokens before they reach the backend service.,Rate limit enforcement returns 429 once the configured threshold is exceeded.

## Operational automation

## API security operations

- Enforce token validation and rate limiting centrally at the API gateway (APIM, Azure Front Door WAF, or equivalent) rather than duplicating logic per microservice.
- Rotate client secrets and API keys automatically via the secrets manager, and migrate service-to-service auth to workload/managed identity wherever the platform supports federated credentials.
- Ship gateway access logs and rejected-token events to Sentinel/SIEM, alerting on spikes in 401/403 responses that may indicate credential stuffing or scope-probing.
- Include an automated contract test in CI that verifies every new API route requires authentication and the intended scope before merge.

## Troubleshooting

### Scenario 1: Access token stolen via XSS is reused successfully by an attacker

**Likely cause:** Token stored in browser local storage instead of a memory-only or HttpOnly-cookie pattern, with no short expiry or reuse detection

**Resolution:** Store tokens in memory (not local storage), shorten access token lifetime, and implement refresh token rotation with reuse detection that revokes the session on replay

### Scenario 2: API accepts a token issued for a completely different application

**Likely cause:** Backend validates the token signature but never checks the audience claim

**Resolution:** Add mandatory audience validation to the token verification middleware/gateway policy, rejecting any token not issued specifically for this API

### Scenario 3: Legacy mobile app still uses the implicit grant and cannot be updated quickly

**Likely cause:** App was built before PKCE became standard guidance

**Resolution:** Prioritize migrating to authorization code with PKCE on the next release, and in the interim reduce token lifetime and add anomaly monitoring on the implicit flow's usage as a compensating control

### Scenario 4: Service-to-service calls break after a scheduled client secret rotation

**Likely cause:** Secret rotated in the vault but not synchronized to the consuming service's cached configuration

**Resolution:** Move to workload/managed identity to eliminate static secrets where possible, or automate rotation with a cache invalidation hook rather than relying on manual synchronization

## Interview questions

### 1. Explain the difference between OAuth 2.0 and OpenID Connect.

OAuth 2.0 is an authorization framework: it issues access tokens that grant scoped access to a resource on the user's behalf, but it does not define how to authenticate the user. OpenID Connect is an identity layer built on top of OAuth 2.0 that adds the ID token, a signed JWT asserting who the user is, enabling the client to actually authenticate the user rather than only obtain delegated access.

### 2. Why is authorization code with PKCE preferred over the implicit flow?

The implicit flow returns the access token directly in the browser URL fragment, exposing it to interception via browser history, referrer leakage, or a malicious redirect. Authorization code flow exchanges a short-lived code for a token via a back-channel call, and PKCE binds that exchange to a client-generated secret so even an intercepted code cannot be redeemed by an attacker, making it safe for public clients like SPAs and mobile apps.

### 3. What must an API always validate on an incoming bearer token, beyond just the signature?

Signature validity against the correct signing keys (JWKS), the issuer matches the expected identity provider, the audience matches this specific API, the token has not expired (and honors not-before), and the token carries the required scope or role for the requested operation. Skipping audience or scope checks is a common and serious vulnerability even when signature validation is correct.

### 4. How would you secure service-to-service API calls in a Zero Trust architecture?

Prefer workload identity (managed identity, federated workload identity credentials) over static client secrets so there is no long-lived secret to leak or rotate manually. Where mutual TLS is available, use it to authenticate both parties at the transport layer. Centralize token/certificate validation at an API gateway or service mesh sidecar rather than duplicating logic per service.

### 5. What API gateway controls reduce risk beyond authentication?

Rate limiting and quotas to blunt abuse and credential-stuffing attempts, request schema validation to reject malformed payloads before they reach application code, centralized logging of every request/response for detection, and consistent CORS and security header enforcement across all backend services.

## Certification alignment

- SC-300 - Implement authentication and application access management
- AZ-500 - Secure APIs and application identities
- SC-100 - Design an identity security strategy for applications

## References

- OAuth 2.0 Security Best Current Practice (IETF)
- Microsoft Learn: Microsoft identity platform - authorization code flow with PKCE
- OWASP API Security Top 10

## Suggested video search

OAuth2 OIDC PKCE API gateway security token validation best practices

---

> Validate commands, versions, permissions, licensing, and rollback procedures in an isolated lab before production use.
