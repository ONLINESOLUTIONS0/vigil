# Vigil Portal — Security & Compliance Design Standards

This repository replaces all legacy insecure patterns with fail-closed security controls suitable for enterprise and high-assurance audits:

## 1. Authentication, Session & Identity Hardening
- **No Default Secrets:** All signing keys (`JWT_PRIVATE_KEY`, `LICENSE_RSA_PRIVATE_KEY`, `OTA_ED25519_PRIVATE_KEY`, `DB_ENCRYPTION_KEY`) MUST be provisioned via KMS/Vault/environment secrets. Server startup fails immediately if any signing secret is absent or weak.
- **Password Policy & Storage:** Minimum 12 characters with complexity checks; hashed with **Argon2id** (or high-cost salted `scrypt`). Never allow 4-character self-registration or unverified public accounts.
- **MFA Enforcement:** Mandatory TOTP / WebAuthn MFA for Platform Admins, Partners, Customer Admins, and sensitive actions (door unlock, license issuance, OTA publishing, backup restore).
- **Revocable Tokens (No 30-Day Unrevocable Bearer JWTs):**
  - Short-lived asymmetric (`RS256` / `EdDSA`) **Access Tokens** (`<= 15 minutes`).
  - Opaque hashed **Refresh Tokens** persisted in DB with immediate server-side revocation (`token_version` / family tracking on theft detection).
  - Browser portal sessions strictly use `HttpOnly; Secure; SameSite=Strict` cookies + CSRF validation.

## 2. Strict Multi-Tenant Data Isolation
- Every query against tenant data (`devices`, `users`, `persons`, `doors`, `events`, `backups`) MUST filter explicitly by verified `tenant_id` (`organization_id`) derived strictly from authenticated session claims — never trust client-supplied `tenant_id` or `device_uid` without ownership/permission verification.
- Cross-tenant Partner/Installer troubleshooting MUST use **explicit customer-approved time-boxed authorization grants** logged in the audit chain.

## 3. Hardware & Credential Cryptography
- **License Signing:** `RS256` (RSA-2048/3072) or `Ed25519` asymmetric signatures bound to `hardware_id` + `device_uid` + module entitlements + monotonic ledger checks.
- **Edge Secret Vault:** Device passwords, SIP credentials, ISUP keys, and biometric templates encrypted at rest with **AES-256-GCM** envelope encryption.
- **Biometric Privacy:** Store derived mathematical templates encrypted; restrict raw facial images behind strict RBAC + retention limits + consent tracking.

## 4. Network, Supply Chain & OTA Integrity
- **TLS 1.2+ Only:** Strict CSP headers (`script-src 'self'`, zero inline `<script>` / `eval` / `innerHTML` HTML injection sinks), HSTS enabled.
- **Signed OTA Updates:** All NVR and edge firmware packages require **SHA-256** + **Ed25519** signature verification before extraction.
- **Tamper-Evident Audit Ledger:** Append-only hash-chained (`SHA-256`) audit log capturing actor, IP, target tenant/device, action, outcome, and `prev_hash -> entry_hash`.
