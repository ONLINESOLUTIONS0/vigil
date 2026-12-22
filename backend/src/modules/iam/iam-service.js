import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { sha256Hex, timingSafeEqualStr } from "../../security/crypto-vault.js";
import { signRs256Jwt, verifyRs256Jwt } from "../../security/jwt-authority.js";
import { hashPassword, validatePasswordStrength, verifyPassword } from "../../security/passwords.js";
import { buildTotpUri, generateTotpSecret, verifyTotpCode } from "../../security/totp.js";

const ACCESS_TTL_SEC = 15 * 60; // 15 minutes (web)
const REFRESH_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 days (web)
const MOBILE_ACCESS_TTL_SEC = 24 * 60 * 60; // 24 hours (mobile keeps app smooth between wakes)
const MOBILE_REFRESH_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days sliding until manual logout/revocation
const MFA_CHALLENGE_TTL_SEC = 5 * 60;

function isMobileDeviceLabel(label = "") {
  return String(label || "").trim().toLowerCase().startsWith("mobile");
}

export function createIamService({ store, secrets, sendOtpHook = null, mailerHook = null, pushService = null }) {
  function sanitizePhone(raw) {
    return String(raw || "").trim().replace(/[^\d+]/g, "").slice(0, 32);
  }

  function phoneMatches(userPhone, inputPhone) {
    const uDigits = String(userPhone || "").replace(/\D/g, "");
    const iDigits = String(inputPhone || "").replace(/\D/g, "");
    if (!uDigits || !iDigits) return false;
    if (uDigits === iDigits) return true;
    return uDigits.length >= 10 && iDigits.length >= 10 && uDigits.slice(-10) === iDigits.slice(-10);
  }

  function sanitizeUser(u) {
    if (!u) return null;
    return {
      id: u.id,
      org_id: u.org_id,
      email: u.email,
      full_name: u.full_name,
      phone: u.phone || "",
      telegram_chat_id: u.telegram_chat_id || "",
      role: u.role,
      mfa_enabled: Boolean(u.mfa_enabled),
      must_change_password: Boolean(u.must_change_password),
      status: u.status,
      created_at: u.created_at,
    };
  }

  function issueSessionTokens(user, deviceLabel = "web") {
    const cleanLabel = String(deviceLabel || "web").slice(0, 64);
    const isMob = isMobileDeviceLabel(cleanLabel);
    const accessTtlSec = isMob ? MOBILE_ACCESS_TTL_SEC : ACCESS_TTL_SEC;
    const refreshTtlMs = isMob ? MOBILE_REFRESH_TTL_MS : REFRESH_TTL_MS;
    const accessToken = signRs256Jwt(
      {
        iss: "vigil-portal",
        typ: "access",
        sub: user.id,
        org_id: user.org_id,
        role: user.role,
        email: user.email,
      },
      secrets.jwt.privateKeyPem,
      { kid: secrets.jwt.kid, expiresInSec: accessTtlSec }
    );

    const rawRefresh = `vgl_rt_${crypto.randomBytes(36).toString("base64url")}`;
    const familyId = crypto.randomUUID();
    store.state.refresh_tokens.push({
      id: crypto.randomUUID(),
      user_id: user.id,
      token_hash: sha256Hex(rawRefresh),
      family_id: familyId,
      device_label: cleanLabel,
      expires_at: new Date(Date.now() + refreshTtlMs).toISOString(),
      revoked_at: null,
      created_at: new Date().toISOString(),
    });
    store.markDirty("refresh_tokens");
    return { accessToken, refreshToken: rawRefresh, expiresIn: accessTtlSec };
  }

  function authenticateAccessJwt(rawToken) {
    const claims = verifyRs256Jwt(rawToken, secrets.jwt.publicKeyPem, { expectedTyp: "access" });
    const user = store.state.portal_users.find((u) => u.id === claims.sub);
    if (!user || user.status !== "active") {
      throw new Error("Account inactive or missing");
    }
    return { claims, user };
  }

  function startRegistration({ email, fullName, password, orgName, phone = "", telegramChatId = "" }, ip = "") {
    const cleanEmail = String(email || "").trim().toLowerCase();
    const cleanName = String(fullName || "").trim();
    const cleanOrg = String(orgName || "").trim() || `${cleanName}'s Organization`;
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { status: 400, error: "Valid email address is required." };
    }
    if (!cleanName) return { status: 400, error: "Full name is required." };
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) return { status: 400, error: pwCheck.error };

    if (store.state.portal_users.some((u) => u.email === cleanEmail)) {
      return { status: 409, error: "An account with this email already exists." };
    }

    const orgId = crypto.randomUUID();
    const slugBase = cleanOrg.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "org";
    const org = {
      id: orgId,
      parent_org_id: null,
      org_type: "customer",
      slug: `${slugBase}-${crypto.randomBytes(3).toString("hex")}`,
      name: cleanOrg,
      branding_json: {},
      status: "active",
      created_at: new Date().toISOString(),
    };
    const user = {
      id: crypto.randomUUID(),
      org_id: orgId,
      email: cleanEmail,
      full_name: cleanName,
      phone: sanitizePhone(phone),
      telegram_chat_id: String(telegramChatId || "").trim().slice(0, 64),
      password_hash: hashPassword(password),
      role: "org_owner",
      mfa_enabled: false,
      mfa_secret_enc: "",
      mfa_last_step: -1,
      must_change_password: false,
      failed_attempts: 0,
      locked_until: null,
      status: "pending_verification",
      created_at: new Date().toISOString(),
    };
    const otpCode = String(crypto.randomInt(100000, 999999));
    store.state.organizations.push(org);
    store.state.portal_users.push(user);
    store.state.otp_challenges = store.state.otp_challenges.filter((c) => c.email !== cleanEmail);
    store.state.otp_challenges.push({
      id: crypto.randomUUID(),
      email: cleanEmail,
      user_id: user.id,
      otp_hash: sha256Hex(otpCode),
      attempts: 0,
      expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    });
    store.markDirty("organizations");
    store.markDirty("portal_users");
    store.markDirty("otp_challenges");

    const mailerActive = Boolean(sendOtpHook) || Boolean(mailerHook?.isConfigured?.());
    if (sendOtpHook) Promise.resolve(sendOtpHook(cleanEmail, otpCode)).catch(() => {});
    else if (mailerActive) Promise.resolve(mailerHook.sendOtpEmail(cleanEmail, otpCode, "verify")).catch(() => {});
    appendAuditEntry(store, {
      orgId,
      actorUserId: user.id,
      actorEmail: cleanEmail,
      actorIp: ip,
      action: "user_register_pending_otp",
      targetRef: user.id,
      outcome: "success",
    });

    return {
      status: 201,
      data: {
        ok: true,
        pendingVerification: true,
        email: cleanEmail,
        orgId,
        // Never leak OTP in production API responses; allow explicit test flag in CI/dev suites only
        ...(process.env.VIGIL_EXPOSE_TEST_OTP === "1" ? { devOtp: otpCode } : {}),
      },
    };
  }

  function verifyRegistrationOtp({ email, otp }, ip = "") {
    const cleanEmail = String(email || "").trim().toLowerCase();
    const challenge = store.state.otp_challenges.find((c) => c.email === cleanEmail);
    if (!challenge) return { status: 400, error: "No pending verification challenge found." };
    if (Date.now() > Date.parse(challenge.expires_at)) {
      return { status: 400, error: "Verification OTP has expired." };
    }
    challenge.attempts += 1;
    if (challenge.attempts > 5) {
      store.markDirty("otp_challenges");
      return { status: 429, error: "Too many OTP attempts." };
    }
    if (!timingSafeEqualStr(sha256Hex(String(otp || "").trim()), challenge.otp_hash)) {
      store.markDirty("otp_challenges");
      return { status: 400, error: "Invalid OTP code." };
    }
    const user = store.state.portal_users.find((u) => u.id === challenge.user_id);
    if (!user) return { status: 404, error: "User not found." };
    if (user.status !== "pending_verification") return { status: 400, error: "Registration challenge is no longer pending." };
    user.status = "active";
    store.state.otp_challenges = store.state.otp_challenges.filter((c) => c.id !== challenge.id);
    store.markDirty("portal_users");
    store.markDirty("otp_challenges");

    appendAuditEntry(store, {
      orgId: user.org_id,
      actorUserId: user.id,
      actorEmail: user.email,
      actorIp: ip,
      action: "user_otp_verified",
      targetRef: user.id,
      outcome: "success",
    });
    const tokens = issueSessionTokens(user, "web");
    return { status: 200, data: { ok: true, user: sanitizeUser(user), ...tokens } };
  }

  function login({ email, password, totpCode = "", deviceLabel = "web" }, ip = "") {
    const cleanEmail = String(email || "").trim().toLowerCase();
    const user = store.state.portal_users.find((u) => u.email === cleanEmail);
    if (!user) {
      appendAuditEntry(store, { actorEmail: cleanEmail, actorIp: ip, action: "login", outcome: "denied", details: { reason: "unknown_email" } });
      return { status: 401, error: "Invalid email or password." };
    }
    if (user.status === "pending_verification") {
      return { status: 403, error: "Account pending OTP email verification." };
    }
    if (user.status !== "active") {
      return { status: 403, error: "Account is suspended." };
    }
    if (user.locked_until && Date.now() < Date.parse(user.locked_until)) {
      return { status: 423, error: "Account temporarily locked due to repeated failed attempts." };
    }
    if (!verifyPassword(password, user.password_hash)) {
      user.failed_attempts = Number(user.failed_attempts || 0) + 1;
      if (user.failed_attempts >= 5) {
        user.locked_until = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      }
      store.markDirty("portal_users");
      appendAuditEntry(store, {
        orgId: user.org_id,
        actorUserId: user.id,
        actorEmail: user.email,
        actorIp: ip,
        action: "login",
        outcome: "denied",
        details: { failed_attempts: user.failed_attempts },
      });
      return { status: 401, error: "Invalid email or password." };
    }

    if (user.mfa_enabled) {
      if (!totpCode) {
        user.failed_attempts = 0;
        user.locked_until = null;
        const challengeToken = signRs256Jwt(
          { iss: "vigil-portal", typ: "mfa_challenge", sub: user.id },
          secrets.jwt.privateKeyPem,
          { kid: secrets.jwt.kid, expiresInSec: MFA_CHALLENGE_TTL_SEC }
        );
        store.markDirty("portal_users");
        return { status: 200, data: { mfaRequired: true, challengeToken } };
      }
      const secret = store.vault.decryptSecret(user.mfa_secret_enc);
      const step = verifyTotpCode(secret, totpCode);
      if (step < 0 || step <= Number(user.mfa_last_step ?? -1)) {
        user.failed_attempts = Number(user.failed_attempts || 0) + 1;
        if (user.failed_attempts >= 5) {
          user.locked_until = new Date(Date.now() + 15 * 60 * 1000).toISOString();
        }
        store.markDirty("portal_users");
        appendAuditEntry(store, { orgId: user.org_id, actorUserId: user.id, actorEmail: user.email, actorIp: ip, action: "mfa_login", outcome: "denied" });
        return { status: 401, error: "Invalid or already-used TOTP code." };
      }
      user.mfa_last_step = step;
    }

    user.failed_attempts = 0;
    user.locked_until = null;

    store.markDirty("portal_users");
    const tokens = issueSessionTokens(user, deviceLabel);
    appendAuditEntry(store, {
      orgId: user.org_id,
      actorUserId: user.id,
      actorEmail: user.email,
      actorIp: ip,
      action: "login",
      targetRef: user.id,
      outcome: "success",
    });
    return { status: 200, data: { ok: true, user: sanitizeUser(user), ...tokens } };
  }

  function verifyMfaChallenge({ challengeToken, totpCode, deviceLabel = "web" }, ip = "") {
    let claims;
    try {
      claims = verifyRs256Jwt(challengeToken, secrets.jwt.publicKeyPem, { expectedTyp: "mfa_challenge" });
    } catch {
      return { status: 401, error: "Invalid or expired MFA challenge." };
    }
    const user = store.state.portal_users.find((u) => u.id === claims.sub);
    if (!user || !user.mfa_enabled || user.status !== "active") {
      return { status: 401, error: "MFA account not available." };
    }
    if (user.locked_until && Date.now() < Date.parse(user.locked_until)) {
      return { status: 423, error: "Account temporarily locked after repeated MFA failures. Try later." };
    }
    const secret = store.vault.decryptSecret(user.mfa_secret_enc);
    const step = verifyTotpCode(secret, totpCode);
    if (step < 0 || step <= Number(user.mfa_last_step ?? -1)) {
      user.failed_attempts = Number(user.failed_attempts || 0) + 1;
      if (user.failed_attempts >= 5) {
        user.locked_until = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      }
      store.markDirty("portal_users");
      appendAuditEntry(store, { orgId: user.org_id, actorUserId: user.id, actorEmail: user.email, actorIp: ip, action: "mfa_challenge", outcome: "denied" });
      return { status: 401, error: "Invalid or already-used TOTP code." };
    }
    user.failed_attempts = 0;
    user.locked_until = null;
    user.mfa_last_step = step;
    store.markDirty("portal_users");
    const tokens = issueSessionTokens(user, deviceLabel);
    appendAuditEntry(store, { orgId: user.org_id, actorUserId: user.id, actorEmail: user.email, actorIp: ip, action: "mfa_challenge", outcome: "success" });
    return { status: 200, data: { ok: true, user: sanitizeUser(user), ...tokens } };
  }

  function beginMfaSetup(user) {
    const secret = generateTotpSecret();
    user.mfa_pending_secret_enc = store.vault.encryptSecret(secret);
    store.markDirty("portal_users");
    return { secret, otpauthUri: buildTotpUri(secret, user.email) };
  }

  function enableMfa(user, totpCode, ip = "") {
    const pending = store.vault.decryptSecret(user.mfa_pending_secret_enc || "");
    if (!pending) return { status: 400, error: "MFA setup not initiated." };
    const step = verifyTotpCode(pending, totpCode);
    if (step < 0) return { status: 400, error: "Invalid TOTP verification code." };
    user.mfa_secret_enc = store.vault.encryptSecret(pending);
    delete user.mfa_pending_secret_enc;
    user.mfa_enabled = true;
    user.mfa_last_step = step;
    store.markDirty("portal_users");
    appendAuditEntry(store, { orgId: user.org_id, actorUserId: user.id, actorEmail: user.email, actorIp: ip, action: "mfa_enabled", outcome: "success" });
    return { status: 200, data: { ok: true, mfa_enabled: true } };
  }

  function refreshSession(rawRefreshToken, ip = "") {
    const hash = sha256Hex(String(rawRefreshToken || "").trim());
    const rec = store.state.refresh_tokens.find((r) => r.token_hash === hash);
    if (!rec) return { status: 401, error: "Invalid refresh token." };

    // Reuse detection: if an already-revoked refresh token is replayed, revoke the entire token family!
    if (rec.revoked_at) {
      for (const item of store.state.refresh_tokens) {
        if (item.family_id === rec.family_id && !item.revoked_at) {
          item.revoked_at = new Date().toISOString();
        }
      }
      store.markDirty("refresh_tokens");
      appendAuditEntry(store, {
        actorUserId: rec.user_id,
        actorIp: ip,
        action: "refresh_token_reuse_detected",
        targetRef: rec.family_id,
        outcome: "denied",
      });
      return { status: 401, error: "Refresh token reuse detected; session family revoked." };
    }

    if (Date.now() > Date.parse(rec.expires_at)) {
      return { status: 401, error: "Refresh token expired." };
    }
    const user = store.state.portal_users.find((u) => u.id === rec.user_id);
    if (!user || user.status !== "active") return { status: 401, error: "Account inactive." };

    const isMob = isMobileDeviceLabel(rec.device_label);
    const accessTtlSec = isMob ? MOBILE_ACCESS_TTL_SEC : ACCESS_TTL_SEC;
    const refreshTtlMs = isMob ? MOBILE_REFRESH_TTL_MS : REFRESH_TTL_MS;
    rec.revoked_at = new Date().toISOString();
    const newRaw = `vgl_rt_${crypto.randomBytes(36).toString("base64url")}`;
    store.state.refresh_tokens.push({
      id: crypto.randomUUID(),
      user_id: user.id,
      token_hash: sha256Hex(newRaw),
      family_id: rec.family_id,
      device_label: rec.device_label,
      expires_at: new Date(Date.now() + refreshTtlMs).toISOString(),
      revoked_at: null,
      created_at: new Date().toISOString(),
    });
    const accessToken = signRs256Jwt(
      { iss: "vigil-portal", typ: "access", sub: user.id, org_id: user.org_id, role: user.role, email: user.email },
      secrets.jwt.privateKeyPem,
      { kid: secrets.jwt.kid, expiresInSec: accessTtlSec }
    );
    store.markDirty("refresh_tokens");
    return { status: 200, data: { ok: true, accessToken, refreshToken: newRaw, expiresIn: accessTtlSec, user: sanitizeUser(user) } };
  }

  function revokeRefreshToken(rawRefreshToken, ip = "") {
    const hash = sha256Hex(String(rawRefreshToken || "").trim());
    const rec = store.state.refresh_tokens.find((r) => r.token_hash === hash);
    if (rec && !rec.revoked_at) {
      rec.revoked_at = new Date().toISOString();
      store.markDirty("refresh_tokens");
      appendAuditEntry(store, { actorUserId: rec.user_id, actorIp: ip, action: "logout", outcome: "success" });
    }
    return { ok: true };
  }

  function changePassword(user, { currentPassword, newPassword }, ip = "") {
    if (!verifyPassword(currentPassword, user.password_hash)) {
      return { status: 401, error: "Current password incorrect." };
    }
    const check = validatePasswordStrength(newPassword);
    if (!check.ok) return { status: 400, error: check.error };
    user.password_hash = hashPassword(newPassword);
    user.must_change_password = false;
    for (const rt of store.state.refresh_tokens) {
      if (rt.user_id === user.id && !rt.revoked_at) rt.revoked_at = new Date().toISOString();
    }
    store.markDirty("portal_users");
    store.markDirty("refresh_tokens");
    store.clearInitialPasswordFile();
    appendAuditEntry(store, { orgId: user.org_id, actorUserId: user.id, actorEmail: user.email, actorIp: ip, action: "password_rotated", outcome: "success" });
    return { status: 200, data: { ok: true, mustChangePassword: false } };
  }

  function createOrganization(actor, { name, orgType = "customer", parentOrgId = null }, ip = "") {
    if (actor.role !== "super_admin" && !(actor.role === "partner_admin" && orgType === "customer")) {
      return { status: 403, error: "Insufficient privileges to create organization." };
    }
    const cleanName = String(name || "").trim();
    if (!cleanName) return { status: 400, error: "Organization name is required." };
    const effectiveParent = actor.role === "partner_admin" ? actor.org_id : (parentOrgId || null);
    const slug = `${cleanName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "org"}-${crypto.randomBytes(2).toString("hex")}`;
    const org = {
      id: crypto.randomUUID(),
      parent_org_id: effectiveParent,
      org_type: orgType,
      slug,
      name: cleanName,
      branding_json: {},
      status: "active",
      created_at: new Date().toISOString(),
    };
    store.state.organizations.push(org);
    store.markDirty("organizations");
    appendAuditEntry(store, { orgId: org.id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "org_create", targetRef: org.id, outcome: "success" });
    return { status: 201, data: { org } };
  }

  function createUserInOrg(actor, { orgId, email, fullName, password, role = "operator", phone = "", telegramChatId = "" }, ip = "") {
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant user creation denied." };
    }
    if (!["super_admin", "partner_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Only owners/admins can create users." };
    }
    const cleanRole = String(role || "operator").trim().toLowerCase();
    const allowedRoles = actor.role === "super_admin"
      ? ["super_admin", "partner_admin", "org_owner", "operator", "viewer"]
      : (actor.role === "partner_admin"
          ? ["partner_admin", "org_owner", "operator", "viewer"]
          : ["org_owner", "operator", "viewer"]);
    if (!allowedRoles.includes(cleanRole)) {
      return { status: 403, error: `Cannot assign role '${cleanRole}' with your privilege level.` };
    }
    role = cleanRole;
    const cleanEmail = String(email || "").trim().toLowerCase();
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { status: 400, error: "Valid email required." };
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) return { status: 400, error: pwCheck.error };
    if (store.state.portal_users.some((u) => u.email === cleanEmail)) {
      return { status: 409, error: "Email already exists." };
    }
    const user = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      email: cleanEmail,
      full_name: String(fullName || cleanEmail.split("@")[0]).trim(),
      phone: sanitizePhone(phone),
      telegram_chat_id: String(telegramChatId || "").trim().slice(0, 64),
      password_hash: hashPassword(password),
      role,
      mfa_enabled: false,
      mfa_secret_enc: "",
      mfa_last_step: -1,
      must_change_password: false,
      failed_attempts: 0,
      locked_until: null,
      status: "active",
      created_at: new Date().toISOString(),
    };
    store.state.portal_users.push(user);
    store.markDirty("portal_users");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "user_create", targetRef: user.id, outcome: "success" });
    return { status: 201, data: { user: sanitizeUser(user) } };
  }

  const VALID_GRANT_SCOPES = new Set([
    "health_only",
    "config_read",
    "config_write",
    "firmware_ota",
    "audit_read",
    "live_debug",
  ]);

  function createSupportGrant(actor, { partnerOrgId, scope = "config_read", hours = 4 }, ip = "") {
    if (!["org_owner", "super_admin"].includes(actor.role)) {
      return { status: 403, error: "Only customer owners can approve partner support access." };
    }
    const cleanScope = String(scope || "config_read").trim().toLowerCase();
    if (!VALID_GRANT_SCOPES.has(cleanScope)) {
      return { status: 400, error: `Invalid support grant scope '${cleanScope}'.` };
    }
    const partner = store.state.organizations.find((o) => o.id === partnerOrgId && o.org_type === "partner");
    if (!partner) return { status: 404, error: "Partner organization not found." };
    const grant = {
      id: crypto.randomUUID(),
      customer_org_id: actor.org_id,
      partner_org_id: partnerOrgId,
      scope: cleanScope,
      expires_at: new Date(Date.now() + Math.max(1, Math.min(168, Number(hours || 4))) * 3600_000).toISOString(),
      revoked_at: null,
      approved_by: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.partner_support_grants.push(grant);
    store.markDirty("partner_support_grants");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "partner_grant_create", targetRef: grant.id, outcome: "success", details: { scope: cleanScope, partnerOrgId } });
    return { status: 201, data: { grant } };
  }

  function listSupportGrants(actor, actingOrgId = "") {
    const orgMap = new Map(store.state.organizations.map((o) => [o.id, o]));
    const userMap = new Map(store.state.portal_users.map((u) => [u.id, u]));
    const nowMs = Date.now();
    const list = store.state.partner_support_grants.filter((g) => {
      if (actor.role === "super_admin") {
        return !actingOrgId || g.customer_org_id === actingOrgId || g.partner_org_id === actingOrgId;
      }
      if (actor.role === "partner_admin") {
        return g.partner_org_id === actor.org_id;
      }
      return g.customer_org_id === actor.org_id;
    }).map((g) => ({
      ...g,
      customer_org_name: orgMap.get(g.customer_org_id)?.name || g.customer_org_id,
      partner_org_name: orgMap.get(g.partner_org_id)?.name || g.partner_org_id,
      approved_by_email: userMap.get(g.approved_by)?.email || "",
      status: g.revoked_at ? "revoked" : (Date.parse(g.expires_at) <= nowMs ? "expired" : "active"),
    })).sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
    return { status: 200, data: { ok: true, grants: list } };
  }

  function revokeSupportGrant(actor, grantId, ip = "") {
    const grant = store.state.partner_support_grants.find((g) => g.id === grantId);
    if (!grant) return { status: 404, error: "Partner support grant not found." };
    const canRevoke =
      actor.role === "super_admin" ||
      (actor.role === "org_owner" && actor.org_id === grant.customer_org_id) ||
      (actor.role === "partner_admin" && actor.org_id === grant.partner_org_id);
    if (!canRevoke) return { status: 403, error: "Forbidden to revoke this partner support grant." };
    if (!grant.revoked_at) {
      grant.revoked_at = new Date().toISOString();
      store.markDirty("partner_support_grants");
      appendAuditEntry(store, { orgId: grant.customer_org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "partner_grant_revoke", targetRef: grant.id, outcome: "success" });
    }
    return { status: 200, data: { ok: true, grant } };
  }

  function updateUserContacts(actor, userId, { phone, telegramChatId, telegram_chat_id } = {}, ip = "") {
    const user = store.state.portal_users.find((u) => u.id === userId);
    if (!user) return { status: 404, error: "User not found." };
    const isSelf = actor.id === user.id;
    const canManage = isSelf
      || actor.role === "super_admin"
      || (["partner_admin", "org_owner"].includes(actor.role) && store.assertRecordScope({ org_id: user.org_id }, actor));
    if (!canManage) return { status: 403, error: "Insufficient privileges to update user contacts." };
    if (phone !== undefined) user.phone = sanitizePhone(phone);
    const tgVal = telegramChatId ?? telegram_chat_id;
    if (tgVal !== undefined) user.telegram_chat_id = String(tgVal || "").trim().slice(0, 64);
    store.markDirty("portal_users");
    appendAuditEntry(store, {
      orgId: user.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "user_contacts_update",
      targetRef: user.id,
      outcome: "success",
    });
    return { status: 200, data: { ok: true, user: sanitizeUser(user) } };
  }

  function registerMobileAccount({ email, name, fullName, password, otp, orgName, phone = "", telegramChatId = "" }, ip = "") {
    if (otp) {
      return verifyRegistrationOtp({ email, otp }, ip);
    }
    const cleanEmail = String(email || "").trim().toLowerCase();
    const cleanName = String(name || fullName || "").trim() || cleanEmail.split("@")[0];
    const cleanOrg = String(orgName || "").trim() || `${cleanName}'s Organization`;
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { status: 400, error: "Valid email address is required." };
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) return { status: 400, error: pwCheck.error };

    if (store.state.portal_users.some((u) => u.email === cleanEmail)) {
      return { status: 409, error: "An account with this email already exists." };
    }

    const mailerActive = Boolean(sendOtpHook) || Boolean(mailerHook?.isConfigured?.());
    const requireOtp = mailerActive || process.env.VIGIL_MOBILE_REQUIRE_OTP === "1";
    if (requireOtp) {
      return startRegistration({ email: cleanEmail, fullName: cleanName, password, orgName: cleanOrg, phone, telegramChatId }, ip);
    }

    const orgId = crypto.randomUUID();
    const slugBase = cleanOrg.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "org";
    const org = {
      id: orgId,
      parent_org_id: null,
      org_type: "customer",
      slug: `${slugBase}-${crypto.randomBytes(3).toString("hex")}`,
      name: cleanOrg,
      branding_json: {},
      status: "active",
      created_at: new Date().toISOString(),
    };
    const user = {
      id: crypto.randomUUID(),
      org_id: orgId,
      email: cleanEmail,
      full_name: cleanName,
      phone: sanitizePhone(phone),
      telegram_chat_id: String(telegramChatId || "").trim().slice(0, 64),
      password_hash: hashPassword(password),
      role: "org_owner",
      mfa_enabled: false,
      mfa_secret_enc: "",
      mfa_last_step: -1,
      must_change_password: false,
      failed_attempts: 0,
      locked_until: null,
      status: "active",
      created_at: new Date().toISOString(),
    };
    store.state.organizations.push(org);
    store.state.portal_users.push(user);
    store.markDirty("organizations");
    store.markDirty("portal_users");

    appendAuditEntry(store, {
      orgId,
      actorUserId: user.id,
      actorEmail: cleanEmail,
      actorIp: ip,
      action: "user_register_mobile",
      targetRef: user.id,
      outcome: "success",
    });
    const tokens = issueSessionTokens(user, "mobile");
    return { status: 201, data: { ok: true, user: sanitizeUser(user), ...tokens } };
  }

  function findUserForOtp({ identifier = "", email = "", phone = "", channel = "email" }) {
    const raw = String(identifier || email || phone || "").trim();
    if (!raw) return null;
    const lower = raw.toLowerCase();
    if (lower.includes("@")) {
      return store.state.portal_users.find((u) => u.email === lower && u.status === "active") || null;
    }
    if (channel === "telegram") {
      return store.state.portal_users.find((u) => String(u.telegram_chat_id || "").trim() === raw && u.status === "active") || null;
    }
    if (channel === "sms" || channel === "whatsapp") {
      return store.state.portal_users.find((u) => phoneMatches(u.phone, raw) && u.status === "active") || null;
    }
    return store.state.portal_users.find(
      (u) => u.status === "active" && (u.email === lower || phoneMatches(u.phone, raw) || String(u.telegram_chat_id || "").trim() === raw)
    ) || null;
  }

  function requestPasswordReset({ email = "", identifier = "", phone = "", channel = "email" }, ip = "") {
    const ch = String(channel || "email").trim().toLowerCase();
    if (!["email", "sms", "whatsapp", "telegram"].includes(ch)) {
      return { status: 400, error: "Unsupported OTP channel. Use email, sms, whatsapp, or telegram." };
    }
    const rawTarget = String(identifier || email || phone || "").trim();
    if (ch === "email") {
      if (!rawTarget || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawTarget.toLowerCase())) {
        return { status: 400, error: "Valid email address is required." };
      }
    } else if (!rawTarget || rawTarget.length < 4) {
      return { status: 400, error: `Valid ${ch === "telegram" ? "email or Telegram Chat ID" : "email or mobile number"} is required.` };
    }

    const exposeTest = process.env.VIGIL_EXPOSE_TEST_OTP === "1";
    if (ch === "email") {
      const mailerActive = Boolean(sendOtpHook) || Boolean(mailerHook?.isConfigured?.());
      if (!mailerActive && !exposeTest) {
        return { status: 503, error: "Email OTP delivery is not configured on this portal. Contact your administrator (Notifications & Channels)." };
      }
    } else if (ch === "sms") {
      if (!pushService?.isSmsConfigured?.() && !exposeTest) {
        return { status: 503, error: "SMS OTP delivery is not enabled on this portal. Contact your administrator (Notifications & Channels)." };
      }
    } else if (ch === "whatsapp") {
      if (!pushService?.isWhatsappConfigured?.() && !exposeTest) {
        return { status: 503, error: "WhatsApp OTP delivery is not enabled on this portal. Contact your administrator (Notifications & Channels)." };
      }
    } else if (ch === "telegram") {
      if (!pushService?.isTelegramOtpConfigured?.() && !exposeTest) {
        return { status: 503, error: "Telegram OTP delivery is not enabled on this portal. Contact your administrator (Notifications & Channels)." };
      }
    }

    const genericMsg = "If a matching account exists with this channel configured, a 6-digit OTP has been sent.";
    const user = findUserForOtp({ identifier: rawTarget, email, phone, channel: ch });
    if (!user) {
      return { status: 200, data: { ok: true, channel: ch, message: genericMsg } };
    }
    const deliveryTarget = ch === "email"
      ? user.email
      : (ch === "telegram" ? String(user.telegram_chat_id || "").trim() : String(user.phone || "").trim());
    if (!deliveryTarget && !exposeTest) {
      appendAuditEntry(store, {
        orgId: user.org_id,
        actorUserId: user.id,
        actorEmail: user.email,
        actorIp: ip,
        action: "password_reset_otp_skipped",
        targetRef: user.id,
        outcome: "skipped",
        details: { channel: ch, reason: "recipient_contact_missing" },
      });
      return { status: 200, data: { ok: true, channel: ch, message: genericMsg } };
    }

    const otpCode = String(crypto.randomInt(100000, 999999));
    store.state.otp_challenges = store.state.otp_challenges.filter((c) => c.email !== user.email && c.user_id !== user.id);
    store.state.otp_challenges.push({
      id: crypto.randomUUID(),
      email: user.email,
      user_id: user.id,
      channel: ch,
      otp_hash: sha256Hex(otpCode),
      attempts: 0,
      expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    });
    store.markDirty("otp_challenges");
    if (ch === "email") {
      if (sendOtpHook) Promise.resolve(sendOtpHook(user.email, otpCode, "reset")).catch(() => {});
      else if (mailerHook?.isConfigured?.()) Promise.resolve(mailerHook.sendOtpEmail(user.email, otpCode, "reset")).catch(() => {});
    } else if (pushService && deliveryTarget) {
      Promise.resolve(pushService.sendOtp({ channel: ch, recipient: deliveryTarget, otpCode, purpose: "reset" })).catch(() => {});
    }
    appendAuditEntry(store, {
      orgId: user.org_id,
      actorUserId: user.id,
      actorEmail: user.email,
      actorIp: ip,
      action: "password_reset_otp_request",
      targetRef: user.id,
      outcome: "success",
      details: { channel: ch },
    });
    return {
      status: 200,
      data: {
        ok: true,
        channel: ch,
        message: genericMsg,
        ...(exposeTest ? { devOtp: otpCode } : {}),
      },
    };
  }

  function resetPasswordWithOtp({ email = "", identifier = "", phone = "", otp, newPassword }, ip = "") {
    const rawTarget = String(identifier || email || phone || "").trim();
    const cleanEmail = rawTarget.toLowerCase();
    const check = validatePasswordStrength(newPassword);
    if (!check.ok) return { status: 400, error: check.error };
    const matchedUser = findUserForOtp({ identifier: rawTarget, email, phone, channel: "any" });
    const challenge = store.state.otp_challenges.find(
      (c) => c.email === cleanEmail || (matchedUser && c.user_id === matchedUser.id)
    );
    if (!challenge) return { status: 400, error: "No pending reset challenge found." };
    if (Date.now() > Date.parse(challenge.expires_at)) return { status: 400, error: "OTP has expired." };
    challenge.attempts += 1;
    if (challenge.attempts > 5) {
      store.markDirty("otp_challenges");
      return { status: 429, error: "Too many OTP attempts." };
    }
    if (!timingSafeEqualStr(sha256Hex(String(otp || "").trim()), challenge.otp_hash)) {
      store.markDirty("otp_challenges");
      return { status: 400, error: "Invalid OTP code." };
    }
    const user = store.state.portal_users.find((u) => u.id === challenge.user_id);
    if (!user) return { status: 404, error: "User not found." };
    user.password_hash = hashPassword(newPassword);
    user.failed_attempts = 0;
    user.locked_until = null;
    for (const rt of store.state.refresh_tokens) {
      if (rt.user_id === user.id && !rt.revoked_at) rt.revoked_at = new Date().toISOString();
    }
    store.state.otp_challenges = store.state.otp_challenges.filter((c) => c.id !== challenge.id);
    store.markDirty("portal_users");
    store.markDirty("refresh_tokens");
    store.markDirty("otp_challenges");
    appendAuditEntry(store, { orgId: user.org_id, actorUserId: user.id, actorEmail: user.email, actorIp: ip, action: "password_reset_otp", targetRef: user.id, outcome: "success" });
    return { status: 200, data: { ok: true, message: "Password updated successfully." } };
  }

  function getMobileProfile(user) {
    const org = store.state.organizations.find((o) => o.id === user?.org_id);
    const prof = org?.branding_json?.mobile_profiles?.[user?.id];
    return {
      selected_device_uid: String(prof?.selected_device_uid || ""),
      custom_names: prof?.custom_names && typeof prof.custom_names === "object" ? prof.custom_names : {},
      saved_nvrs: Array.isArray(prof?.saved_nvrs) ? prof.saved_nvrs : [],
    };
  }

  function updateMobileProfile(user, { selected_device_uid, custom_names, saved_nvrs } = {}) {
    const org = store.state.organizations.find((o) => o.id === user?.org_id);
    if (!org) return getMobileProfile(user);
    if (!org.branding_json || typeof org.branding_json !== "object") org.branding_json = {};
    if (!org.branding_json.mobile_profiles || typeof org.branding_json.mobile_profiles !== "object") {
      org.branding_json.mobile_profiles = {};
    }
    const prev = getMobileProfile(user);
    const nextNames = {};
    if (custom_names && typeof custom_names === "object") {
      let count = 0;
      for (const [k, v] of Object.entries(custom_names)) {
        if (count++ >= 100) break;
        const ks = String(k || "").trim().slice(0, 64);
        const vs = String(v || "").trim().slice(0, 96);
        if (ks && vs) nextNames[ks] = vs;
      }
    }
    const nextSaved = Array.isArray(saved_nvrs)
      ? saved_nvrs.slice(0, 25).map((d) => ({
          device_uid: String(d?.device_uid || "").trim().toUpperCase().slice(0, 64),
          site_name: String(d?.site_name || d?.site || store.state.company_profile?.brandName || "Vigil NVR").trim().slice(0, 120),
          lan_ip: String(d?.lan_ip || "").trim().slice(0, 64),
          vpn_ip: String(d?.vpn_ip || "").trim().slice(0, 64),
          web_port: Number(d?.web_port || d?.port || 3443),
          standalone: Boolean(d?.standalone),
        })).filter((d) => d.device_uid || d.lan_ip)
      : prev.saved_nvrs;
    org.branding_json.mobile_profiles[user.id] = {
      selected_device_uid: selected_device_uid !== undefined ? String(selected_device_uid || "").trim().slice(0, 64) : prev.selected_device_uid,
      custom_names: custom_names !== undefined ? nextNames : prev.custom_names,
      saved_nvrs: nextSaved,
      updated_at: new Date().toISOString(),
    };
    store.markDirty("organizations");
    return getMobileProfile(user);
  }

  function updateOrgBranding(actor, orgId, body = {}, ip = "") {
    const org = store.state.organizations.find((o) => o.id === orgId);
    if (!org) return { status: 404, error: "Organization not found." };
    const canEdit = actor.role === "super_admin" || (actor.role === "partner_admin" && actor.org_id === org.id);
    if (!canEdit) return { status: 403, error: "Insufficient privileges to edit organization branding." };
    const prev = org.branding_json && typeof org.branding_json === "object" ? org.branding_json : {};
    const safeUrl = (u) => {
      const s = String(u || "").trim().slice(0, 300);
      return !s || /^https?:\/\//i.test(s) ? s : "";
    };
    org.branding_json = {
      ...prev,
      brandName: String(body.brandName ?? body.brand_name ?? prev.brandName ?? org.name).trim().slice(0, 80),
      logoUrl: safeUrl(body.logoUrl ?? body.logo_url ?? prev.logoUrl ?? ""),
      supportPhone: String(body.supportPhone ?? body.support_phone ?? prev.supportPhone ?? "").trim().slice(0, 32),
      whatsappNumber: String(body.whatsappNumber ?? body.whatsapp_number ?? prev.whatsappNumber ?? "").trim().slice(0, 32),
      supportEmail: String(body.supportEmail ?? body.support_email ?? prev.supportEmail ?? "").trim().slice(0, 128),
      primaryColor: /^#[0-9a-fA-F]{6}$/.test(String(body.primaryColor || prev.primaryColor || "")) ? String(body.primaryColor || prev.primaryColor) : (prev.primaryColor || "#0ea5e9"),
    };
    store.markDirty("organizations");
    appendAuditEntry(store, { orgId: org.id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "org_branding_update", targetRef: org.slug, outcome: "success" });
    return { status: 200, data: { ok: true, org } };
  }

  return {
    sanitizeUser,
    issueSessionTokens,
    authenticateAccessJwt,
    startRegistration,
    verifyRegistrationOtp,
    registerMobileAccount,
    requestPasswordReset,
    resetPasswordWithOtp,
    getMobileProfile,
    updateMobileProfile,
    login,
    verifyMfaChallenge,
    beginMfaSetup,
    enableMfa,
    refreshSession,
    revokeRefreshToken,
    changePassword,
    createOrganization,
    createUserInOrg,
    updateUserContacts,
    updateOrgBranding,
    createSupportGrant,
    listSupportGrants,
    revokeSupportGrant,
  };
}
