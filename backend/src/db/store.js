import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { hashPassword } from "../security/passwords.js";

const DEFAULT_TABLES = () => ({
  organizations: [],
  sites: [],
  portal_users: [],
  refresh_tokens: [],
  otp_challenges: [],
  partner_support_grants: [],
  devices: [],
  pairing_tokens: [],
  device_sync_queue: [],
  licenses: [],
  offline_keys: [],
  ota_releases: [],
  backups: [],
  device_commands: [],
  resource_shares: [],
  persons: [],
  person_credentials: [],
  access_doors: [],
  anti_passback_zones: [],
  anti_passback_states: [],
  attendance_shifts: [],
  event_linkage_rules: [],
  acs_attendance_events: [],
  vdp_calls: [],
  api_clients: [],
  replay_nonces: [],
  p2p_sessions: [],
  audit_logs: [],
  company_profile: {
    name: "Vigil Security Systems",
    supportEmail: "security@vigil-portal.local",
    supportPhone: "",
    website: "",
    tagline: "Unified Physical Security & Control Plane",
  },
});

export function createPortalStore({ dataDir, vault }) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dbFile = path.join(dataDir, "vigil-portal-db.json");
  const initPwFile = path.join(dataDir, ".initial-superadmin-password");
  const state = DEFAULT_TABLES();

  if (fs.existsSync(dbFile)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(dbFile, "utf8"));
      if (parsed && typeof parsed === "object") {
        for (const key of Object.keys(state)) {
          if (Array.isArray(state[key]) && Array.isArray(parsed[key])) {
            state[key] = parsed[key];
          } else if (!Array.isArray(state[key]) && parsed[key] && typeof parsed[key] === "object") {
            state[key] = { ...state[key], ...parsed[key] };
          }
        }
      }
    } catch (err) {
      throw new Error(`Failed to parse local portal DB ${dbFile}: ${err.message}`);
    }
  }

  let flushTimer = null;
  function flushSync() {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    const tmp = `${dbFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600, encoding: "utf8" });
    fs.renameSync(tmp, dbFile);
    try { fs.chmodSync(dbFile, 0o600); } catch {}
  }

  function markDirty(_table) {
    // Immediate atomic write ensures consistency across crash/restart; batched micro-debounce avoided for durability
    flushSync();
  }

  // Ensure Platform Root Org + initial CSPRNG super_admin user exist
  if (state.organizations.length === 0) {
    state.organizations.push({
      id: crypto.randomUUID(),
      parent_org_id: null,
      org_type: "platform",
      slug: "vigil-platform",
      name: "Vigil Platform Root",
      branding_json: { productName: "Vigil Portal", primaryColor: "#0ea5e9" },
      status: "active",
      created_at: new Date().toISOString(),
    });
    flushSync();
  }

  if (state.portal_users.length === 0) {
    const platformOrg = state.organizations.find((o) => o.org_type === "platform") || state.organizations[0];
    const seedPw = String(process.env.VIGIL_INIT_SUPERADMIN_PASSWORD || "").trim() ||
      `Vgl!${crypto.randomBytes(9).toString("base64url")}#9`;
    state.portal_users.push({
      id: crypto.randomUUID(),
      org_id: platformOrg.id,
      email: "admin@vigil-portal.local",
      full_name: "Vigil Platform Administrator",
      password_hash: hashPassword(seedPw),
      role: "super_admin",
      mfa_enabled: false,
      mfa_secret_enc: "",
      mfa_last_step: -1,
      must_change_password: true,
      failed_attempts: 0,
      locked_until: null,
      status: "active",
      created_at: new Date().toISOString(),
    });
    fs.writeFileSync(initPwFile, `${seedPw}\n`, { mode: 0o600, encoding: "utf8" });
    flushSync();
  }

  function clearInitialPasswordFile() {
    try {
      if (fs.existsSync(initPwFile)) fs.unlinkSync(initPwFile);
    } catch {}
  }

  function getAccessibleOrgIds(authUser, requestedOrgId = "") {
    if (!authUser) return new Set();
    if (authUser.role === "super_admin") {
      if (requestedOrgId) return new Set([requestedOrgId]);
      return null; // null indicates platform-wide access
    }
    const allowed = new Set([authUser.org_id]);
    if (authUser.role === "partner_admin") {
      // Child customer orgs AND active time-boxed partner support grants
      const nowMs = Date.now();
      for (const org of state.organizations) {
        if (org.parent_org_id === authUser.org_id) {
          allowed.add(org.id);
        }
      }
      for (const g of state.partner_support_grants) {
        if (
          g.partner_org_id === authUser.org_id &&
          !g.revoked_at &&
          Date.parse(g.expires_at) > nowMs
        ) {
          allowed.add(g.customer_org_id);
        }
      }
    }
    if (requestedOrgId) {
      return allowed.has(requestedOrgId) ? new Set([requestedOrgId]) : new Set(["__DENY__"]);
    }
    return allowed;
  }

  function filterByScope(records, authUser, requestedOrgId = "") {
    const scope = getAccessibleOrgIds(authUser, requestedOrgId);
    if (scope === null) return records;
    return records.filter((r) => scope.has(r.org_id));
  }

  function assertRecordScope(record, authUser, requestedOrgId = "") {
    if (!record) return false;
    const scope = getAccessibleOrgIds(authUser, requestedOrgId);
    if (scope === null) return true;
    return scope.has(record.org_id);
  }

  return {
    state,
    dataDir,
    dbFile,
    initPwFile,
    vault,
    markDirty,
    flushSync,
    clearInitialPasswordFile,
    getAccessibleOrgIds,
    filterByScope,
    assertRecordScope,
  };
}
