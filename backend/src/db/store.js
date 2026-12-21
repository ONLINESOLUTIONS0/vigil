import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { hashPassword } from "../security/passwords.js";

export const DEFAULT_PRICING_PLANS = [
  {
    id: "trial",
    name: "7-Day Free Trial",
    badge: "Instant Start",
    channels: "Up to 32 CH",
    monthlyPrice: "Free",
    yearlyPrice: "7 Days",
    monthlyPeriod: "trial",
    yearlyPeriod: "no card needed",
    featured: false,
    description: "Every new ABSNet NVR starts with a hardware-anchored 7-day full evaluation license.",
    features: [
      "Up to 32 IP / NVR camera channels",
      "Zero-VPN WSS cloud relay & Mobile App",
      "Face ID Recognition & ANPR detection",
      "Upgrade anytime online or via VGL1. key",
    ],
  },
  {
    id: "starter",
    name: "Starter NVR",
    badge: "Small Sites",
    channels: "8 Channels",
    monthlyPrice: "₹999",
    yearlyPrice: "₹9,999",
    monthlyPeriod: "/ month",
    yearlyPeriod: "/ year · Save 17%",
    featured: false,
    description: "Built for retail shops, clinics, offices, and single-site perimeter monitoring.",
    features: [
      "Up to 8 IP / NVR camera channels",
      "Full-grid Android app & Web live view",
      "Motion, Face ID & Push alert snapshots",
      "RS256 cloud sync with 30-day offline grace",
    ],
  },
  {
    id: "business",
    name: "Business Pro",
    badge: "Most Popular",
    channels: "16 Channels",
    monthlyPrice: "₹1,999",
    yearlyPrice: "₹19,999",
    monthlyPeriod: "/ month",
    yearlyPeriod: "/ year · Save 17%",
    featured: true,
    description: "Ideal for warehouses, schools, hotels, and multi-operator security teams.",
    features: [
      "Up to 16 camera channels + Access Control",
      "Multi-user sharing with role permissions",
      "Live ANPR number plate log & watchlists",
      "Priority WSS relay & remote playback",
    ],
  },
  {
    id: "enterprise",
    name: "Enterprise & Air-Gap",
    badge: "32–256 CH",
    channels: "32–256 CH",
    monthlyPrice: "₹3,499",
    yearlyPrice: "₹34,999",
    monthlyPeriod: "/ month",
    yearlyPeriod: "/ year · Lifetime Opt.",
    featured: false,
    description: "Scalable commercial & government security with offline VGL1. cryptographic keys.",
    features: [
      "32 to 256 camera channels per NVR node",
      "Air-Gap Offline VGL1. & Lifetime keys",
      "VDP SIP Intercom & Biometric Attendance",
      "Custom branding, OpenAPI & SLA support",
    ],
  },
];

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
  license_plans: [],
  channel_slabs: [],
  customer_registrations: [],
  billing_orders: [],
  ota_releases: [],
  backups: [],
  device_commands: [],
  resource_shares: [],
  share_invites: [],
  site_handovers: [],
  unbind_requests: [],
  partner_credit_wallets: [],
  partner_credit_ledger: [],
  hardware_migrations: [],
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
  push_tokens: [],
  replay_nonces: [],
  p2p_sessions: [],
  audit_logs: [],
  billing_settings: {
    gateway_provider: "sandbox",
    currency: "INR",
    slab_pricing_strategy: "graduated",
    base_installation_minor: 150000,
    min_channels: 1,
    max_channels: 256,
    default_channels: 8,
    tax_rate_pct: 0,
    tax_label: "GST",
    tax_inclusive: false,
    smtp_host: "",
    smtp_port: 587,
    smtp_secure: "starttls",
    smtp_user: "",
    smtp_pass_enc: "",
    smtp_from_email: "",
    smtp_from_name: "Vigil Portal",
    enable_expiry_reminders: true,
    enable_health_alerts: true,
    enable_recovery_alerts: true,
    offline_alert_minutes: 15,
    disk_alert_pct: 90,
    cpu_alert_pct: 95,
    alert_email_to: "",
    telegram_bot_token_enc: "",
    telegram_chat_id: "",
    webhook_url: "",
    webhook_secret_enc: "",
    razorpay_key_id: "",
    razorpay_key_secret_enc: "",
    razorpay_webhook_secret_enc: "",
    stripe_publishable_key: "",
    stripe_secret_key_enc: "",
    stripe_webhook_secret_enc: "",
    landing_title: "Register & Activate Your Vigil iVMS / NVR License",
    landing_subtitle: "Enter your customer & camera details, select your channel slab plan, and complete secure one-time activation.",
    terms_url: "",
    allow_self_service_checkout: true,
    auto_extend_from_current_expiry: true,
  },
  company_profile: {
    name: "Aief Business Solutions Private Limited",
    brandName: "ABSNet Vigil",
    supportEmail: "support@absnet.in",
    supportPhone: "",
    whatsappNumber: "",
    website: "https://vigil.absnet.in",
    tagline: "Enterprise AI Surveillance, Cloud NVR Relay & Unified Physical Security",
    aboutText:
      "Centralized multi-site VMS, Face Recognition, ANPR, Access Control, VDP Intercom, and Biometric Attendance — built for Zero-VPN remote monitoring and air-gapped deployments.",
    address: "Enterprise Security & AI Surveillance Solutions · India",
    supportHours: "Mon–Sat · 9:30 AM – 6:30 PM IST",
    pricingPlans: DEFAULT_PRICING_PLANS.map((p) => ({ ...p, features: [...p.features] })),
  },
});

export function createPortalStore({ dataDir, vault, mysql = null, preloadedTables = null }) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dbFile = path.join(dataDir, "vigil-portal-db.json");
  const initPwFile = path.join(dataDir, ".initial-superadmin-password");
  const state = DEFAULT_TABLES();

  const sourceObj = preloadedTables || (fs.existsSync(dbFile) ? JSON.parse(fs.readFileSync(dbFile, "utf8")) : null);
  if (sourceObj && typeof sourceObj === "object") {
    for (const key of Object.keys(state)) {
      if (Array.isArray(state[key]) && Array.isArray(sourceObj[key])) {
        state[key] = sourceObj[key];
      } else if (!Array.isArray(state[key]) && sourceObj[key] && typeof sourceObj[key] === "object") {
        state[key] = { ...state[key], ...sourceObj[key] };
      }
    }
    if (!Array.isArray(state.company_profile.pricingPlans) || !state.company_profile.pricingPlans.length) {
      state.company_profile.pricingPlans = DEFAULT_PRICING_PLANS.map((p) => ({ ...p, features: [...p.features] }));
    }
  }

  function flushSync() {
    if (mysql) {
      return mysql.flushSync();
    }
    const tmp = `${dbFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600, encoding: "utf8" });
    fs.renameSync(tmp, dbFile);
    try { fs.chmodSync(dbFile, 0o600); } catch {}
    return Promise.resolve();
  }

  function markDirty(table = "") {
    if (mysql) {
      mysql.scheduleSync(table, state);
      return;
    }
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
    markDirty("organizations");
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
    markDirty("portal_users");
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
      return null;
    }
    const allowed = new Set([authUser.org_id]);
    if (authUser.role === "partner_admin") {
      const nowMs = Date.now();
      for (const org of state.organizations) {
        if (org.parent_org_id === authUser.org_id) allowed.add(org.id);
      }
      for (const g of state.partner_support_grants) {
        if (g.partner_org_id === authUser.org_id && !g.revoked_at && Date.parse(g.expires_at) > nowMs) {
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

  const PARTNER_SCOPE_CAPABILITIES = {
    health_only: new Set(["read_devices"]),
    config_read: new Set(["read_devices", "read_settings"]),
    config_write: new Set(["read_devices", "read_settings", "write_settings", "command"]),
    firmware_ota: new Set(["read_devices", "ota"]),
    audit_read: new Set(["read_devices", "read_audit"]),
    live_debug: new Set(["read_devices", "read_settings", "relay"]),
  };

  function getPartnerGrantForOrg(authUser, targetOrgId) {
    if (!authUser || authUser.role !== "partner_admin" || !targetOrgId) return null;
    const nowMs = Date.now();
    const active = state.partner_support_grants.filter(
      (g) => g.partner_org_id === authUser.org_id && g.customer_org_id === targetOrgId && !g.revoked_at && Date.parse(g.expires_at) > nowMs
    );
    return active.length ? active : null;
  }

  function hasDirectOrgOwnership(authUser, targetOrgId) {
    if (!authUser || !targetOrgId) return false;
    if (authUser.role === "super_admin") return true;
    if (authUser.org_id === targetOrgId) return true;
    if (authUser.role === "partner_admin") {
      return state.organizations.some((o) => o.id === targetOrgId && o.parent_org_id === authUser.org_id);
    }
    return false;
  }

  function hasPartnerScope(authUser, targetOrgId, requiredCap = "read_devices") {
    if (!authUser || !targetOrgId) return false;
    if (hasDirectOrgOwnership(authUser, targetOrgId)) return true;
    const grants = getPartnerGrantForOrg(authUser, targetOrgId);
    if (!grants) return false;
    return grants.some((g) => PARTNER_SCOPE_CAPABILITIES[g.scope]?.has(requiredCap));
  }

  function isGrantOnlyAccess(authUser, targetOrgId) {
    if (!authUser || !targetOrgId) return false;
    if (hasDirectOrgOwnership(authUser, targetOrgId)) return false;
    return Boolean(getPartnerGrantForOrg(authUser, targetOrgId));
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
    hasDirectOrgOwnership,
    hasPartnerScope,
    isGrantOnlyAccess,
  };
}
