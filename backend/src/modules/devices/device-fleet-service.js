import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { sha256Hex, timingSafeEqualStr } from "../../security/crypto-vault.js";
import { signRs256Jwt } from "../../security/jwt-authority.js";
import { computeEffectiveLicenseStatus, isLicenseEffectiveActive, resolveDeploymentMeta } from "../licensing/licensing-service.js";

const VALID_CATEGORIES = new Set([
  "nvr",
  "camera",
  "access_controller",
  "vdp_door_station",
  "vdp_indoor_monitor",
  "attendance_terminal",
]);

const CATEGORY_LABELS = {
  nvr: "NVR / VMS",
  camera: "IP Camera",
  access_controller: "Access Controller",
  vdp_door_station: "VDP Door Station",
  vdp_indoor_monitor: "VDP Indoor Monitor",
  attendance_terminal: "Attendance Terminal",
};

const SECRET_KEY_RE = /(password|secret|passkey|privatekey|apikey|webhooktoken|bottoken|smtp_pass|authkey|token)/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function extractReportedOwnerContact(body = {}) {
  const hasOwnerEmail = Object.prototype.hasOwnProperty.call(body, "owner_email") || Object.prototype.hasOwnProperty.call(body, "ownerEmail");
  const hasOwnerPhone = Object.prototype.hasOwnProperty.call(body, "owner_phone") || Object.prototype.hasOwnProperty.call(body, "ownerPhone");
  const hasRegisteredEmails = Object.prototype.hasOwnProperty.call(body, "registered_emails") || Object.prototype.hasOwnProperty.call(body, "registeredEmails");
  const rawOwner = String(body.owner_email ?? body.ownerEmail ?? "").trim().toLowerCase().slice(0, 128);
  const ownerEmail = rawOwner && EMAIL_RE.test(rawOwner) ? rawOwner : "";
  const rawPhone = String(body.owner_phone ?? body.ownerPhone ?? "").trim().slice(0, 24);
  const phoneDigits = rawPhone.replace(/\D/g, "");
  const ownerPhone = rawPhone && /^[+\d\s()-]+$/.test(rawPhone) && phoneDigits.length >= 7 && phoneDigits.length <= 15
    ? rawPhone
    : "";
  const list = Array.isArray(body.registered_emails)
    ? body.registered_emails
    : (Array.isArray(body.registeredEmails) ? body.registeredEmails : []);
  const cleanEmails = [...new Set(
    list
      .map((e) => String(e || "").trim().toLowerCase().slice(0, 128))
      .filter((e) => EMAIL_RE.test(e)),
  )];
  if (ownerEmail && !cleanEmails.includes(ownerEmail)) cleanEmails.unshift(ownerEmail);
  return {
    hasOwnerEmail,
    hasOwnerPhone,
    hasRegisteredEmails,
    ownerEmail,
    ownerPhone,
    registeredEmails: cleanEmails.slice(0, 20),
  };
}

function applyReportedOwnerContact(telemetry, body = {}) {
  const next = { ...(telemetry || {}) };
  const contact = extractReportedOwnerContact(body);
  if (contact.hasOwnerEmail) {
    if (contact.ownerEmail) next.nvr_owner_email = contact.ownerEmail;
    else delete next.nvr_owner_email;
  }
  if (contact.hasOwnerPhone) {
    if (contact.ownerPhone) next.nvr_owner_phone = contact.ownerPhone;
    else delete next.nvr_owner_phone;
  }
  if (contact.hasRegisteredEmails) {
    if (contact.registeredEmails.length) next.nvr_registered_emails = contact.registeredEmails;
    else delete next.nvr_registered_emails;
  }
  if (body.nvr_commit) next.nvr_commit = String(body.nvr_commit).trim().slice(0, 40);
  if (body.nvr_channel) next.nvr_channel = String(body.nvr_channel).trim().slice(0, 32);
  return next;
}
const RESET_COOLDOWN_MS = 60_000;
const RESET_WINDOW_MS = 3600_000;
const RESET_OTP_TTL_MS = 10 * 60_000;
const RESET_MAX_ATTEMPTS = 5;

function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function normalizeAllowedChannels(raw) {
  if (!Array.isArray(raw) || raw.length === 0) return ["*"];
  const clean = [...new Set(raw.map((c) => String(c || "").trim()).filter(Boolean))];
  if (!clean.length || clean.includes("*")) return ["*"];
  return clean.slice(0, 256);
}

function normalizeShareSchedule(raw) {
  if (!raw || typeof raw !== "object") return null;
  const start = String(raw.start || "").trim();
  const end = String(raw.end || "").trim();
  if (!/^\d{2}:\d{2}$/.test(start) || !/^\d{2}:\d{2}$/.test(end)) return null;
  const rawDays = Array.isArray(raw.days) ? raw.days : [0, 1, 2, 3, 4, 5, 6];
  const days = [...new Set(rawDays.map((d) => Number(d)).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6))];
  if (!days.length) return null;
  const tzOffsetMin = Number.isFinite(Number(raw.tzOffsetMin)) ? Math.max(-720, Math.min(840, Math.round(Number(raw.tzOffsetMin)))) : 330;
  return { days, start, end, tzOffsetMin };
}

export function isShareScheduleOpen(schedule, nowMs = Date.now()) {
  const sched = normalizeShareSchedule(schedule);
  if (!sched) return true;
  const localMs = nowMs + sched.tzOffsetMin * 60_000;
  const d = new Date(localMs);
  const day = d.getUTCDay();
  const mins = d.getUTCHours() * 60 + d.getUTCMinutes();
  const [sh, sm] = sched.start.split(":").map(Number);
  const [eh, em] = sched.end.split(":").map(Number);
  const startMin = sh * 60 + sm;
  const endMin = eh * 60 + em;
  if (startMin === endMin) return sched.days.includes(day);
  if (startMin < endMin) {
    return sched.days.includes(day) && mins >= startMin && mins < endMin;
  }
  const prevDay = (day + 6) % 7;
  return (sched.days.includes(day) && mins >= startMin) || (sched.days.includes(prevDay) && mins < endMin);
}

export function isShareActiveNow(shareRec, nowMs = Date.now()) {
  if (!shareRec || shareRec.revoked_at || shareRec.paused_at) return false;
  if (shareRec.expires_at && Date.parse(shareRec.expires_at) <= nowMs) return false;
  return isShareScheduleOpen(shareRec.schedule_json || shareRec.schedule, nowMs);
}

export function buildEffectiveShareAcl(shareRec) {
  if (!shareRec) return null;
  return {
    allowed_channels: normalizeAllowedChannels(shareRec.allowed_channels),
    can_live: shareRec.can_live !== false,
    can_playback: Boolean(shareRec.can_playback),
    can_ptz: Boolean(shareRec.can_ptz),
    can_talk: Boolean(shareRec.can_talk),
    can_export: Boolean(shareRec.can_export),
    can_unlock_door: Boolean(shareRec.can_unlock_door),
    can_receive_alerts: Boolean(shareRec.can_receive_alerts),
    expires_at: shareRec.expires_at || null,
    schedule: shareRec.schedule_json || null,
    paused: Boolean(shareRec.paused_at),
  };
}

function scrubSettingsSecrets(val) {
  if (Array.isArray(val)) return val.map(scrubSettingsSecrets);
  if (!isPlainObject(val)) return val;
  const out = {};
  for (const [k, v] of Object.entries(val)) {
    if (SECRET_KEY_RE.test(k)) {
      out[k] = v ? "********" : "";
    } else if (k === "imageDataUrl" && typeof v === "string" && v.length > 2000) {
      out[k] = "[omitted-in-cloud-sync]";
    } else {
      out[k] = scrubSettingsSecrets(v);
    }
  }
  return out;
}

export function createDeviceFleetService({ store, licensing, secrets = null, mailer = null, pushService = null, onDeviceEvent = null }) {
  const resetReqLog = new Map();
  const normalizeUid = (raw) => String(raw || "").trim().toUpperCase();
  const getPlatformOrg = () => store.state.organizations.find((o) => o.org_type === "platform") || store.state.organizations[0];

  function isCommercialPortableDevice(dev) {
    if (!dev) return false;
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    if (!lic) return false;
    return resolveDeploymentMeta(lic, dev, "commercial_vms").portable;
  }

  function mintUplinkTicket(dev) {
    if (!secrets?.jwt?.privateKeyPem || !dev) return "";
    return signRs256Jwt(
      {
        iss: "vigil-portal",
        typ: "nvr_uplink",
        sub: dev.id,
        org_id: dev.org_id,
        device_uid: dev.device_uid,
      },
      secrets.jwt.privateKeyPem,
      { kid: secrets.jwt.kid, expiresInSec: 7200 }
    );
  }

  function compactCamerasList(rawList) {
    if (!Array.isArray(rawList)) return null;
    return rawList.slice(0, 128).map((c) => ({
      id: String(c?.id || "").slice(0, 64),
      channel: Number(c?.channel || 1),
      name: String(c?.name || c?.id || "Camera").slice(0, 96),
      site: String(c?.site || "").slice(0, 96),
      online: c?.online !== false,
    })).filter((c) => c.id);
  }
  function createPairingToken(actor, { orgId = "", siteId = null, category = "nvr", validMinutes = 15 }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to issue device claim token." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant pairing denied." };
    }
    if (!VALID_CATEGORIES.has(category)) {
      return { status: 400, error: "Unsupported device category." };
    }
    const pairingCode = `VGL-${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
    const claimToken = `clm_${crypto.randomBytes(24).toString("base64url")}`;
    const rec = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      site_id: siteId,
      category,
      pairing_code: pairingCode,
      claim_token_hash: sha256Hex(claimToken),
      expires_at: new Date(Date.now() + Math.max(1, Math.min(120, Number(validMinutes || 15))) * 60_000).toISOString(),
      used_at: null,
      created_by: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.pairing_tokens.push(rec);
    store.markDirty("pairing_tokens");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "pairing_token_issue", targetRef: pairingCode, outcome: "success" });
    return { status: 201, data: { ok: true, pairingCode, claimToken, qrPayload: JSON.stringify({ portal: "vigil", code: pairingCode, claim: claimToken }), expiresAt: rec.expires_at } };
  }

  function registerDeviceManual(actor, {
    orgId = "",
    siteId = null,
    deviceUid,
    hardwareId = "",
    category = "nvr",
    protocol = "isup5",
    uplinkMode = "isup5",
    isupKey = "",
    streamVerificationCode = "",
  }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to onboard hardware." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant device registration denied." };
    }
    if (!VALID_CATEGORIES.has(category)) return { status: 400, error: "Invalid device_category." };
    const cleanUid = String(deviceUid || `VGL-${crypto.randomBytes(4).toString("hex").toUpperCase()}`).trim().toUpperCase();
    if (store.state.devices.some((d) => d.device_uid === cleanUid)) {
      return { status: 409, error: `Device '${cleanUid}' already exists.` };
    }
    if (protocol === "isup5" && (!isupKey || isupKey.length < 8 || /^abcdef$/i.test(isupKey))) {
      return { status: 400, error: "ISUP 5.0 requires an encryption key >= 8 chars (default weak keys blocked)." };
    }
    const dev = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      site_id: siteId,
      parent_device_id: null,
      device_uid: cleanUid,
      hardware_id: String(hardwareId || ""),
      device_category: category,
      protocol,
      firmware_version: "1.0.0",
      uplink_mode: uplinkMode,
      stream_enc_hash: streamVerificationCode ? sha256Hex(streamVerificationCode) : "",
      isup_key_hash: isupKey ? sha256Hex(isupKey) : "",
      online: false,
      lan_ip: "",
      vpn_ip: "",
      web_port: 3443,
      last_heartbeat_at: null,
      telemetry_json: {},
      created_at: new Date().toISOString(),
    };
    store.state.devices.push(dev);
    store.state.licenses.push({
      id: crypto.randomUUID(),
      org_id: targetOrg,
      device_id: dev.id,
      license_mode: "online_jwt",
      plan_code: "1y",
      entitlements_json: { vms_channels: 32, acs_doors: 8, vdp_stations: 4, attendance_terminals: 4, cloud_relay_gb: 25 },
      hardware_id_lock: dev.hardware_id,
      status: "active",
      expires_at: new Date(Date.now() + 365 * 86400_000).toISOString(),
      issued_by: actor.id,
      created_at: new Date().toISOString(),
    });
    store.markDirty("devices");
    store.markDirty("licenses");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_register", targetRef: cleanUid, outcome: "success" });
    return { status: 201, data: { ok: true, device: sanitizeDevice(dev) } };
  }

  const CATEGORY_LABELS = {
    nvr: "NVR / VMS",
    camera: "IP Camera",
    access_controller: "Access Controller",
    vdp_door_station: "Video Door Phone",
    vdp_indoor_monitor: "Indoor Monitor",
    attendance_terminal: "Attendance Terminal",
  };

  function getDeviceConnectedUsers(dev) {
    if (!dev || (dev.telemetry_json?.claim_status || "claimed") === "unclaimed") {
      return [];
    }
    const nowMs = Date.now();
    const userMap = new Map();
    const claimerId = dev.telemetry_json?.claimed_by_user_id || "";
    const claimerEmail = String(dev.telemetry_json?.claimed_by_email || "").trim().toLowerCase();

    for (const u of store.state.portal_users) {
      if (u.status !== "active" || u.org_id !== dev.org_id) continue;
      const isOwner = claimerId
        ? u.id === claimerId
        : (claimerEmail ? u.email === claimerEmail : u.role === "org_owner");
      userMap.set(u.id, {
        id: u.id,
        full_name: u.full_name,
        email: u.email,
        role: u.role,
        access_type: isOwner ? "owner" : "org_member",
      });
    }

    for (const s of store.state.resource_shares) {
      if (s.device_id !== dev.id || !isShareActiveNow(s, nowMs)) continue;
      if (userMap.has(s.grantee_user_id)) continue;
      const grantee = store.state.portal_users.find((u) => u.id === s.grantee_user_id && u.status === "active");
      if (!grantee) continue;
      userMap.set(grantee.id, {
        id: grantee.id,
        full_name: grantee.full_name,
        email: grantee.email,
        role: grantee.role,
        access_type: "shared",
      });
    }

    return Array.from(userMap.values()).sort((a, b) => {
      const rank = { owner: 0, org_member: 1, shared: 2 };
      return (rank[a.access_type] ?? 3) - (rank[b.access_type] ?? 3);
    });
  }

  function sanitizeDevice(dev, opts = {}) {
    if (!dev) return null;
    const { isup_key_hash: _ik, stream_enc_hash: _sh, ...safe } = dev;
    const t = dev.telemetry_json || {};
    const claimStatus = t.claim_status || "claimed";
    const relayConnected = Boolean(opts?.relayConnected || opts?.isUplinkFn?.(dev.device_uid));
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    const licStatus = lic ? computeEffectiveLicenseStatus(lic) : (claimStatus === "unclaimed" ? "unclaimed" : "active");
    const depMeta = resolveDeploymentMeta(lic, dev, "commercial_vms");
    const cachedCams = Array.isArray(t.cached_cameras) ? t.cached_cameras : null;
    const cameraCount = cachedCams ? cachedCams.length : Number(t.total_cameras || 0);
    const onlineCameras = Number(
      t.online_cameras ??
        (cachedCams ? cachedCams.filter((c) => c.online !== false).length : 0)
    );
    const connectedUsers = getDeviceConnectedUsers(dev);
    const claimerId = t.claimed_by_user_id || "";
    const claimerEmail = String(t.claimed_by_email || "").trim().toLowerCase();
    const claimerUser = claimStatus === "unclaimed"
      ? null
      : (claimerId ? store.state.portal_users.find((u) => u.id === claimerId) : null)
        || (claimerEmail ? store.state.portal_users.find((u) => u.email === claimerEmail) : null);
    const primaryUser = connectedUsers.find((u) => u.access_type === "owner") || connectedUsers[0] || null;
    return {
      ...safe,
      online: Boolean(dev.online || relayConnected),
      relay_connected: relayConnected,
      has_isup_key: Boolean(_ik),
      has_stream_encryption: Boolean(_sh),
      claim_status: claimStatus,
      site_name: t.site_name || "",
      category_label: CATEGORY_LABELS[dev.device_category] || dev.device_category || "Device",
      is_nvr: dev.device_category === "nvr",
      org_name: org?.name || "",
      camera_count: cameraCount,
      online_cameras: onlineCameras,
      total_cameras: Number(t.total_cameras || cameraCount || 0),
      cpu_pct: t.cpu_pct ?? null,
      ram_pct: t.ram_pct ?? null,
      disk_used_pct: t.disk_used_pct ?? null,
      cpu_temp_c: t.cpu_temp_c ?? null,
      customer_name: t.customer_name || "",
      customer_company: t.customer_company || "",
      customer_email: t.billing_customer_email || t.customer_email || "",
      cached_cameras: Array.isArray(t.cached_cameras) ? t.cached_cameras : [],
      target_ota_release_id: t.target_ota_release_id || "",
      target_ota_pinned_at: t.target_ota_pinned_at || "",
      ota_last_status: t.ota_last_status || "",
      ota_last_result: t.ota_last_result || "",
      deployment_mode: depMeta.deploymentMode,
      hardware_binding: depMeta.hardwareBinding,
      non_commercial: depMeta.nonCommercial,
      license_status: licStatus,
      license_plan: lic?.plan_code || "",
      license_expires_at: lic?.expires_at ? String(lic.expires_at).replace("T", " ").slice(0, 19) : "",
      channel_limit: Number(lic?.entitlements_json?.vms_channels || t.hardware_channels || 32),
      connected_users: connectedUsers,
      owner_name: claimStatus === "unclaimed"
        ? ""
        : (claimerUser?.full_name || t.claimed_by_name || primaryUser?.full_name || ""),
      owner_email: claimStatus === "unclaimed"
        ? ""
        : (claimerUser?.email || claimerEmail || primaryUser?.email || ""),
      reported_owner_email: String(t.nvr_owner_email || ""),
      reported_owner_phone: String(t.nvr_owner_phone || ""),
      reported_registered_emails: Array.isArray(t.nvr_registered_emails) ? t.nvr_registered_emails : [],
      nvr_commit: String(t.nvr_commit || ""),
      nvr_channel: String(t.nvr_channel || ""),
    };
  }

  function listSites(actor, actingOrgId = "") {
    const sites = store.filterByScope(store.state.sites, actor, actingOrgId);
    return { status: 200, data: { ok: true, sites } };
  }

  function createSite(actor, { orgId = "", name, timezone = "UTC", address = "" }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to create sites." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant site creation denied." };
    }
    const cleanName = String(name || "").trim().slice(0, 120);
    if (!cleanName) return { status: 400, error: "Site name is required." };
    const site = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      parent_site_id: null,
      name: cleanName,
      timezone: String(timezone || "UTC").trim().slice(0, 64),
      address: String(address || "").trim().slice(0, 240),
      created_at: new Date().toISOString(),
    };
    store.state.sites.push(site);
    store.markDirty("sites");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "site_create", targetRef: cleanName, outcome: "success" });
    return { status: 201, data: { ok: true, site } };
  }

  function assignDeviceSite(actor, { deviceId = "", deviceUid = "", siteId = "" }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to assign site." };
    }
    const uid = normalizeUid(deviceUid);
    const dev = store.state.devices.find(
      (d) => ((deviceId && d.id === deviceId) || (uid && d.device_uid === uid)) && store.assertRecordScope(d, actor)
    );
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    if (!store.hasPartnerScope(actor, dev.org_id, "write_settings")) {
      return { status: 403, error: "Partner support grant does not include 'write_settings' permission." };
    }
    if (siteId) {
      const site = store.state.sites.find((s) => s.id === siteId && store.assertRecordScope(s, actor));
      if (!site) return { status: 404, error: "Target site not found." };
      dev.site_id = site.id;
      dev.telemetry_json = { ...(dev.telemetry_json || {}), site_name: site.name };
    } else {
      dev.site_id = null;
    }
    store.markDirty("devices");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_site_assign", targetRef: dev.device_uid, outcome: "success" });
    return { status: 200, data: { ok: true, device: sanitizeDevice(dev) } };
  }

  function getDeviceDetails(actor, idOrUid, { isUplinkFn = null } = {}) {
    const clean = String(idOrUid || "").trim();
    const norm = clean.toUpperCase();
    const dev = store.state.devices.find(
      (d) => (d.id === clean || d.device_uid === norm) && store.assertRecordScope(d, actor)
    );
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    const backups = store.state.backups
      .filter((b) => b.device_id === dev.id)
      .slice(-20)
      .reverse()
      .map((b) => ({ id: b.id, size_bytes: b.size_bytes, created_at: b.created_at }));
    const commands = store.state.device_commands
      .filter((c) => c.device_id === dev.id)
      .slice(-20)
      .reverse()
      .map((c) => ({ id: c.id, command_type: c.command_type, status: c.status, result: c.result || "", created_at: c.created_at }));
    const alerts = store.state.acs_attendance_events
      .filter((e) => e.device_id === dev.id)
      .slice(0, 30);
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    return {
      status: 200,
      data: {
        ok: true,
        device: sanitizeDevice(dev, { isUplinkFn }),
        license: lic ? { ...lic, effective_status: computeEffectiveLicenseStatus(lic) } : null,
        backups,
        commands,
        alerts,
      },
    };
  }

  function dispatchDeviceCommand(actor, { deviceId = "", deviceUid = "", commandType = "", payload = {} }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to control devices." };
    }
    const ALLOWED_CMDS = new Set([
      "sync_license",
      "backup_now",
      "reboot",
      "pull_update",
      "update_settings",
      "reset_admin_password",
    ]);
    const cmdType = String(commandType || "").trim();
    if (!ALLOWED_CMDS.has(cmdType)) {
      return { status: 400, error: "Unsupported device command. Allowed: sync_license, backup_now, reboot, pull_update, update_settings, reset_admin_password." };
    }
    let cleanPayload = isPlainObject(payload) ? payload : {};
    if (cmdType === "update_settings") {
      const inner = isPlainObject(cleanPayload.settings) ? cleanPayload.settings : cleanPayload;
      if (!isPlainObject(inner) || Object.keys(inner).length === 0) {
        return { status: 400, error: "Valid non-empty settings object is required for update_settings." };
      }
      cleanPayload = { settings: inner };
    } else if (cmdType === "reset_admin_password") {
      const newPwd = String(cleanPayload.newPassword || "");
      if (newPwd.length < 12) {
        return { status: 400, error: "Remote admin password must be at least 12 characters." };
      }
      const uname = String(cleanPayload.username || "admin").trim().slice(0, 64) || "admin";
      cleanPayload = { username: uname, newPassword: newPwd };
    }
    const uid = normalizeUid(deviceUid);
    const dev = store.state.devices.find(
      (d) => ((deviceId && d.id === deviceId) || (uid && d.device_uid === uid)) && store.assertRecordScope(d, actor)
    );
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    const reqCap = cmdType === "pull_update" ? "ota" : "command";
    if (!store.hasPartnerScope(actor, dev.org_id, reqCap)) {
      return { status: 403, error: `Partner support grant does not include '${reqCap}' permission.` };
    }
    const cmd = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      command_type: cmdType,
      payload_json: cleanPayload,
      status: "pending",
      result: "",
      created_at: new Date().toISOString(),
    };
    store.state.device_commands.push(cmd);
    store.markDirty("device_commands");
    appendAuditEntry(store, {
      orgId: dev.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "device_command_queue",
      targetRef: `${dev.device_uid}:${cmdType}`,
      outcome: "success",
    });
    onDeviceEvent?.(dev.device_uid, {
      type: "device_command",
      command_id: cmd.id,
      command_type: cmdType,
      device_uid: dev.device_uid,
    });
    return { status: 201, data: { ok: true, command: cmd } };
  }

  function getDeviceSettings(actor, idOrUid, { isUplinkFn = null } = {}) {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to view device settings." };
    }
    const clean = String(idOrUid || "").trim();
    const norm = clean.toUpperCase();
    const dev = store.state.devices.find(
      (d) => (d.id === clean || d.device_uid === norm) && store.assertRecordScope(d, actor)
    );
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    if (!store.hasPartnerScope(actor, dev.org_id, "read_settings")) {
      return { status: 403, error: "Partner support grant does not include 'read_settings' permission." };
    }
    const lastSettings = isPlainObject(dev.telemetry_json?.last_settings)
      ? scrubSettingsSecrets(dev.telemetry_json.last_settings)
      : {};
    const pendingUpdate = store.state.device_commands.some(
      (c) => c.device_id === dev.id && c.command_type === "update_settings" && (c.status === "pending" || c.status === "dispatched")
    );
    return {
      status: 200,
      data: {
        ok: true,
        device: sanitizeDevice(dev, { isUplinkFn }),
        settings: lastSettings,
        settings_updated_at: dev.telemetry_json?.settings_updated_at || null,
        pending_settings_update: pendingUpdate,
      },
    };
  }

  function updateDeviceSettings(actor, idOrUid, settingsPatch, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to update device settings." };
    }
    const clean = String(idOrUid || "").trim();
    const norm = clean.toUpperCase();
    const dev = store.state.devices.find(
      (d) => (d.id === clean || d.device_uid === norm) && store.assertRecordScope(d, actor)
    );
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    if (!store.hasPartnerScope(actor, dev.org_id, "write_settings")) {
      return { status: 403, error: "Partner support grant does not include 'write_settings' permission." };
    }
    const patch = isPlainObject(settingsPatch?.settings) ? settingsPatch.settings : settingsPatch;
    if (!isPlainObject(patch) || Object.keys(patch).length === 0) {
      return { status: 400, error: "Valid non-empty settings object is required." };
    }
    const cmdRes = dispatchDeviceCommand(actor, {
      deviceId: dev.id,
      commandType: "update_settings",
      payload: { settings: patch },
    }, ip);
    if (cmdRes.status !== 201) return cmdRes;
    return {
      status: 200,
      data: {
        ok: true,
        command: cmdRes.data.command,
        pending_settings_update: true,
        message: `Settings update queued for ${dev.device_uid}. It will apply on next heartbeat/command poll.`,
      },
    };
  }

  function verifyDeviceIdentityForReset(body) {
    const devUid = normalizeUid(body?.device_uid);
    const hwId = String(body?.hardware_id || "").trim();
    const vCode = String(body?.verification_code || body?.verify_code || "").trim();
    if (!devUid || !hwId) {
      return { status: 400, error: "device_uid and hardware_id are required." };
    }
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not registered on Vigil Portal." };
    if (!dev.hardware_id || !timingSafeEqualStr(dev.hardware_id, hwId)) {
      return { status: 403, error: "Hardware ID verification failed." };
    }
    const expectedClaimHash = dev.telemetry_json?.claim_code_hash || dev.stream_enc_hash || "";
    if (expectedClaimHash) {
      if (!vCode || !timingSafeEqualStr(sha256Hex(vCode), expectedClaimHash)) {
        return { status: 403, error: "Verification code mismatch." };
      }
    }
    return { ok: true, dev };
  }

  function pruneAndCheckResetRate(key, maxCount, windowMs, nowMs) {
    const prev = (resetReqLog.get(key) || []).filter((ts) => nowMs - ts < windowMs);
    if (prev.length >= maxCount) {
      resetReqLog.set(key, prev);
      return false;
    }
    prev.push(nowMs);
    resetReqLog.set(key, prev);
    return true;
  }

  function maskOtpTarget(channel, raw) {
    const val = String(raw || "").trim();
    if (!val) return "";
    if (channel === "email") {
      const at = val.indexOf("@");
      if (at < 1) return "";
      const local = val.slice(0, at);
      return `${local[0]}${"*".repeat(Math.max(2, Math.min(6, local.length - 1)))}${val.slice(at)}`;
    }
    const clean = val.replace(/\s+/g, "");
    if (clean.length <= 4) return "****";
    return `${"*".repeat(Math.min(6, clean.length - 4))}${clean.slice(-4)}`;
  }

  function normalizePhoneDigitsForOtp(raw) {
    const digits = String(raw || "").replace(/\D/g, "");
    return digits.length >= 7 && digits.length <= 15 ? String(raw || "").trim().slice(0, 24) : "";
  }

  async function requestDevicePasswordResetOtp(body, ip = "") {
    const authDev = verifyDeviceIdentityForReset(body);
    if (!authDev.ok) return { status: authDev.status, error: authDev.error };
    const { dev } = authDev;
    const username = String(body?.username || "admin").trim().toLowerCase().slice(0, 64) || "admin";
    const reqEmail = String(body?.recovery_email || "").trim().toLowerCase();
    const reqPhone = normalizePhoneDigitsForOtp(body?.recovery_phone || "");
    const ch = String(body?.channel || "email").trim().toLowerCase() || "email";
    if (!["email", "sms", "whatsapp", "telegram"].includes(ch)) {
      return { status: 400, error: "Unsupported OTP channel. Use email, sms, whatsapp, or telegram." };
    }
    if (ch === "email" && !mailer?.isConfigured?.()) {
      return { status: 503, error: "Portal email service (SMTP) is not configured." };
    }
    if (ch === "sms" && !pushService?.isSmsConfigured?.()) {
      return { status: 503, error: "Portal SMS OTP channel is not enabled." };
    }
    if (ch === "whatsapp" && !pushService?.isWhatsappConfigured?.()) {
      return { status: 503, error: "Portal WhatsApp OTP channel is not enabled." };
    }
    if (ch === "telegram" && !pushService?.isTelegramOtpConfigured?.()) {
      return { status: 503, error: "Portal Telegram OTP channel is not enabled." };
    }

    const nowMs = Date.now();
    const devUserKey = `du:${dev.device_uid}:${username}`;
    const ipKey = `ip:${ip || "unknown"}`;

    const recentDu = (resetReqLog.get(devUserKey) || []).filter((ts) => nowMs - ts < RESET_WINDOW_MS);
    const lastDu = recentDu[recentDu.length - 1] || 0;
    if (lastDu && nowMs - lastDu < RESET_COOLDOWN_MS) {
      const waitSec = Math.ceil((RESET_COOLDOWN_MS - (nowMs - lastDu)) / 1000);
      return { status: 429, error: `Please wait ${waitSec}s before requesting another reset code.` };
    }
    if (!pruneAndCheckResetRate(devUserKey, 5, RESET_WINDOW_MS, nowMs)) {
      return { status: 429, error: "Hourly password reset limit reached for this device account." };
    }
    if (!pruneAndCheckResetRate(ipKey, 15, RESET_WINDOW_MS, nowMs)) {
      return { status: 429, error: "Too many password reset requests from this IP. Try later." };
    }

    const portalUsers = store.state.portal_users || [];
    const claimerId = dev.telemetry_json?.claimed_by_user_id || "";
    const claimerEmail = String(dev.telemetry_json?.claimed_by_email || "").trim().toLowerCase();
    const ownerUser = (claimerId ? portalUsers.find((u) => u.id === claimerId && u.status === "active") : null)
      || (claimerEmail ? portalUsers.find((u) => String(u.email || "").toLowerCase() === claimerEmail && u.status === "active") : null)
      || portalUsers.find((u) => u.org_id === dev.org_id && u.role === "org_owner" && u.status === "active")
      || null;

    const isUnclaimed = (dev.telemetry_json?.claim_status || "claimed") === "unclaimed";
    let targetAddr = "";
    if (ch === "email") {
      const verifiedOwnerEmail = String(
        ownerUser?.email ||
        claimerEmail ||
        dev.telemetry_json?.billing_customer_email ||
        dev.telemetry_json?.customer_email ||
        ""
      ).trim().toLowerCase();
      // Security invariant: once claimed, NVR-reported emails NEVER override a verified portal owner email.
      const reportedEmails = (isUnclaimed || !verifiedOwnerEmail) && Array.isArray(dev.telemetry_json?.nvr_registered_emails)
        ? dev.telemetry_json.nvr_registered_emails.map((e) => String(e || "").trim().toLowerCase()).filter(Boolean)
        : [];
      const reportedOwner = (isUnclaimed || !verifiedOwnerEmail)
        ? String(dev.telemetry_json?.nvr_owner_email || "").trim().toLowerCase()
        : "";
      const ownerEmail = verifiedOwnerEmail || reportedOwner || reportedEmails[0] || "";
      if (reqEmail && EMAIL_RE.test(reqEmail)) {
        const allowedOrgUser = portalUsers.some(
          (u) => u.org_id === dev.org_id && u.status === "active" && String(u.email || "").toLowerCase() === reqEmail
        );
        const allowedKnownEmail = [
          ownerEmail,
          String(dev.telemetry_json?.billing_customer_email || "").trim().toLowerCase(),
          String(dev.telemetry_json?.customer_email || "").trim().toLowerCase(),
          ...(reportedOwner ? [reportedOwner] : []),
          ...reportedEmails,
        ].filter(Boolean).includes(reqEmail);
        if (allowedOrgUser || allowedKnownEmail) {
          targetAddr = reqEmail;
        }
      }
      if (!targetAddr && ownerEmail && EMAIL_RE.test(ownerEmail)) {
        targetAddr = ownerEmail;
      }
      if (!targetAddr) {
        return { status: 400, error: "No authorized owner email is linked to this device." };
      }
    } else if (ch === "sms" || ch === "whatsapp") {
      const verifiedOwnerPhone = normalizePhoneDigitsForOtp(
        ownerUser?.phone || dev.telemetry_json?.billing_customer_phone || ""
      );
      const reportedPhone = (isUnclaimed || !verifiedOwnerPhone)
        ? normalizePhoneDigitsForOtp(dev.telemetry_json?.nvr_owner_phone || reqPhone || "")
        : "";
      targetAddr = verifiedOwnerPhone || reportedPhone || "";
      if (!targetAddr) {
        return { status: 400, error: `No authorized mobile number is linked to this device for ${ch.toUpperCase()} OTP.` };
      }
    } else if (ch === "telegram") {
      targetAddr = String(ownerUser?.telegram_chat_id || "").trim();
      if (!targetAddr) {
        return { status: 400, error: "No Telegram Chat ID is linked to the owner account for Telegram OTP." };
      }
    }

    const otpCode = String(crypto.randomInt(100000, 1000000));
    const challenge = {
      id: crypto.randomUUID(),
      purpose: "nvr_device_reset",
      device_id: dev.id,
      device_uid: dev.device_uid,
      username,
      channel: ch,
      email: ch === "email" ? targetAddr : String(ownerUser?.email || ""),
      user_id: ownerUser?.id || "",
      otp_hash: sha256Hex(otpCode),
      attempts: 0,
      expires_at: new Date(nowMs + RESET_OTP_TTL_MS).toISOString(),
    };
    store.state.otp_challenges = (store.state.otp_challenges || []).filter(
      (c) => !(c.purpose === "nvr_device_reset" && c.device_id === dev.id && c.username === username)
    );
    store.state.otp_challenges.push(challenge);
    store.markDirty("otp_challenges");

    try {
      const sendRes = ch === "email"
        ? await mailer.sendOtpEmail(targetAddr, otpCode, "reset")
        : await pushService.sendOtp({ channel: ch, recipient: targetAddr, otpCode, purpose: "reset" });
      if (!sendRes?.sent) {
        store.state.otp_challenges = (store.state.otp_challenges || []).filter((c) => c.id !== challenge.id);
        store.markDirty("otp_challenges");
        return { status: 503, error: sendRes?.reason || sendRes?.error || `Portal ${ch} service could not send reset code.` };
      }
    } catch (err) {
      store.state.otp_challenges = (store.state.otp_challenges || []).filter((c) => c.id !== challenge.id);
      store.markDirty("otp_challenges");
      return { status: 502, error: `Failed to send ${ch} reset code: ${err.message}` };
    }

    appendAuditEntry(store, {
      orgId: dev.org_id,
      actorUserId: ownerUser?.id || null,
      actorEmail: ch === "email" ? targetAddr : String(ownerUser?.email || dev.device_uid),
      actorIp: ip,
      action: "nvr_device_reset_request",
      targetRef: `${dev.device_uid}:${username}`,
      outcome: "success",
      details: { channel: ch },
    });
    return {
      status: 200,
      data: {
        ok: true,
        channel: ch,
        maskedTarget: maskOtpTarget(ch, targetAddr),
        expiresInMin: Math.round(RESET_OTP_TTL_MS / 60_000),
        cooldownSec: Math.round(RESET_COOLDOWN_MS / 1000),
      },
    };
  }

  function verifyDevicePasswordResetOtp(body, ip = "") {
    const authDev = verifyDeviceIdentityForReset(body);
    if (!authDev.ok) return { status: authDev.status, error: authDev.error };
    const { dev } = authDev;
    const username = String(body?.username || "admin").trim().toLowerCase().slice(0, 64) || "admin";
    const code = String(body?.code || "").replace(/\s+/g, "");
    if (!/^\d{6}$/.test(code)) {
      return { status: 400, data: { ok: false, verified: false, reason: "invalid" } };
    }

    const list = store.state.otp_challenges || [];
    const challenge = list.find(
      (c) => c.purpose === "nvr_device_reset" && c.device_id === dev.id && c.username === username
    );
    if (!challenge) {
      return { status: 400, data: { ok: false, verified: false, reason: "invalid" } };
    }
    if (Date.now() > Date.parse(challenge.expires_at)) {
      store.state.otp_challenges = list.filter((c) => c.id !== challenge.id);
      store.markDirty("otp_challenges");
      return { status: 400, data: { ok: false, verified: false, reason: "expired" } };
    }
    if (Number(challenge.attempts || 0) >= RESET_MAX_ATTEMPTS) {
      store.state.otp_challenges = list.filter((c) => c.id !== challenge.id);
      store.markDirty("otp_challenges");
      return { status: 400, data: { ok: false, verified: false, reason: "locked" } };
    }
    if (!timingSafeEqualStr(sha256Hex(code), challenge.otp_hash)) {
      challenge.attempts = Number(challenge.attempts || 0) + 1;
      if (challenge.attempts >= RESET_MAX_ATTEMPTS) {
        store.state.otp_challenges = list.filter((c) => c.id !== challenge.id);
        store.markDirty("otp_challenges");
        return { status: 400, data: { ok: false, verified: false, reason: "locked" } };
      }
      store.markDirty("otp_challenges");
      return { status: 400, data: { ok: false, verified: false, reason: "invalid" } };
    }

    store.state.otp_challenges = list.filter((c) => c.id !== challenge.id);
    store.markDirty("otp_challenges");
    appendAuditEntry(store, {
      orgId: dev.org_id,
      actorUserId: challenge.user_id || null,
      actorEmail: challenge.email || "",
      actorIp: ip,
      action: "nvr_device_reset_verified",
      targetRef: `${dev.device_uid}:${username}`,
      outcome: "success",
    });
    return { status: 200, data: { ok: true, verified: true } };
  }

  function listLinkedDevicesForUser(user, { iam = null, isUplinkFn = null } = {}) {
    if (!user) return [];
    const nowMs = Date.now();
    const out = [];
    const seenIds = new Set();
    const seenUids = new Set();

    const toLinkedItem = (dev, accessType) => {
      const relayConnected = Boolean(isUplinkFn?.(dev.device_uid));
      return {
        id: dev.id,
        device_uid: dev.device_uid,
        site_name: dev.telemetry_json?.site_name || dev.device_uid,
        device_category: dev.device_category,
        category_label: CATEGORY_LABELS[dev.device_category] || dev.device_category || "Device",
        online: Boolean(dev.online || relayConnected),
        relay_connected: relayConnected,
        access_type: accessType,
      };
    };

    for (const dev of store.state.devices) {
      if ((dev.telemetry_json?.claim_status || "claimed") === "unclaimed") continue;
      if (dev.org_id !== user.org_id) continue;
      const claimerId = dev.telemetry_json?.claimed_by_user_id || "";
      const claimerEmail = String(dev.telemetry_json?.claimed_by_email || "").trim().toLowerCase();
      const isOwner = claimerId
        ? claimerId === user.id
        : (claimerEmail ? claimerEmail === user.email : user.role === "org_owner");
      seenIds.add(dev.id);
      seenUids.add(normalizeUid(dev.device_uid));
      out.push(toLinkedItem(dev, isOwner ? "owner" : "org_member"));
    }

    for (const s of store.state.resource_shares) {
      if (s.grantee_user_id !== user.id || !isShareActiveNow(s, nowMs)) continue;
      const dev = store.state.devices.find((d) => d.id === s.device_id);
      if (!dev || (dev.telemetry_json?.claim_status || "claimed") === "unclaimed" || seenIds.has(dev.id)) continue;
      seenIds.add(dev.id);
      seenUids.add(normalizeUid(dev.device_uid));
      out.push(toLinkedItem(dev, "shared"));
    }

    const prof = iam?.getMobileProfile?.(user);
    for (const bm of prof?.saved_nvrs || []) {
      const uid = normalizeUid(bm.device_uid || bm.lan_ip || bm.vpn_ip);
      if (!uid || seenUids.has(uid)) continue;
      seenUids.add(uid);
      out.push({
        id: "",
        device_uid: bm.device_uid || uid,
        site_name: bm.site_name || bm.device_uid || "Local NVR",
        device_category: "nvr",
        category_label: CATEGORY_LABELS.nvr,
        online: false,
        relay_connected: false,
        access_type: "local_bookmark",
      });
    }

    return out;
  }

  function extractSharePermissions(body = {}) {
    const effChannels = normalizeAllowedChannels(body.allowedChannels ?? body.allowed_channels ?? ["*"]);
    return {
      allowed_channels: effChannels,
      can_live: body.canLive !== undefined ? Boolean(body.canLive) : (body.can_live !== undefined ? Boolean(body.can_live) : true),
      can_playback: Boolean(body.canPlayback ?? body.can_playback ?? false),
      can_ptz: Boolean(body.canPtz ?? body.can_ptz ?? false),
      can_talk: Boolean(body.canTalk ?? body.can_talk ?? false),
      can_export: Boolean(body.canExport ?? body.can_export ?? false),
      can_unlock_door: Boolean(body.canUnlockDoor ?? body.can_unlock_door ?? false),
      can_receive_alerts: Boolean(body.canReceiveAlerts ?? body.can_receive_alerts ?? false),
      can_manage_config: false,
      schedule_json: normalizeShareSchedule(body.schedule ?? body.schedule_json),
    };
  }

  function createShareRecord(dev, grantee, actor, perms, validHours = 24, ip = "") {
    const nowIso = new Date().toISOString();
    const share = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      grantee_user_id: grantee.id,
      grantee_email: grantee.email,
      grantee_name: grantee.full_name,
      ...perms,
      expires_at: Number(validHours) === 0
        ? new Date(Date.now() + 3650 * 24 * 3600_000).toISOString()
        : new Date(Date.now() + Math.max(1, Number(validHours || 24)) * 3600_000).toISOString(),
      paused_at: null,
      revoked_at: null,
      created_by: actor.id,
      created_at: nowIso,
      updated_at: nowIso,
    };
    store.state.resource_shares.push(share);
    store.markDirty("resource_shares");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_create", targetRef: share.id, outcome: "success" });
    return share;
  }

  function createResourceShare(actor, body = {}, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to share devices." };
    }
    const deviceId = body.deviceId || body.device_id || "";
    const dev = deviceId
      ? store.state.devices.find((d) => d.id === deviceId && store.assertRecordScope(d, actor))
      : store.state.devices.find((d) => d.device_category === "nvr" && d.telemetry_json?.claim_status !== "unclaimed" && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    if (store.isGrantOnlyAccess(actor, dev.org_id)) {
      return { status: 403, error: "Temporary partner support grants cannot share customer devices." };
    }
    const granteeUserId = body.granteeUserId || body.grantee_user_id || "";
    const cleanEmail = String(body.recipientEmail || body.recipient_email || "").trim().toLowerCase();
    const grantee = granteeUserId
      ? store.state.portal_users.find((u) => u.id === granteeUserId && (u.org_id === dev.org_id || actor.role === "super_admin"))
      : store.state.portal_users.find((u) => u.email === cleanEmail && u.status === "active");
    if (!grantee) return { status: 404, error: "Target portal user not found. Use Share Invite / QR for unregistered recipients." };
    const perms = extractSharePermissions(body);
    const share = createShareRecord(dev, grantee, actor, perms, body.validHours ?? body.valid_hours ?? 24, ip);
    return { status: 201, data: { ok: true, share, share_acl: buildEffectiveShareAcl(share) } };
  }

  function updateResourceShare(actor, shareId, body = {}, ip = "") {
    const share = store.state.resource_shares.find((s) => s.id === shareId && store.assertRecordScope(s, actor));
    if (!share || share.revoked_at) return { status: 404, error: "Active share not found." };
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role) || store.isGrantOnlyAccess(actor, share.org_id)) {
      return { status: 403, error: "Forbidden to modify this share." };
    }
    if (body.allowedChannels !== undefined || body.allowed_channels !== undefined) {
      share.allowed_channels = normalizeAllowedChannels(body.allowedChannels ?? body.allowed_channels);
    }
    for (const [camel, snake] of [
      ["canLive", "can_live"],
      ["canPlayback", "can_playback"],
      ["canPtz", "can_ptz"],
      ["canTalk", "can_talk"],
      ["canExport", "can_export"],
      ["canUnlockDoor", "can_unlock_door"],
      ["canReceiveAlerts", "can_receive_alerts"],
    ]) {
      if (body[camel] !== undefined || body[snake] !== undefined) {
        share[snake] = Boolean(body[camel] ?? body[snake]);
      }
    }
    if (body.schedule !== undefined || body.schedule_json !== undefined) {
      share.schedule_json = normalizeShareSchedule(body.schedule ?? body.schedule_json);
    }
    if (body.paused !== undefined) {
      share.paused_at = body.paused ? new Date().toISOString() : null;
    }
    if (body.validHours !== undefined || body.valid_hours !== undefined) {
      const vh = Number(body.validHours ?? body.valid_hours);
      share.expires_at = vh === 0
        ? new Date(Date.now() + 3650 * 24 * 3600_000).toISOString()
        : new Date(Date.now() + Math.max(1, vh || 24) * 3600_000).toISOString();
    }
    share.updated_at = new Date().toISOString();
    store.markDirty("resource_shares");
    appendAuditEntry(store, { orgId: share.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_update", targetRef: share.id, outcome: "success" });
    return { status: 200, data: { ok: true, share, share_acl: buildEffectiveShareAcl(share) } };
  }

  function createShareInvite(actor, body = {}, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to invite share recipients." };
    }
    const deviceId = body.deviceId || body.device_id || "";
    const dev = deviceId
      ? store.state.devices.find((d) => d.id === deviceId && store.assertRecordScope(d, actor))
      : store.state.devices.find((d) => d.device_category === "nvr" && d.telemetry_json?.claim_status !== "unclaimed" && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    if (store.isGrantOnlyAccess(actor, dev.org_id)) {
      return { status: 403, error: "Temporary partner support grants cannot share customer devices." };
    }
    const rawChannel = String(body.deliveryChannel || body.delivery_channel || "").trim().toLowerCase();
    const deliveryChannel = ["email", "qr", "direct"].includes(rawChannel) ? rawChannel : (body.recipientEmail || body.recipient_email ? "email" : "qr");
    const recipientEmail = String(body.recipientEmail || body.recipient_email || "").trim().toLowerCase().slice(0, 190);
    const recipientPhone = String(body.recipientPhone || body.recipient_phone || "").trim().slice(0, 32);
    if (deliveryChannel === "email" && !EMAIL_RE.test(recipientEmail)) {
      return { status: 400, error: "Valid recipient email is required for email invite." };
    }
    const inviteToken = `vgl_share_${crypto.randomBytes(18).toString("base64url")}`;
    const validHours = Number(body.validHours ?? body.valid_hours ?? 24);
    const inviteHours = Math.max(1, Math.min(168, Number(body.inviteExpiresHours ?? body.invite_expires_hours ?? 48)));
    const perms = extractSharePermissions(body);
    const rec = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      inviter_user_id: actor.id,
      recipient_email: recipientEmail,
      recipient_phone: recipientPhone,
      delivery_channel: deliveryChannel,
      invite_token_hash: sha256Hex(inviteToken),
      permissions_json: perms,
      valid_hours: Number.isFinite(validHours) && validHours >= 0 ? Math.round(validHours) : 24,
      status: "pending",
      accepted_by_user_id: null,
      expires_at: new Date(Date.now() + inviteHours * 3600_000).toISOString(),
      responded_at: null,
      created_at: new Date().toISOString(),
    };
    if (!Array.isArray(store.state.share_invites)) store.state.share_invites = [];
    store.state.share_invites.unshift(rec);
    store.markDirty("share_invites");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_invite_create", targetRef: `${dev.device_uid}:${recipientEmail || deliveryChannel}`, outcome: "success" });
    return {
      status: 201,
      data: {
        ok: true,
        invite: { ...rec, device_uid: dev.device_uid, site_name: dev.telemetry_json?.site_name || dev.device_uid },
        inviteToken,
        qrPayload: JSON.stringify({ portal: "vigil", type: "share_invite", token: inviteToken, device_uid: dev.device_uid }),
      },
    };
  }

  function listShareInvites(actor, actingOrgId = "") {
    const devMap = new Map(store.state.devices.map((d) => [d.id, d]));
    const nowMs = Date.now();
    const list = store.filterByScope(store.state.share_invites || [], actor, actingOrgId).map((inv) => {
      const dev = devMap.get(inv.device_id);
      const effStatus = inv.status === "pending" && Date.parse(inv.expires_at) <= nowMs ? "expired" : inv.status;
      return {
        ...inv,
        status: effStatus,
        device_uid: dev?.device_uid || inv.device_id,
        site_name: dev?.telemetry_json?.site_name || dev?.device_uid || "",
      };
    });
    return { status: 200, data: { ok: true, invites: list } };
  }

  function listShareInboxForUser(user) {
    if (!user) return [];
    const email = String(user.email || "").trim().toLowerCase();
    const devMap = new Map(store.state.devices.map((d) => [d.id, d]));
    const userMap = new Map(store.state.portal_users.map((u) => [u.id, u]));
    const nowMs = Date.now();
    return (store.state.share_invites || [])
      .filter((inv) => inv.status === "pending" && Date.parse(inv.expires_at) > nowMs && email && inv.recipient_email === email)
      .map((inv) => {
        const dev = devMap.get(inv.device_id);
        const inviter = userMap.get(inv.inviter_user_id);
        return {
          id: inv.id,
          device_uid: dev?.device_uid || "",
          site_name: dev?.telemetry_json?.site_name || dev?.device_uid || "NVR",
          inviter_name: inviter?.full_name || inviter?.email || "",
          permissions: inv.permissions_json || {},
          valid_hours: inv.valid_hours,
          expires_at: inv.expires_at,
          created_at: inv.created_at,
        };
      });
  }

  function respondShareInvite(actor, { inviteId = "", inviteToken = "", action = "accept" } = {}, ip = "") {
    if (!actor) return { status: 401, error: "Authentication required." };
    const cleanAct = String(action || "accept").trim().toLowerCase();
    if (!["accept", "decline"].includes(cleanAct)) {
      return { status: 400, error: "Action must be 'accept' or 'decline'." };
    }
    const list = store.state.share_invites || [];
    const tokenHash = inviteToken ? sha256Hex(String(inviteToken).trim()) : "";
    const inv = list.find((x) => (inviteId && x.id === inviteId) || (tokenHash && x.invite_token_hash === tokenHash));
    if (!inv) return { status: 404, error: "Share invitation not found." };
    if (inv.status !== "pending") return { status: 409, error: `Invitation is already ${inv.status}.` };
    if (Date.parse(inv.expires_at) <= Date.now()) {
      inv.status = "expired";
      store.markDirty("share_invites");
      return { status: 410, error: "Share invitation has expired." };
    }
    const actorEmail = String(actor.email || "").trim().toLowerCase();
    if (inv.delivery_channel === "email" && inv.recipient_email && inv.recipient_email !== actorEmail && !tokenHash) {
      return { status: 403, error: "This invitation was sent to a different email address." };
    }
    inv.responded_at = new Date().toISOString();
    inv.accepted_by_user_id = actor.id;
    if (cleanAct === "decline") {
      inv.status = "declined";
      store.markDirty("share_invites");
      appendAuditEntry(store, { orgId: inv.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_invite_decline", targetRef: inv.id, outcome: "success" });
      return { status: 200, data: { ok: true, status: "declined" } };
    }
    const dev = store.state.devices.find((d) => d.id === inv.device_id);
    if (!dev) return { status: 404, error: "Shared device no longer exists." };
    inv.status = "accepted";
    store.markDirty("share_invites");
    const share = createShareRecord(dev, actor, { id: inv.inviter_user_id, email: actor.email }, inv.permissions_json || extractSharePermissions({}), inv.valid_hours ?? 24, ip);
    return { status: 200, data: { ok: true, status: "accepted", share, share_acl: buildEffectiveShareAcl(share) } };
  }

  function revokeShareInvite(actor, inviteId, ip = "") {
    const inv = (store.state.share_invites || []).find((x) => x.id === inviteId && store.assertRecordScope(x, actor));
    if (!inv) return { status: 404, error: "Share invitation not found." };
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role) || store.isGrantOnlyAccess(actor, inv.org_id)) {
      return { status: 403, error: "Forbidden." };
    }
    inv.status = "revoked";
    inv.responded_at = new Date().toISOString();
    store.markDirty("share_invites");
    appendAuditEntry(store, { orgId: inv.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_invite_revoke", targetRef: inv.id, outcome: "success" });
    return { status: 200, data: { ok: true } };
  }

  function revokeResourceShare(actor, shareId, ip = "") {
    const share = store.state.resource_shares.find((s) => s.id === shareId && store.assertRecordScope(s, actor));
    if (!share) return { status: 404, error: "Share not found." };
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role) || store.isGrantOnlyAccess(actor, share.org_id)) {
      return { status: 403, error: "Forbidden." };
    }
    share.revoked_at = new Date().toISOString();
    share.updated_at = share.revoked_at;
    store.markDirty("resource_shares");
    appendAuditEntry(store, { orgId: share.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_revoke", targetRef: share.id, outcome: "success" });
    return { status: 200, data: { ok: true } };
  }

  function userHasDevicePermission(user, device, permissionKey = "can_live") {
    if (!user || !device) return false;
    if (store.assertRecordScope(device, user)) {
      if (store.isGrantOnlyAccess(user, device.org_id)) {
        return store.hasPartnerScope(user, device.org_id, permissionKey === "can_live" || permissionKey === "can_playback" ? "relay" : "command");
      }
      if (["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role)) return true;
      if (user.role === "viewer") return permissionKey === "can_live" || permissionKey === "can_playback" || permissionKey === "can_receive_alerts";
    }
    const nowMs = Date.now();
    return store.state.resource_shares.some(
      (s) =>
        s.device_id === device.id &&
        s.grantee_user_id === user.id &&
        isShareActiveNow(s, nowMs) &&
        Boolean(s[permissionKey])
    );
  }

  // ==================== LEGACY NVR / VMS & HIKVISION AUTO-BIND COMPATIBILITY BRIDGE (/api/nvr/*) ====================

  function buildLicensePayloadFields(dev, lic, org) {
    const entitlements = lic?.entitlements_json || { vms_channels: 32 };
    const meta = resolveDeploymentMeta(lic, dev, "commercial_vms");
    const effStatus = lic ? computeEffectiveLicenseStatus(lic) : "inactive";
    const isLife = meta.nonCommercial || lic?.plan_code === "lifetime";
    return {
      customer_id: 1,
      company_name: org?.name || "Vigil Organization",
      site_name: dev.telemetry_json?.site_name || org?.name || dev.device_uid,
      vpn_enabled: false,
      site_gateways: [],
      deployment_mode: meta.deploymentMode,
      hardware_binding: meta.hardwareBinding,
      portable: meta.portable,
      non_commercial: meta.nonCommercial,
      channel_limit: Number(entitlements.vms_channels ?? dev.telemetry_json?.hardware_channels ?? 32),
      plan_type: meta.nonCommercial ? "lifetime" : (lic?.plan_code || "1y"),
      is_lifetime: isLife,
      license_status: effStatus,
      license_expires_at: lic?.expires_at ? String(lic.expires_at).replace("T", " ").slice(0, 19) : "",
      offline_grace_hours: 720,
      license_jwt: licensing.issueOnlineLicenseJwt(dev, org?.name || ""),
      ...(secrets?.license?.publicKeyPem ? { public_key_pem: secrets.license.publicKeyPem } : {}),
    };
  }

  function ensureOnlineLicenseForDevice(dev, issuedByUserId = null) {
    let lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (!lic) {
      const isNonComm = dev.telemetry_json?.deployment_mode === "non_commercial_hardware";
      const ch = Number(dev.telemetry_json?.hardware_channels || (isNonComm ? 8 : 32));
      const mode = isNonComm ? "non_commercial_hardware" : "commercial_vms";
      const binding = isNonComm ? "hardware_locked" : "portable";
      lic = {
        id: crypto.randomUUID(),
        org_id: dev.org_id,
        device_id: dev.id,
        license_mode: "online_jwt",
        plan_code: isNonComm ? "lifetime" : "1y",
        deployment_mode: mode,
        hardware_binding: binding,
        entitlements_json: {
          vms_channels: ch,
          acs_doors: 4,
          vdp_stations: 2,
          attendance_terminals: 2,
          deployment_mode: mode,
          hardware_binding: binding,
          non_commercial: isNonComm,
        },
        hardware_id_lock: isNonComm ? (dev.hardware_id || "") : "",
        status: "active",
        expires_at: isNonComm ? "2099-12-31T23:59:59Z" : new Date(Date.now() + 365 * 86400_000).toISOString(),
        issued_by: issuedByUserId,
        created_at: new Date().toISOString(),
      };
      store.state.licenses.push(lic);
      store.markDirty("licenses");
    } else if (lic.org_id !== dev.org_id) {
      lic.org_id = dev.org_id;
      store.markDirty("licenses");
    }
    return lic;
  }

  function activateNvrCompat({
    device_uid,
    pairing_code,
    claim_token,
    hardware_id,
    verification_code,
    verify_code,
    lan_ip,
    lan_ips,
    vpn_ip,
    web_port,
    tls_fingerprint,
    site_name,
    nvr_version,
    cameras,
  }, ip = "") {
    const code = String(pairing_code || "").trim().toUpperCase();
    const token = String(claim_token || "").trim();
    const pRec = store.state.pairing_tokens.find((t) => t.pairing_code === code && !t.used_at);
    if (!pRec || Date.now() > Date.parse(pRec.expires_at)) {
      return { status: 401, error: "Invalid, expired, or already-used pairing code." };
    }
    if (pRec.claim_token_hash && token && sha256Hex(token) !== pRec.claim_token_hash) {
      return { status: 401, error: "Claim token mismatch." };
    }
    const hwId = String(hardware_id || "").trim();
    if (!token && hwId.length < 12 && !store.state.devices.some((d) => d.device_uid === normalizeUid(device_uid))) {
      // Allow claimOrPairDeviceForUser (authenticated user claim by pairing_code) only if user verified in caller; external device calls provide hardware_id or claim_token
    }

    pRec.used_at = new Date().toISOString();
    store.markDirty("pairing_tokens");
    const reqUid = normalizeUid(device_uid);
    const vCode = String(verification_code || verify_code || "").trim();

    let dev = (reqUid ? store.state.devices.find((d) => d.device_uid === reqUid) : null)
      || (hwId ? store.state.devices.find((d) => d.hardware_id === hwId && d.telemetry_json?.claim_status === "unclaimed") : null);

    if (dev && dev.hardware_id && hwId && dev.hardware_id !== hwId) {
      if (isCommercialPortableDevice(dev)) {
        dev.hardware_id = hwId;
      } else {
        return { status: 403, error: "Device UID hardware mismatch." };
      }
    }
    if (dev && dev.telemetry_json?.claim_status === "claimed" && dev.org_id !== pRec.org_id) {
      return { status: 409, error: "Device is already claimed by another organization." };
    }

    const creator = pRec.created_by ? store.state.portal_users.find((u) => u.id === pRec.created_by) : null;
    const claimedAt = new Date().toISOString();
    const claimMeta = {
      claimed_by_user_id: creator?.id || pRec.created_by || "",
      claimed_by_name: creator?.full_name || "",
      claimed_by_email: creator?.email || "",
      claimed_at: claimedAt,
    };

    const compactCams = compactCamerasList(cameras);
    if (!dev) {
      const devUid = /^VGL-[A-Z0-9-]{4,32}$/.test(reqUid)
        ? reqUid
        : `VGL-NVR-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      dev = {
        id: crypto.randomUUID(),
        org_id: pRec.org_id,
        site_id: pRec.site_id,
        parent_device_id: null,
        device_uid: devUid,
        hardware_id: hwId,
        device_category: pRec.category || "nvr",
        protocol: "isup5",
        firmware_version: String(nvr_version || "5.0.2"),
        uplink_mode: "p2p",
        stream_enc_hash: "",
        isup_key_hash: "",
        online: true,
        lan_ip: String(lan_ip || ""),
        vpn_ip: String(vpn_ip || ""),
        web_port: Number(web_port || 3443),
        last_heartbeat_at: new Date().toISOString(),
        telemetry_json: {
          claim_status: "claimed",
          ...claimMeta,
          claim_code_hash: vCode ? sha256Hex(vCode) : "",
          site_name: String(site_name || devUid).slice(0, 120),
          tls_fingerprint: String(tls_fingerprint || "").slice(0, 128),
          ...(Array.isArray(lan_ips) ? { lan_ips: lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
          scheme: "https",
          ...(compactCams ? { cached_cameras: compactCams } : {}),
        },
        created_at: new Date().toISOString(),
      };
      store.state.devices.push(dev);
    } else {
      dev.org_id = pRec.org_id;
      dev.site_id = pRec.site_id;
      if (hwId) dev.hardware_id = hwId;
      if (nvr_version) dev.firmware_version = String(nvr_version);
      dev.online = true;
      dev.lan_ip = String(lan_ip || dev.lan_ip || "");
      dev.vpn_ip = String(vpn_ip || dev.vpn_ip || "");
      dev.web_port = Number(web_port || dev.web_port || 3443);
      dev.last_heartbeat_at = new Date().toISOString();
      dev.telemetry_json = {
        ...(dev.telemetry_json || {}),
        claim_status: "claimed",
        ...claimMeta,
        scheme: "https",
        ...(vCode ? { claim_code_hash: sha256Hex(vCode) } : {}),
        ...(site_name ? { site_name: String(site_name).slice(0, 120) } : {}),
        ...(tls_fingerprint ? { tls_fingerprint: String(tls_fingerprint).slice(0, 128) } : {}),
        ...(Array.isArray(lan_ips) ? { lan_ips: lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
        ...(compactCams ? { cached_cameras: compactCams } : {}),
      };
    }

    const lic = ensureOnlineLicenseForDevice(dev, pRec.created_by);
    store.markDirty("devices");
    store.markDirty("licenses");
    const org = store.state.organizations.find((o) => o.id === pRec.org_id);
    const licPayload = buildLicensePayloadFields(dev, lic, org);
    appendAuditEntry(store, { orgId: pRec.org_id, actorIp: ip, action: "nvr_activate", targetRef: dev.device_uid, outcome: "success" });
    return {
      status: 200,
      data: {
        ok: true,
        device_uid: dev.device_uid,
        claimed: true,
        claim_status: "claimed",
        uplink_ticket: mintUplinkTicket(dev),
        ...licPayload,
      },
    };
  }

  function autoRegisterNvr(body, ip = "") {
    const hwId = String(body.hardware_id || "").trim();
    if (hwId.length < 16) {
      return { status: 400, error: "Valid hardware_id (>=16 chars) is required for automatic registration." };
    }
    const reqUid = normalizeUid(body.device_uid);
    const fallbackUid = `VGL-${sha256Hex(hwId).slice(0, 8).toUpperCase()}`;
    const targetUid = /^[A-Z0-9][A-Z0-9-]{3,40}$/.test(reqUid) ? reqUid : fallbackUid;
    const vCode = String(body.verification_code || body.verify_code || "").trim();

    let dev = store.state.devices.find((d) => d.device_uid === targetUid)
      || store.state.devices.find((d) => d.hardware_id && d.hardware_id === hwId && d.device_category === "nvr");

    if (dev && dev.hardware_id && dev.hardware_id !== hwId) {
      if (isCommercialPortableDevice(dev)) {
        dev.hardware_id = hwId;
      } else {
        return { status: 403, error: "Hardware ID mismatch for registered Device UID." };
      }
    }

    let verifiedFactoryClaim = null;
    if (body.factory_key) {
      try {
        const claims = licensing.verifyLicenseToken(body.factory_key);
        if (
          claims?.typ === "offline_license" &&
          claims?.deployment_mode === "non_commercial_hardware" &&
          String(claims.hardware_id || "").toLowerCase() === hwId.toLowerCase()
        ) {
          verifiedFactoryClaim = claims;
        }
      } catch {}
    }
    if (dev && !dev.hardware_id && dev.telemetry_json?.claim_status !== "unclaimed") {
      return { status: 403, error: "Claimed device missing bound hardware identity." };
    }

    const platformOrg = getPlatformOrg();
    const compactCams = compactCamerasList(body.cameras);

    if (!dev) {
      dev = {
        id: crypto.randomUUID(),
        org_id: platformOrg.id,
        site_id: null,
        parent_device_id: null,
        device_uid: targetUid,
        hardware_id: hwId,
        device_category: "nvr",
        protocol: "isup5",
        firmware_version: String(body.nvr_version || "5.0.2"),
        uplink_mode: "p2p",
        stream_enc_hash: "",
        isup_key_hash: "",
        online: true,
        lan_ip: String(body.lan_ip || ""),
        vpn_ip: String(body.vpn_ip || ""),
        web_port: Number(body.web_port || 3443),
        last_heartbeat_at: new Date().toISOString(),
        telemetry_json: applyReportedOwnerContact({
          claim_status: "unclaimed",
          claim_code_hash: vCode ? sha256Hex(vCode) : "",
          auto_registered: true,
          scheme: "https",
          site_name: String(body.site_name || `${store.state.company_profile?.brandName || "Vigil NVR"} (${targetUid})`).slice(0, 120),
          tls_fingerprint: String(body.tls_fingerprint || "").slice(0, 128),
          ...(Array.isArray(body.lan_ips) ? { lan_ips: body.lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
          online_cameras: Number(body.online_cameras || 0),
          total_cameras: Number(body.total_cameras || 0),
          ...(verifiedFactoryClaim
            ? {
                deployment_mode: "non_commercial_hardware",
                hardware_binding: "hardware_locked",
                non_commercial: true,
                hardware_channels: Number(verifiedFactoryClaim.channel_limit || 8),
                hardware_model: `VGL-NVR-${Number(verifiedFactoryClaim.channel_limit || 8)}CH`,
              }
            : {
                deployment_mode: "commercial_vms",
                hardware_binding: "portable",
                non_commercial: false,
              }),
          ...(compactCams ? { cached_cameras: compactCams } : {}),
        }, body),
        created_at: new Date().toISOString(),
      };
      store.state.devices.push(dev);
      store.markDirty("devices");
      if (verifiedFactoryClaim) ensureOnlineLicenseForDevice(dev, null);
      store.markDirty("licenses");
      appendAuditEntry(store, { orgId: dev.org_id, actorIp: ip, action: "nvr_auto_register", targetRef: dev.device_uid, outcome: "success" });
    } else {
      dev.hardware_id = hwId || dev.hardware_id;
      dev.online = true;
      dev.lan_ip = body.lan_ip || dev.lan_ip;
      dev.vpn_ip = body.vpn_ip !== undefined ? String(body.vpn_ip || "") : dev.vpn_ip;
      dev.web_port = Number(body.web_port || dev.web_port || 3443);
      if (body.nvr_version) dev.firmware_version = String(body.nvr_version);
      dev.last_heartbeat_at = new Date().toISOString();
      dev.telemetry_json = applyReportedOwnerContact({
        ...(dev.telemetry_json || {}),
        scheme: "https",
        ...(vCode ? { claim_code_hash: sha256Hex(vCode) } : {}),
        ...(body.site_name ? { site_name: String(body.site_name).slice(0, 120) } : {}),
        ...(body.tls_fingerprint ? { tls_fingerprint: String(body.tls_fingerprint).slice(0, 128) } : {}),
        ...(Array.isArray(body.lan_ips) ? { lan_ips: body.lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
        online_cameras: Number(body.online_cameras ?? dev.telemetry_json?.online_cameras ?? 0),
        total_cameras: Number(body.total_cameras ?? dev.telemetry_json?.total_cameras ?? 0),
        ...(verifiedFactoryClaim
          ? {
              deployment_mode: "non_commercial_hardware",
              hardware_binding: "hardware_locked",
              non_commercial: true,
              hardware_channels: Number(verifiedFactoryClaim.channel_limit || 8),
              hardware_model: `VGL-NVR-${Number(verifiedFactoryClaim.channel_limit || 8)}CH`,
            }
          : {}),
        ...(compactCams ? { cached_cameras: compactCams } : {}),
      }, body);
      store.markDirty("devices");
      if (verifiedFactoryClaim && !store.state.licenses.some((l) => l.device_id === dev.id && l.license_mode === "online_jwt")) {
        ensureOnlineLicenseForDevice(dev, null);
      }
      store.markDirty("licenses");
    }

    const isClaimed = dev.telemetry_json?.claim_status !== "unclaimed";
    const uplinkTicket = mintUplinkTicket(dev);
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    if (!isClaimed) {
      return {
        status: 200,
        data: {
          ok: true,
          claimed: false,
          bound: false,
          claim_status: "unclaimed",
          has_license: Boolean(lic),
          device_uid: dev.device_uid,
          uplink_ticket: uplinkTicket,
          ws_path: "/ws/p2p",
          ...(lic ? buildLicensePayloadFields(dev, lic, org) : {}),
        },
      };
    }

    const pendingCmds = store.state.device_commands.filter((c) => c.device_id === dev.id && c.status === "pending");
    for (const c of pendingCmds) c.status = "dispatched";
    if (pendingCmds.length) store.markDirty("device_commands");
    return {
      status: 200,
      data: {
        ok: true,
        claimed: true,
        bound: true,
        claim_status: "claimed",
        has_license: true,
        device_uid: dev.device_uid,
        uplink_ticket: uplinkTicket,
        ws_path: "/ws/p2p",
        ...buildLicensePayloadFields(dev, lic, org),
        commands: pendingCmds.map((c) => ({ id: c.id, command_type: c.command_type, payload: c.payload_json })),
      },
    };
  }

  function heartbeatNvrCompat(body) {
    const devUid = normalizeUid(body.device_uid);
    const hwId = String(body.hardware_id || "").trim();
    const dev = store.state.devices.find((d) => d.device_uid === devUid)
      || (hwId.length >= 16 ? store.state.devices.find((d) => d.hardware_id === hwId && d.device_category === "nvr") : null);
    if (!dev) return { status: 404, error: "Device not registered." };
    if (dev.hardware_id && (!hwId || dev.hardware_id !== hwId)) {
      if (hwId && isCommercialPortableDevice(dev)) {
        dev.hardware_id = hwId;
      } else {
        return { status: 403, error: "Hardware ID mismatch." };
      }
    }
    if (!dev.hardware_id && hwId.length >= 16) {
      dev.hardware_id = hwId;
    }
    const vCode = String(body.verification_code || body.verify_code || "").trim();
    const compactCams = compactCamerasList(body.cameras);
    dev.online = true;
    dev.last_heartbeat_at = new Date().toISOString();
    dev.lan_ip = body.lan_ip || dev.lan_ip;
    dev.vpn_ip = body.vpn_ip || dev.vpn_ip;
    if (body.web_port) dev.web_port = Number(body.web_port);
    if (body.nvr_version) dev.firmware_version = String(body.nvr_version);
    dev.telemetry_json = applyReportedOwnerContact({
      ...(dev.telemetry_json || {}),
      online_cameras: Number(body.online_cameras || 0),
      total_cameras: Number(body.total_cameras || 0),
      cpu_pct: Number(body.cpu_pct || 0),
      ram_pct: Number(body.ram_pct || 0),
      disk_used_pct: Number(body.disk_used_pct || 0),
      cpu_temp_c: body.cpu_temp_c ?? null,
      offline_alert_sent: false,
      scheme: "https",
      ...(vCode ? { claim_code_hash: sha256Hex(vCode) } : {}),
      ...(body.site_name ? { site_name: String(body.site_name).slice(0, 120) } : {}),
      ...(body.tls_fingerprint ? { tls_fingerprint: String(body.tls_fingerprint).slice(0, 128) } : {}),
      ...(Array.isArray(body.lan_ips) ? { lan_ips: body.lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
      ...(compactCams ? { cached_cameras: compactCams } : {}),
      ...(isPlainObject(body.settings)
        ? {
            last_settings: scrubSettingsSecrets(body.settings),
            settings_updated_at: new Date().toISOString(),
          }
        : {}),
    }, body);
    const isClaimed = dev.telemetry_json?.claim_status !== "unclaimed";
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    const hasLicense = Boolean(isClaimed || lic);
    const pendingCmds = store.state.device_commands.filter(
      (c) => c.device_id === dev.id && c.status === "pending" && (hasLicense || c.command_type === "pull_update")
    );
    for (const c of pendingCmds) c.status = "dispatched";
    store.markDirty("devices");
    store.markDirty("licenses");
    if (pendingCmds.length) store.markDirty("device_commands");
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    return {
      status: 200,
      data: {
        ok: true,
        claimed: isClaimed,
        claim_status: isClaimed ? "claimed" : "unclaimed",
        has_license: hasLicense,
        uplink_ticket: mintUplinkTicket(dev),
        ...(hasLicense
          ? buildLicensePayloadFields(dev, lic, org)
          : {
              license_status: "unclaimed",
              plan_type: "trial",
              is_lifetime: false,
              channel_limit: 32,
              license_expires_at: "",
              offline_grace_hours: 720,
            }),
        commands: pendingCmds.map((c) => ({ id: c.id, command_type: c.command_type, payload: c.payload_json })),
      },
    };
  }

  function syncNvrLicense(body) {
    const devUid = normalizeUid(body.device_uid);
    const hwId = String(body.hardware_id || "").trim();
    const dev = (devUid ? store.state.devices.find((d) => d.device_uid === devUid) : null)
      || (hwId.length >= 16 ? store.state.devices.find((d) => d.hardware_id === hwId && d.device_category === "nvr") : null);
    if (!dev) {
      return {
        status: 200,
        data: {
          ok: true,
          found: false,
          claimed: false,
          has_license: false,
          license_status: "unclaimed",
          message: "NVR is not registered on Vigil Portal yet.",
        },
      };
    }
    if (dev.hardware_id && hwId && dev.hardware_id !== hwId) {
      if (isCommercialPortableDevice(dev)) {
        dev.hardware_id = hwId;
      } else {
        return { status: 403, error: "Hardware ID mismatch." };
      }
    }
    if (!dev.hardware_id && hwId.length >= 16) {
      dev.hardware_id = hwId;
      store.markDirty("devices");
    }
    const isClaimed = dev.telemetry_json?.claim_status !== "unclaimed";
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    if (!lic && !isClaimed) {
      return {
        status: 200,
        data: {
          ok: true,
          found: true,
          claimed: false,
          has_license: false,
          device_uid: dev.device_uid,
          license_status: "unclaimed",
          message: "No active or paid license found on Vigil Portal for this machine yet.",
        },
      };
    }
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    return {
      status: 200,
      data: {
        ok: true,
        found: true,
        claimed: isClaimed,
        claim_status: isClaimed ? "claimed" : "unclaimed",
        has_license: true,
        device_uid: dev.device_uid,
        uplink_ticket: mintUplinkTicket(dev),
        ws_path: "/ws/p2p",
        ...buildLicensePayloadFields(dev, lic, org),
      },
    };
  }

  function formatMobileDevice(dev, { shareRec = null, relayConnected = false } = {}) {
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const licStatus = String(lic?.status || "active").toLowerCase();
    const expired = lic?.expires_at && !String(lic.expires_at).startsWith("2099") && Date.now() > Date.parse(lic.expires_at);
    const effStatus = licStatus !== "active" ? licStatus : (expired ? "expired" : "active");
    return {
      id: dev.id,
      device_uid: dev.device_uid,
      site_name: dev.telemetry_json?.site_name || org?.name || dev.device_uid,
      company_name: org?.name || "Vigil Portal",
      ...(org?.branding_json && Object.keys(org.branding_json).length ? { partner_branding: org.branding_json } : {}),
      device_category: dev.device_category,
      protocol: dev.protocol,
      uplink_mode: dev.uplink_mode || "p2p",
      online: Boolean(dev.online || relayConnected),
      relay_connected: Boolean(relayConnected),
      standalone: false,
      claim_status: dev.telemetry_json?.claim_status || "claimed",
      lan_ip: dev.lan_ip || "",
      lan_ips: Array.isArray(dev.telemetry_json?.lan_ips)
        ? dev.telemetry_json.lan_ips
        : (dev.lan_ip ? [dev.lan_ip] : []),
      vpn_ip: dev.vpn_ip || "",
      web_port: Number(dev.web_port || 3443),
      scheme: dev.telemetry_json?.scheme || "https",
      tls_fingerprint: dev.telemetry_json?.tls_fingerprint || "",
      last_heartbeat_at: dev.last_heartbeat_at || null,
      cached_cameras: Array.isArray(dev.telemetry_json?.cached_cameras) ? dev.telemetry_json.cached_cameras : [],
      license_status: effStatus,
      effective_status: effStatus,
      deployment_mode: resolveDeploymentMeta(lic, dev, "commercial_vms").deploymentMode,
      hardware_binding: resolveDeploymentMeta(lic, dev, "commercial_vms").hardwareBinding,
      portable: resolveDeploymentMeta(lic, dev, "commercial_vms").portable,
      non_commercial: resolveDeploymentMeta(lic, dev, "commercial_vms").nonCommercial,
      plan_type: resolveDeploymentMeta(lic, dev, "commercial_vms").nonCommercial ? "lifetime" : (lic?.plan_code || "1y"),
      is_lifetime: resolveDeploymentMeta(lic, dev, "commercial_vms").nonCommercial || lic?.plan_code === "lifetime",
      license_expires_at: lic?.expires_at ? String(lic.expires_at).replace("T", " ").slice(0, 19) : "",
      channel_limit: Number(lic?.entitlements_json?.vms_channels || dev.telemetry_json?.hardware_channels || 32),
      ...(shareRec
        ? {
            shared: true,
            share_acl: buildEffectiveShareAcl(shareRec),
          }
        : {}),
    };
  }

  function listMobileDevices(actor, userProfile = null, isUplinkFn = null) {
    const nowMs = Date.now();
    const out = [];
    const seen = new Set();

    const scoped = store.filterByScope(store.state.devices, actor).filter(
      (d) => d.device_category === "nvr" && d.telemetry_json?.claim_status !== "unclaimed"
    );
    for (const dev of scoped) {
      seen.add(dev.device_uid);
      out.push(formatMobileDevice(dev, { relayConnected: Boolean(isUplinkFn?.(dev.device_uid)) }));
    }

    for (const s of store.state.resource_shares) {
      if (s.grantee_user_id !== actor.id || !isShareActiveNow(s, nowMs)) continue;
      const dev = store.state.devices.find((d) => d.id === s.device_id);
      if (!dev || seen.has(dev.device_uid) || dev.telemetry_json?.claim_status === "unclaimed") continue;
      seen.add(dev.device_uid);
      out.push(formatMobileDevice(dev, { shareRec: s, relayConnected: Boolean(isUplinkFn?.(dev.device_uid)) }));
    }

    for (const bm of userProfile?.saved_nvrs || []) {
      const uid = normalizeUid(bm.device_uid);
      if (!uid || seen.has(uid)) continue;
      seen.add(uid);
      out.push({ ...bm, standalone: true, effective_status: "active", license_status: "active", cached_cameras: [] });
    }
    return out;
  }

  function listPendingEmailMatchedDevices(actor, isUplinkFn = null) {
    const email = String(actor?.email || "").trim().toLowerCase();
    if (!email || !EMAIL_RE.test(email)) return [];
    if (actor?.role === "viewer") return [];
    const out = [];
    for (const dev of store.state.devices) {
      if (dev.device_category !== "nvr") continue;
      if ((dev.telemetry_json?.claim_status || "claimed") !== "unclaimed") continue;
      const reportedOwner = String(dev.telemetry_json?.nvr_owner_email || "").trim().toLowerCase();
      const reportedList = Array.isArray(dev.telemetry_json?.nvr_registered_emails)
        ? dev.telemetry_json.nvr_registered_emails.map((e) => String(e || "").trim().toLowerCase())
        : [];
      if (email !== reportedOwner && !reportedList.includes(email)) continue;
      const relayConnected = Boolean(isUplinkFn?.(dev.device_uid));
      // Intentionally omit lan_ip / cached_cameras / tls_fingerprint until user confirms Verification Code.
      out.push({
        id: "",
        device_uid: dev.device_uid,
        site_name: dev.telemetry_json?.site_name || dev.device_uid,
        device_category: dev.device_category,
        category_label: CATEGORY_LABELS[dev.device_category] || "NVR / VMS",
        online: Boolean(dev.online || relayConnected),
        relay_connected: relayConnected,
        claim_status: "pending_email_match",
        pending_bind: true,
        requires_verification_code: Boolean(dev.telemetry_json?.claim_code_hash || dev.stream_enc_hash),
        matched_by_email: true,
        last_heartbeat_at: dev.last_heartbeat_at || null,
      });
    }
    return out;
  }

  function claimOrPairDeviceForUser(actor, body, ip = "", { iam = null, isUplinkFn = null } = {}) {
    const devUid = normalizeUid(body.device_uid || body.deviceUid);
    const pairCode = normalizeUid(body.pairing_code || body.pairingCode);
    const verifyCode = String(body.verify_code || body.verification_code || body.verificationCode || "").trim();
    const lanIp = String(body.lan_ip || "").trim();
    const vpnIp = String(body.vpn_ip || "").trim();
    const webPort = Number(body.web_port || body.port || 3443);
    const siteName = String(body.site_name || body.site || "").trim();

    if (!devUid && !pairCode && !lanIp && !vpnIp) {
      return { status: 400, error: "Device UID, pairing code, or LAN IP is required." };
    }

    let dev = devUid ? store.state.devices.find((d) => d.device_uid === devUid) : null;

    // 1. Pairing Code claim inside user's organization
    if (!dev && pairCode) {
      const pRec = store.state.pairing_tokens.find(
        (t) => t.pairing_code === pairCode && !t.used_at && Date.now() <= Date.parse(t.expires_at) && store.assertRecordScope({ org_id: t.org_id }, actor)
      );
      if (!pRec) {
        return { status: 404, error: "Pairing code is invalid, expired, or belongs to another organization." };
      }
      const actRes = activateNvrCompat({
        device_uid: devUid,
        pairing_code: pairCode,
        verification_code: verifyCode,
        lan_ip: lanIp,
        vpn_ip: vpnIp,
        web_port: webPort,
        site_name: siteName,
      }, ip);
      if (actRes.status !== 200) return actRes;
      dev = store.state.devices.find((d) => d.device_uid === actRes.data.device_uid);
      return { status: 200, data: { ok: true, claimed: true, device: formatMobileDevice(dev, { relayConnected: Boolean(isUplinkFn?.(dev.device_uid)) }) } };
    }

    // 2. Claim existing online unclaimed NVR via Verification Code (Hikvision QR / Serial + Verify Code)
    if (dev && dev.telemetry_json?.claim_status === "unclaimed") {
      if (["viewer"].includes(actor.role)) {
        return { status: 403, error: "Viewer accounts cannot claim new NVR hardware." };
      }
      const expectedClaimHash = dev.telemetry_json?.claim_code_hash || dev.stream_enc_hash;
      if (expectedClaimHash) {
        if (!verifyCode || !timingSafeEqualStr(sha256Hex(verifyCode), expectedClaimHash)) {
          appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_claim_denied", targetRef: dev.device_uid, outcome: "denied" });
          return { status: 403, error: "Invalid NVR Verification Code. Check Platform Access in the NVR settings." };
        }
      } else if (!pairCode) {
        return { status: 403, error: "Verification Code is required to bind this NVR." };
      }

      const targetOrg = body.orgId && store.assertRecordScope({ org_id: body.orgId }, actor) ? body.orgId : actor.org_id;
      dev.org_id = targetOrg;
      if (lanIp) dev.lan_ip = lanIp;
      if (vpnIp) dev.vpn_ip = vpnIp;
      if (webPort) dev.web_port = webPort;
      dev.telemetry_json = {
        ...(dev.telemetry_json || {}),
        claim_status: "claimed",
        claimed_by_user_id: actor.id,
        claimed_by_name: actor.full_name,
        claimed_by_email: actor.email,
        claimed_at: new Date().toISOString(),
        ...(siteName ? { site_name: siteName.slice(0, 120) } : {}),
      };
      const lic = ensureOnlineLicenseForDevice(dev, actor.id);
      store.markDirty("devices");
    store.markDirty("licenses");
      const org = store.state.organizations.find((o) => o.id === dev.org_id);
      const licPayload = buildLicensePayloadFields(dev, lic, org);
      appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_claim_qr", targetRef: dev.device_uid, outcome: "success" });
      onDeviceEvent?.(dev.device_uid, {
        type: "device_claimed",
        device_uid: dev.device_uid,
        claimed: true,
        uplink_ticket: mintUplinkTicket(dev),
        ...licPayload,
      });
      return { status: 200, data: { ok: true, claimed: true, device: formatMobileDevice(dev, { relayConnected: Boolean(isUplinkFn?.(dev.device_uid)) }) } };
    }

    // 3. Already claimed device: verify ownership/share scope!
    if (dev) {
      if (!userHasDevicePermission(actor, dev, "can_live")) {
        appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_claim_conflict", targetRef: dev.device_uid, outcome: "denied" });
        return { status: 409, error: "This NVR is already bound to another Vigil Portal account. Unbind it first to re-add." };
      }
      if (store.assertRecordScope(dev, actor) && ["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
        if (lanIp) dev.lan_ip = lanIp;
        if (vpnIp) dev.vpn_ip = vpnIp;
        if (webPort) dev.web_port = webPort;
        if (siteName) dev.telemetry_json = { ...(dev.telemetry_json || {}), site_name: siteName.slice(0, 120) };
        store.markDirty("devices");
    store.markDirty("licenses");
      }
      return { status: 200, data: { ok: true, claimed: false, device: formatMobileDevice(dev, { relayConnected: Boolean(isUplinkFn?.(dev.device_uid)) }) } };
    }

    // 4. Standalone LOCAL- LAN NVR bookmark saved per user
    if (devUid.startsWith("LOCAL-") || ((lanIp || vpnIp) && body.nvr_username && iam)) {
      const bmUid = devUid || `LOCAL-${lanIp || vpnIp}:${webPort}`;
      const prof = iam.getMobileProfile(actor);
      const nextSaved = [
        { device_uid: bmUid, site_name: siteName || `${store.state.company_profile?.brandName || "Vigil NVR"} (${lanIp || vpnIp})`, lan_ip: lanIp, vpn_ip: vpnIp, web_port: webPort, standalone: true },
        ...prof.saved_nvrs.filter((x) => normalizeUid(x.device_uid) !== bmUid),
      ];
      iam.updateMobileProfile(actor, { saved_nvrs: nextSaved });
      return { status: 200, data: { ok: true, standalone: true, device: { ...nextSaved[0], effective_status: "active", license_status: "active", cached_cameras: [] } } };
    }

    return { status: 404, error: `NVR '${devUid || "unknown"}' is offline or has not enabled Vigil Cloud Access yet.` };
  }

  function createSiteHandover(actor, { deviceIds = [], siteId = null, customerEmail = "", customerPhone = "", requestedGrantScope = "health_only", requestedGrantHours = 168 } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Only partners/admins can initiate site handover." };
    }
    const cleanEmail = String(customerEmail || "").trim().toLowerCase();
    if (!EMAIL_RE.test(cleanEmail)) return { status: 400, error: "Valid customerEmail is required." };
    const ids = Array.isArray(deviceIds) ? [...new Set(deviceIds.map((x) => String(x || "").trim()).filter(Boolean))] : [];
    const targetDevs = store.state.devices.filter((d) =>
      ((ids.length && ids.includes(d.id)) || (siteId && d.site_id === siteId)) && store.hasDirectOrgOwnership(actor, d.org_id)
    );
    if (!targetDevs.length) return { status: 404, error: "No authorized devices matched for handover." };
    const token = `vgl_hnd_${crypto.randomBytes(18).toString("base64url")}`;
    const rec = {
      id: crypto.randomUUID(),
      partner_org_id: actor.role === "partner_admin" ? actor.org_id : targetDevs[0].org_id,
      site_id: siteId || null,
      device_ids_json: targetDevs.map((d) => d.id),
      customer_email: cleanEmail,
      customer_phone: String(customerPhone || "").trim().slice(0, 32),
      requested_grant_scope: ["", "health_only", "config_read", "config_write", "firmware_ota", "audit_read", "live_debug"].includes(requestedGrantScope) ? requestedGrantScope : "health_only",
      requested_grant_hours: Math.max(0, Math.min(168, Number(requestedGrantHours || 0))),
      handover_token_hash: sha256Hex(token),
      status: "pending",
      accepted_by_user_id: null,
      expires_at: new Date(Date.now() + 72 * 3600_000).toISOString(),
      responded_at: null,
      created_at: new Date().toISOString(),
    };
    if (!Array.isArray(store.state.site_handovers)) store.state.site_handovers = [];
    store.state.site_handovers.unshift(rec);
    store.markDirty("site_handovers");
    appendAuditEntry(store, { orgId: rec.partner_org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "site_handover_create", targetRef: cleanEmail, outcome: "success", details: { devices: rec.device_ids_json.length } });
    return { status: 201, data: { ok: true, handover: rec, handoverToken: token } };
  }

  function listSiteHandovers(actor) {
    const email = String(actor.email || "").trim().toLowerCase();
    const list = (store.state.site_handovers || []).filter((h) =>
      actor.role === "super_admin" || h.partner_org_id === actor.org_id || h.customer_email === email
    );
    return { status: 200, data: { ok: true, handovers: list } };
  }

  function acceptSiteHandover(actor, { handoverId = "", handoverToken = "", approveMaintenanceGrant = true } = {}, ip = "") {
    if (!actor || actor.role === "viewer") return { status: 403, error: "Customer account required to accept handover." };
    const tokHash = handoverToken ? sha256Hex(String(handoverToken).trim()) : "";
    const h = (store.state.site_handovers || []).find((x) => (handoverId && x.id === handoverId) || (tokHash && x.handover_token_hash === tokHash));
    if (!h) return { status: 404, error: "Handover invitation not found." };
    if (h.status !== "pending") return { status: 409, error: `Handover already ${h.status}.` };
    if (Date.parse(h.expires_at) <= Date.now()) {
      h.status = "expired";
      store.markDirty("site_handovers");
      return { status: 410, error: "Handover invitation expired." };
    }
    if (String(actor.email || "").toLowerCase() !== h.customer_email && !tokHash) {
      return { status: 403, error: "Handover was addressed to another customer email." };
    }
    const nowIso = new Date().toISOString();
    const transferred = [];
    for (const did of h.device_ids_json || []) {
      const dev = store.state.devices.find((d) => d.id === did);
      if (!dev) continue;
      dev.org_id = actor.org_id;
      dev.telemetry_json = {
        ...(dev.telemetry_json || {}),
        claim_status: "claimed",
        claimed_by_user_id: actor.id,
        claimed_by_email: actor.email,
        claimed_by_name: actor.full_name,
        claimed_at: nowIso,
      };
      const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
      if (lic) lic.org_id = actor.org_id;
      transferred.push(dev.device_uid);
    }
    let grant = null;
    if (approveMaintenanceGrant && h.requested_grant_scope && h.requested_grant_hours > 0 && h.partner_org_id !== actor.org_id) {
      const pOrg = store.state.organizations.find((o) => o.id === h.partner_org_id && o.org_type === "partner");
      if (pOrg) {
        grant = {
          id: crypto.randomUUID(),
          customer_org_id: actor.org_id,
          partner_org_id: h.partner_org_id,
          scope: h.requested_grant_scope,
          expires_at: new Date(Date.now() + h.requested_grant_hours * 3600_000).toISOString(),
          revoked_at: null,
          approved_by: actor.id,
          created_at: nowIso,
        };
        store.state.partner_support_grants.push(grant);
        store.markDirty("partner_support_grants");
      }
    }
    h.status = "accepted";
    h.accepted_by_user_id = actor.id;
    h.responded_at = nowIso;
    store.markDirty("devices");
    store.markDirty("licenses");
    store.markDirty("site_handovers");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "site_handover_accept", targetRef: transferred.join(","), outcome: "success", details: { partnerGrantCreated: Boolean(grant) } });
    return { status: 200, data: { ok: true, transferredDevices: transferred, partnerGrant: grant } };
  }

  function transferDeviceOwnership(actor, { deviceUid = "", targetEmail = "", verificationCode = "" } = {}, ip = "") {
    const dev = store.state.devices.find((d) => d.device_uid === normalizeUid(deviceUid));
    if (!dev) return { status: 404, error: "Device not found." };
    if (!store.hasDirectOrgOwnership(actor, dev.org_id) || !["super_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Only the device owner or super_admin can transfer ownership." };
    }
    const cleanEmail = String(targetEmail || "").trim().toLowerCase();
    const targetUser = store.state.portal_users.find((u) => u.email === cleanEmail && u.status === "active");
    if (!targetUser) return { status: 404, error: "Target user account not found." };
    const expectedHash = dev.telemetry_json?.claim_code_hash || dev.stream_enc_hash || "";
    if (expectedHash && actor.role !== "super_admin") {
      if (!verificationCode || !timingSafeEqualStr(sha256Hex(String(verificationCode).trim()), expectedHash)) {
        return { status: 403, error: "Invalid Device Verification Code." };
      }
    }
    const nowIso = new Date().toISOString();
    dev.org_id = targetUser.org_id;
    dev.telemetry_json = {
      ...(dev.telemetry_json || {}),
      claim_status: "claimed",
      claimed_by_user_id: targetUser.id,
      claimed_by_email: targetUser.email,
      claimed_by_name: targetUser.full_name,
      claimed_at: nowIso,
    };
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (lic) lic.org_id = targetUser.org_id;
    for (const ur of store.state.unbind_requests || []) {
      if (ur.device_id === dev.id && ur.status === "pending") ur.org_id = targetUser.org_id;
    }
    store.markDirty("devices");
    store.markDirty("licenses");
    store.markDirty("unbind_requests");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_ownership_transfer", targetRef: `${dev.device_uid}->${targetUser.email}`, outcome: "success" });
    return { status: 200, data: { ok: true, device_uid: dev.device_uid, newOwnerEmail: targetUser.email } };
  }

  function createUnbindRequest(actor, { deviceUid = "", reason = "" } = {}, ip = "") {
    const dev = store.state.devices.find((d) => d.device_uid === normalizeUid(deviceUid));
    if (!dev || (dev.telemetry_json?.claim_status || "claimed") === "unclaimed") {
      return { status: 404, error: "Bound device not found." };
    }
    const reqRec = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      device_uid: dev.device_uid,
      requester_user_id: actor.id,
      requester_email: actor.email,
      reason: String(reason || "Requested unbind to re-claim").trim().slice(0, 300),
      status: "pending",
      resolved_by: null,
      resolved_at: null,
      expires_at: new Date(Date.now() + 72 * 3600_000).toISOString(),
      created_at: new Date().toISOString(),
    };
    if (!Array.isArray(store.state.unbind_requests)) store.state.unbind_requests = [];
    store.state.unbind_requests.unshift(reqRec);
    store.markDirty("unbind_requests");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "unbind_request_create", targetRef: dev.device_uid, outcome: "success" });
    return { status: 201, data: { ok: true, request: reqRec } };
  }

  function listUnbindRequests(actor) {
    const list = (store.state.unbind_requests || []).filter((r) =>
      actor.role === "super_admin" || store.hasDirectOrgOwnership(actor, r.org_id) || r.requester_user_id === actor.id
    );
    return { status: 200, data: { ok: true, requests: list } };
  }

  function resolveUnbindRequest(actor, reqId, { action = "approve" } = {}, ip = "") {
    const rec = (store.state.unbind_requests || []).find((r) => r.id === reqId);
    if (!rec) return { status: 404, error: "Unbind request not found." };
    const dev = store.state.devices.find((d) => d.id === rec.device_id);
    const liveOrgId = dev?.org_id || rec.org_id;
    if (!store.hasDirectOrgOwnership(actor, liveOrgId) || !["super_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Only the current owner or super_admin can resolve unbind requests." };
    }
    if (rec.status !== "pending") return { status: 409, error: `Request already ${rec.status}.` };
    rec.resolved_by = actor.id;
    rec.resolved_at = new Date().toISOString();
    if (action !== "approve") {
      rec.status = "rejected";
      store.markDirty("unbind_requests");
      return { status: 200, data: { ok: true, request: rec } };
    }
    rec.status = "approved";
    store.markDirty("unbind_requests");
    const ub = unbindDevice({ device_uid: rec.device_uid }, actor, ip);
    return { status: ub.status, data: { ok: ub.status === 200, request: rec, unbind: ub.data } };
  }

  function unbindDevice({ device_uid, hardware_id = "" }, actor = null, ip = "") {
    const devUid = normalizeUid(device_uid);
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not found." };
    if (actor) {
      if (!store.hasDirectOrgOwnership(actor, dev.org_id) || !["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
        return { status: 403, error: "Forbidden to unbind this device." };
      }
    } else if (!dev.hardware_id || dev.hardware_id !== hardware_id) {
      return { status: 403, error: "Hardware verification required to unbind." };
    }
    const platformOrg = getPlatformOrg();
    dev.org_id = platformOrg.id;
    const {
      claimed_by_user_id: _cid,
      claimed_by_email: _cem,
      claimed_by_name: _cname,
      claimed_at: _cat,
      ...restTel
    } = dev.telemetry_json || {};
    dev.telemetry_json = { ...restTel, claim_status: "unclaimed" };
    store.markDirty("devices");
    store.markDirty("licenses");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor?.id, actorEmail: actor?.email, actorIp: ip, action: "device_unbind", targetRef: dev.device_uid, outcome: "success" });
    onDeviceEvent?.(dev.device_uid, { type: "device_unbound", device_uid: dev.device_uid, claimed: false });
    return { status: 200, data: { ok: true, claimed: false, device_uid: dev.device_uid } };
  }

  function verifyMobileDeviceSession(iam, { mobile_token, device_uid }) {
    const rawTok = String(mobile_token || "").trim();
    if (!rawTok) return { status: 400, error: "mobile_token is required." };
    let authRes;
    try {
      authRes = iam.authenticateAccessJwt(rawTok);
    } catch {
      return { status: 401, error: "Invalid or expired mobile access token." };
    }
    const { user } = authRes;
    const devUid = normalizeUid(device_uid);
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev || dev.telemetry_json?.claim_status === "unclaimed") {
      return { status: 404, error: "NVR is not bound on Vigil Portal yet." };
    }
    if (!userHasDevicePermission(user, dev, "can_live")) {
      return { status: 403, error: "Mobile account is not authorized to access this NVR." };
    }
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (lic && !isLicenseEffectiveActive(lic)) {
      const st = String(lic.status || "").toLowerCase() === "active" ? "expired" : lic.status;
      return { status: 403, error: `Device license is ${st}.` };
    }
    const nowMs = Date.now();
    const shareRec = store.assertRecordScope(dev, user)
      ? null
      : store.state.resource_shares.find((s) => s.device_id === dev.id && s.grantee_user_id === user.id && isShareActiveNow(s, nowMs));
    const roleMap = {
      super_admin: "Admin",
      partner_admin: "Admin",
      org_owner: "Admin",
      operator: "Operator",
      viewer: "Viewer",
    };
    const acl = shareRec
      ? buildEffectiveShareAcl(shareRec)
      : {
          allowed_channels: ["*"],
          can_live: userHasDevicePermission(user, dev, "can_live"),
          can_playback: userHasDevicePermission(user, dev, "can_playback"),
          can_ptz: ["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role),
          can_talk: ["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role),
          can_export: ["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role),
          can_unlock_door: ["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role),
          can_receive_alerts: true,
          expires_at: null,
          schedule: null,
          paused: false,
        };
    return {
      status: 200,
      data: {
        ok: true,
        user: { id: user.id, email: user.email, name: user.full_name, role: roleMap[user.role] || "Viewer" },
        acl,
      },
    };
  }

  function uploadBackupCompat({ device_uid, hardware_id, backup }) {
    const devUid = normalizeUid(device_uid);
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not found." };
    if (!dev.hardware_id || !hardware_id || dev.hardware_id !== hardware_id) {
      return { status: 403, error: "Hardware mismatch." };
    }
    const serialized = JSON.stringify(backup || {});
    if (Buffer.byteLength(serialized) > 2_000_000) {
      return { status: 413, error: "Backup payload exceeds 2MB cap." };
    }
    const rec = {
      id: store.state.backups.length + 1,
      org_id: dev.org_id,
      device_id: dev.id,
      payload_enc: store.vault.encryptSecret(serialized),
      size_bytes: Buffer.byteLength(serialized),
      created_at: new Date().toISOString(),
    };
    store.state.backups.push(rec);
    store.markDirty("backups");
    return { status: 200, data: { ok: true, backup_id: rec.id, size_bytes: rec.size_bytes } };
  }

  return {
    createPairingToken,
    registerDeviceManual,
    sanitizeDevice,
    listSites,
    createSite,
    assignDeviceSite,
    getDeviceDetails,
    getDeviceSettings,
    updateDeviceSettings,
    requestDevicePasswordResetOtp,
    verifyDevicePasswordResetOtp,
    dispatchDeviceCommand,
    listLinkedDevicesForUser,
    buildEffectiveShareAcl,
    isShareActiveNow,
    createResourceShare,
    updateResourceShare,
    createShareInvite,
    listShareInvites,
    listShareInboxForUser,
    respondShareInvite,
    revokeShareInvite,
    revokeResourceShare,
    userHasDevicePermission,
    activateNvrCompat,
    autoRegisterNvr,
    heartbeatNvrCompat,
    syncNvrLicense,
    uploadBackupCompat,
    formatMobileDevice,
    listMobileDevices,
    listPendingEmailMatchedDevices,
    claimOrPairDeviceForUser,
    createSiteHandover,
    listSiteHandovers,
    acceptSiteHandover,
    transferDeviceOwnership,
    createUnbindRequest,
    listUnbindRequests,
    resolveUnbindRequest,
    unbindDevice,
    verifyMobileDeviceSession,
  };
}
