import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { sha256Hex, timingSafeEqualStr } from "../../security/crypto-vault.js";
import { signRs256Jwt } from "../../security/jwt-authority.js";
import { isLicenseEffectiveActive } from "../licensing/licensing-service.js";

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

export function createDeviceFleetService({ store, licensing, secrets = null, onDeviceEvent = null }) {
  const normalizeUid = (raw) => String(raw || "").trim().toUpperCase();
  const getPlatformOrg = () => store.state.organizations.find((o) => o.org_type === "platform") || store.state.organizations[0];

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
      if (s.device_id !== dev.id || s.revoked_at || Date.parse(s.expires_at) <= nowMs) continue;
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
    const claimStatus = dev.telemetry_json?.claim_status || "claimed";
    const relayConnected = Boolean(opts?.relayConnected);
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    const cachedCams = Array.isArray(dev.telemetry_json?.cached_cameras) ? dev.telemetry_json.cached_cameras : null;
    const cameraCount = cachedCams ? cachedCams.length : Number(dev.telemetry_json?.total_cameras || 0);
    const onlineCameras = Number(
      dev.telemetry_json?.online_cameras ??
        (cachedCams ? cachedCams.filter((c) => c.online !== false).length : 0)
    );
    const connectedUsers = getDeviceConnectedUsers(dev);
    const claimerId = dev.telemetry_json?.claimed_by_user_id || "";
    const claimerEmail = String(dev.telemetry_json?.claimed_by_email || "").trim().toLowerCase();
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
      site_name: dev.telemetry_json?.site_name || "",
      category_label: CATEGORY_LABELS[dev.device_category] || dev.device_category || "Device",
      is_nvr: dev.device_category === "nvr",
      org_name: org?.name || "",
      camera_count: cameraCount,
      online_cameras: onlineCameras,
      connected_users: connectedUsers,
      owner_name: claimStatus === "unclaimed"
        ? ""
        : (claimerUser?.full_name || dev.telemetry_json?.claimed_by_name || primaryUser?.full_name || ""),
      owner_email: claimStatus === "unclaimed"
        ? ""
        : (claimerUser?.email || claimerEmail || primaryUser?.email || ""),
    };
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
      if (s.grantee_user_id !== user.id || s.revoked_at || Date.parse(s.expires_at) <= nowMs) continue;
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

  function createResourceShare(actor, {
    deviceId = "",
    granteeUserId = "",
    recipientEmail = "",
    recipient_email = "",
    allowedChannels,
    allowed_channels,
    canLive = true,
    canPlayback,
    can_playback,
    canPtz,
    can_ptz,
    canTalk = false,
    canExport,
    can_export,
    canUnlockDoor = false,
    validHours = 24,
  }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to share devices." };
    }
    const dev = deviceId
      ? store.state.devices.find((d) => d.id === deviceId && store.assertRecordScope(d, actor))
      : store.state.devices.find((d) => d.device_category === "nvr" && d.telemetry_json?.claim_status !== "unclaimed" && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    const cleanEmail = String(recipientEmail || recipient_email || "").trim().toLowerCase();
    const grantee = granteeUserId
      ? store.state.portal_users.find((u) => u.id === granteeUserId && (u.org_id === dev.org_id || actor.role === "super_admin"))
      : store.state.portal_users.find((u) => u.email === cleanEmail && u.status === "active");
    if (!grantee) return { status: 404, error: "Target portal user not found." };

    const effChannels = allowedChannels ?? allowed_channels ?? ["*"];
    const effPlayback = canPlayback ?? can_playback ?? false;
    const effPtz = canPtz ?? can_ptz ?? false;
    const effExport = canExport ?? can_export ?? false;
    const share = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      grantee_user_id: grantee.id,
      grantee_email: grantee.email,
      grantee_name: grantee.full_name,
      allowed_channels: Array.isArray(effChannels) ? effChannels : ["*"],
      can_live: Boolean(canLive),
      can_playback: Boolean(effPlayback),
      can_ptz: Boolean(effPtz),
      can_talk: Boolean(canTalk),
      can_export: Boolean(effExport),
      can_unlock_door: Boolean(canUnlockDoor),
      can_manage_config: false,
      expires_at: validHours === 0
        ? new Date(Date.now() + 3650 * 24 * 3600_000).toISOString()
        : new Date(Date.now() + Math.max(1, Number(validHours || 24)) * 3600_000).toISOString(),
      revoked_at: null,
      created_by: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.resource_shares.push(share);
    store.markDirty("resource_shares");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_create", targetRef: share.id, outcome: "success" });
    return { status: 201, data: { ok: true, share } };
  }

  function revokeResourceShare(actor, shareId, ip = "") {
    const share = store.state.resource_shares.find((s) => s.id === shareId && store.assertRecordScope(s, actor));
    if (!share) return { status: 404, error: "Share not found." };
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Forbidden." };
    }
    share.revoked_at = new Date().toISOString();
    store.markDirty("resource_shares");
    appendAuditEntry(store, { orgId: share.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "share_revoke", targetRef: share.id, outcome: "success" });
    return { status: 200, data: { ok: true } };
  }

  function userHasDevicePermission(user, device, permissionKey = "can_live") {
    if (!user || !device) return false;
    if (store.assertRecordScope(device, user)) {
      if (["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role)) return true;
      if (user.role === "viewer") return permissionKey === "can_live" || permissionKey === "can_playback";
    }
    const nowMs = Date.now();
    return store.state.resource_shares.some(
      (s) =>
        s.device_id === device.id &&
        s.grantee_user_id === user.id &&
        !s.revoked_at &&
        Date.parse(s.expires_at) > nowMs &&
        Boolean(s[permissionKey])
    );
  }

  // ==================== LEGACY NVR / VMS & HIKVISION AUTO-BIND COMPATIBILITY BRIDGE (/api/nvr/*) ====================

  function buildLicensePayloadFields(dev, lic, org) {
    const entitlements = lic?.entitlements_json || { vms_channels: 32 };
    const effStatus = lic ? (isLicenseEffectiveActive(lic) ? "active" : (String(lic.status || "").toLowerCase() === "active" ? "expired" : lic.status)) : "inactive";
    return {
      customer_id: 1,
      company_name: org?.name || "Vigil Organization",
      site_name: dev.telemetry_json?.site_name || org?.name || dev.device_uid,
      vpn_enabled: false,
      site_gateways: [],
      channel_limit: Number(entitlements.vms_channels ?? 32),
      plan_type: lic?.plan_code || "1y",
      is_lifetime: lic?.plan_code === "lifetime",
      license_status: effStatus,
      license_expires_at: lic?.expires_at ? String(lic.expires_at).replace("T", " ").slice(0, 19) : "",
      offline_grace_hours: 720,
      license_jwt: licensing.issueOnlineLicenseJwt(dev, org?.name || ""),
    };
  }

  function ensureOnlineLicenseForDevice(dev, issuedByUserId = null) {
    let lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (!lic) {
      lic = {
        id: crypto.randomUUID(),
        org_id: dev.org_id,
        device_id: dev.id,
        license_mode: "online_jwt",
        plan_code: "1y",
        entitlements_json: { vms_channels: 32, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 },
        hardware_id_lock: dev.hardware_id || "",
        status: "active",
        expires_at: new Date(Date.now() + 365 * 86400_000).toISOString(),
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
      return { status: 403, error: "Device UID hardware mismatch." };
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
      return { status: 403, error: "Hardware ID mismatch for registered Device UID." };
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
        telemetry_json: {
          claim_status: "unclaimed",
          claim_code_hash: vCode ? sha256Hex(vCode) : "",
          auto_registered: true,
          scheme: "https",
          site_name: String(body.site_name || `WeiLink NVR (${targetUid})`).slice(0, 120),
          tls_fingerprint: String(body.tls_fingerprint || "").slice(0, 128),
          ...(Array.isArray(body.lan_ips) ? { lan_ips: body.lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
          online_cameras: Number(body.online_cameras || 0),
          total_cameras: Number(body.total_cameras || 0),
          ...(compactCams ? { cached_cameras: compactCams } : {}),
        },
        created_at: new Date().toISOString(),
      };
      store.state.devices.push(dev);
      store.markDirty("devices");
    store.markDirty("licenses");
      appendAuditEntry(store, { orgId: dev.org_id, actorIp: ip, action: "nvr_auto_register", targetRef: dev.device_uid, outcome: "success" });
    } else {
      dev.hardware_id = dev.hardware_id || hwId;
      dev.online = true;
      dev.lan_ip = body.lan_ip || dev.lan_ip;
      dev.vpn_ip = body.vpn_ip !== undefined ? String(body.vpn_ip || "") : dev.vpn_ip;
      dev.web_port = Number(body.web_port || dev.web_port || 3443);
      if (body.nvr_version) dev.firmware_version = String(body.nvr_version);
      dev.last_heartbeat_at = new Date().toISOString();
      dev.telemetry_json = {
        ...(dev.telemetry_json || {}),
        scheme: "https",
        ...(vCode ? { claim_code_hash: sha256Hex(vCode) } : {}),
        ...(body.site_name ? { site_name: String(body.site_name).slice(0, 120) } : {}),
        ...(body.tls_fingerprint ? { tls_fingerprint: String(body.tls_fingerprint).slice(0, 128) } : {}),
        ...(Array.isArray(body.lan_ips) ? { lan_ips: body.lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
        online_cameras: Number(body.online_cameras ?? dev.telemetry_json?.online_cameras ?? 0),
        total_cameras: Number(body.total_cameras ?? dev.telemetry_json?.total_cameras ?? 0),
        ...(compactCams ? { cached_cameras: compactCams } : {}),
      };
      store.markDirty("devices");
    store.markDirty("licenses");
    }

    const isClaimed = dev.telemetry_json?.claim_status !== "unclaimed";
    const uplinkTicket = mintUplinkTicket(dev);
    if (!isClaimed) {
      return {
        status: 200,
        data: {
          ok: true,
          claimed: false,
          bound: false,
          claim_status: "unclaimed",
          device_uid: dev.device_uid,
          uplink_ticket: uplinkTicket,
          ws_path: "/ws/p2p",
        },
      };
    }

    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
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
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not registered." };
    if (dev.hardware_id && dev.hardware_id !== String(body.hardware_id || "").trim()) {
      return { status: 403, error: "Hardware ID mismatch." };
    }
    const vCode = String(body.verification_code || body.verify_code || "").trim();
    const compactCams = compactCamerasList(body.cameras);
    dev.online = true;
    dev.last_heartbeat_at = new Date().toISOString();
    dev.lan_ip = body.lan_ip || dev.lan_ip;
    dev.vpn_ip = body.vpn_ip || dev.vpn_ip;
    if (body.web_port) dev.web_port = Number(body.web_port);
    if (body.nvr_version) dev.firmware_version = String(body.nvr_version);
    dev.telemetry_json = {
      ...(dev.telemetry_json || {}),
      online_cameras: Number(body.online_cameras || 0),
      total_cameras: Number(body.total_cameras || 0),
      cpu_pct: Number(body.cpu_pct || 0),
      ram_pct: Number(body.ram_pct || 0),
      disk_used_pct: Number(body.disk_used_pct || 0),
      cpu_temp_c: body.cpu_temp_c ?? null,
      scheme: "https",
      ...(vCode ? { claim_code_hash: sha256Hex(vCode) } : {}),
      ...(body.site_name ? { site_name: String(body.site_name).slice(0, 120) } : {}),
      ...(body.tls_fingerprint ? { tls_fingerprint: String(body.tls_fingerprint).slice(0, 128) } : {}),
      ...(Array.isArray(body.lan_ips) ? { lan_ips: body.lan_ips.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 12) } : {}),
      ...(compactCams ? { cached_cameras: compactCams } : {}),
    };
    const isClaimed = dev.telemetry_json?.claim_status !== "unclaimed";
    const lic = isClaimed ? store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") : null;
    const pendingCmds = store.state.device_commands.filter((c) => c.device_id === dev.id && c.status === "pending");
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
        uplink_ticket: mintUplinkTicket(dev),
        ...(isClaimed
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
      plan_type: lic?.plan_code || "1y",
      is_lifetime: lic?.plan_code === "lifetime",
      license_expires_at: lic?.expires_at ? String(lic.expires_at).replace("T", " ").slice(0, 19) : "",
      channel_limit: Number(lic?.entitlements_json?.vms_channels || 32),
      ...(shareRec
        ? {
            shared: true,
            share_acl: {
              allowed_channels: shareRec.allowed_channels || ["*"],
              can_playback: Boolean(shareRec.can_playback),
              can_ptz: Boolean(shareRec.can_ptz),
              can_export: Boolean(shareRec.can_export),
            },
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
      if (s.grantee_user_id !== actor.id || s.revoked_at || Date.parse(s.expires_at) <= nowMs) continue;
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
        { device_uid: bmUid, site_name: siteName || `WeiLink NVR (${lanIp || vpnIp})`, lan_ip: lanIp, vpn_ip: vpnIp, web_port: webPort, standalone: true },
        ...prof.saved_nvrs.filter((x) => normalizeUid(x.device_uid) !== bmUid),
      ];
      iam.updateMobileProfile(actor, { saved_nvrs: nextSaved });
      return { status: 200, data: { ok: true, standalone: true, device: { ...nextSaved[0], effective_status: "active", license_status: "active", cached_cameras: [] } } };
    }

    return { status: 404, error: `NVR '${devUid || "unknown"}' is offline or has not enabled Vigil Cloud Access yet.` };
  }

  function unbindDevice({ device_uid, hardware_id = "" }, actor = null, ip = "") {
    const devUid = normalizeUid(device_uid);
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not found." };
    if (actor) {
      if (!store.assertRecordScope(dev, actor) || !["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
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
      : store.state.resource_shares.find((s) => s.device_id === dev.id && s.grantee_user_id === user.id && !s.revoked_at && Date.parse(s.expires_at) > nowMs);
    const roleMap = {
      super_admin: "Admin",
      partner_admin: "Admin",
      org_owner: "Admin",
      operator: "Operator",
      viewer: "Viewer",
    };
    const acl = shareRec
      ? {
          allowed_channels: shareRec.allowed_channels || ["*"],
          can_playback: Boolean(shareRec.can_playback),
          can_ptz: Boolean(shareRec.can_ptz),
          can_export: Boolean(shareRec.can_export),
        }
      : {
          allowed_channels: ["*"],
          can_playback: userHasDevicePermission(user, dev, "can_playback"),
          can_ptz: ["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role),
          can_export: ["super_admin", "partner_admin", "org_owner", "operator"].includes(user.role),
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
    listLinkedDevicesForUser,
    createResourceShare,
    revokeResourceShare,
    userHasDevicePermission,
    activateNvrCompat,
    autoRegisterNvr,
    heartbeatNvrCompat,
    uploadBackupCompat,
    formatMobileDevice,
    listMobileDevices,
    claimOrPairDeviceForUser,
    unbindDevice,
    verifyMobileDeviceSession,
  };
}
