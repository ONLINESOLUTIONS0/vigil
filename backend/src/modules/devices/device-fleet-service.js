import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { sha256Hex } from "../../security/crypto-vault.js";

const VALID_CATEGORIES = new Set([
  "nvr",
  "camera",
  "access_controller",
  "vdp_door_station",
  "vdp_indoor_monitor",
  "attendance_terminal",
]);

export function createDeviceFleetService({ store, licensing }) {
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
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "device_register", targetRef: cleanUid, outcome: "success" });
    return { status: 201, data: { ok: true, device: sanitizeDevice(dev) } };
  }

  function sanitizeDevice(dev) {
    if (!dev) return null;
    const { isup_key_hash: _ik, stream_enc_hash: _sh, ...safe } = dev;
    return { ...safe, has_isup_key: Boolean(_ik), has_stream_encryption: Boolean(_sh) };
  }

  function createResourceShare(actor, {
    deviceId,
    granteeUserId,
    allowedChannels = ["*"],
    canLive = true,
    canPlayback = false,
    canPtz = false,
    canTalk = false,
    canUnlockDoor = false,
    validHours = 24,
  }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to share devices." };
    }
    const dev = store.state.devices.find((d) => d.id === deviceId && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    const grantee = store.state.portal_users.find((u) => u.id === granteeUserId && u.org_id === dev.org_id);
    if (!grantee) return { status: 404, error: "Target user not found in the same organization." };

    const share = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      grantee_user_id: grantee.id,
      allowed_channels: Array.isArray(allowedChannels) ? allowedChannels : ["*"],
      can_live: Boolean(canLive),
      can_playback: Boolean(canPlayback),
      can_ptz: Boolean(canPtz),
      can_talk: Boolean(canTalk),
      can_unlock_door: Boolean(canUnlockDoor),
      can_manage_config: false,
      expires_at: new Date(Date.now() + Math.max(1, Number(validHours || 24)) * 3600_000).toISOString(),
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

  // ==================== LEGACY NVR / VMS COMPATIBILITY BRIDGE (/api/nvr/*) ====================

  function activateNvrCompat({ pairing_code, claim_token, hardware_id, lan_ip, vpn_ip, web_port }, ip = "") {
    const code = String(pairing_code || "").trim().toUpperCase();
    const token = String(claim_token || "").trim();
    const pRec = store.state.pairing_tokens.find((t) => t.pairing_code === code && !t.used_at);
    if (!pRec || Date.now() > Date.parse(pRec.expires_at)) {
      return { status: 401, error: "Invalid, expired, or already-used pairing code." };
    }
    if (token && sha256Hex(token) !== pRec.claim_token_hash) {
      return { status: 401, error: "Claim token mismatch." };
    }

    pRec.used_at = new Date().toISOString();
    const devUid = `VGL-NVR-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
    const dev = {
      id: crypto.randomUUID(),
      org_id: pRec.org_id,
      site_id: pRec.site_id,
      parent_device_id: null,
      device_uid: devUid,
      hardware_id: String(hardware_id || ""),
      device_category: pRec.category || "nvr",
      protocol: "isup5",
      firmware_version: "5.0.2",
      uplink_mode: "p2p",
      stream_enc_hash: "",
      isup_key_hash: "",
      online: true,
      lan_ip: String(lan_ip || ""),
      vpn_ip: String(vpn_ip || ""),
      web_port: Number(web_port || 3443),
      last_heartbeat_at: new Date().toISOString(),
      telemetry_json: {},
      created_at: new Date().toISOString(),
    };
    const lic = {
      id: crypto.randomUUID(),
      org_id: pRec.org_id,
      device_id: dev.id,
      license_mode: "online_jwt",
      plan_code: "1y",
      entitlements_json: { vms_channels: 32, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 },
      hardware_id_lock: dev.hardware_id,
      status: "active",
      expires_at: new Date(Date.now() + 365 * 86400_000).toISOString(),
      issued_by: pRec.created_by,
      created_at: new Date().toISOString(),
    };
    store.state.devices.push(dev);
    store.state.licenses.push(lic);
    store.markDirty("devices");

    const org = store.state.organizations.find((o) => o.id === pRec.org_id);
    const licenseJwt = licensing.issueOnlineLicenseJwt(dev, org?.name || "");
    appendAuditEntry(store, { orgId: pRec.org_id, actorIp: ip, action: "nvr_activate", targetRef: devUid, outcome: "success" });
    return {
      status: 200,
      data: {
        ok: true,
        device_uid: devUid,
        customer_id: 1,
        company_name: org?.name || "Vigil Organization",
        site_name: org?.name || devUid,
        vpn_enabled: false,
        site_gateways: [],
        channel_limit: 32,
        plan_type: "1y",
        is_lifetime: false,
        license_status: "active",
        license_expires_at: lic.expires_at.replace("T", " ").slice(0, 19),
        offline_grace_hours: 720,
        license_jwt: licenseJwt,
      },
    };
  }

  function heartbeatNvrCompat(body) {
    const devUid = String(body.device_uid || "").trim().toUpperCase();
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not registered." };
    if (dev.hardware_id && body.hardware_id && dev.hardware_id !== body.hardware_id) {
      return { status: 403, error: "Hardware ID mismatch." };
    }
    dev.online = true;
    dev.last_heartbeat_at = new Date().toISOString();
    dev.lan_ip = body.lan_ip || dev.lan_ip;
    dev.vpn_ip = body.vpn_ip || dev.vpn_ip;
    dev.telemetry_json = {
      online_cameras: Number(body.online_cameras || 0),
      total_cameras: Number(body.total_cameras || 0),
      cpu_pct: Number(body.cpu_pct || 0),
      ram_pct: Number(body.ram_pct || 0),
      disk_used_pct: Number(body.disk_used_pct || 0),
      cpu_temp_c: body.cpu_temp_c ?? null,
    };
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const pendingCmds = store.state.device_commands.filter((c) => c.device_id === dev.id && c.status === "pending");
    for (const c of pendingCmds) c.status = "dispatched";
    store.markDirty("devices");
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    return {
      status: 200,
      data: {
        ok: true,
        license_status: lic?.status || "active",
        plan_type: lic?.plan_code || "1y",
        is_lifetime: lic?.plan_code === "lifetime",
        channel_limit: Number(lic?.entitlements_json?.vms_channels || 32),
        license_expires_at: lic?.expires_at ? lic.expires_at.replace("T", " ").slice(0, 19) : "",
        offline_grace_hours: 720,
        license_jwt: licensing.issueOnlineLicenseJwt(dev, org?.name || ""),
        commands: pendingCmds.map((c) => ({ id: c.id, command_type: c.command_type, payload: c.payload_json })),
      },
    };
  }

  function uploadBackupCompat({ device_uid, hardware_id, backup }) {
    const devUid = String(device_uid || "").trim().toUpperCase();
    const dev = store.state.devices.find((d) => d.device_uid === devUid);
    if (!dev) return { status: 404, error: "Device not found." };
    if (dev.hardware_id && hardware_id && dev.hardware_id !== hardware_id) {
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
    createResourceShare,
    revokeResourceShare,
    userHasDevicePermission,
    activateNvrCompat,
    heartbeatNvrCompat,
    uploadBackupCompat,
  };
}
