import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { signEd25519Data, signRs256Jwt, verifyRs256Jwt } from "../../security/jwt-authority.js";

const LIFETIME_EXP = "2099-12-31 23:59:59";
const PLAN_DEFAULT_DAYS = {
  trial: 7,
  "1m": 30,
  "3m": 90,
  "6m": 180,
  "1y": 365,
};
const ALLOWED_LICENSE_STATUSES = new Set(["active", "suspended", "revoked", "expired"]);
const DEFAULT_ENTITLEMENTS = { vms_channels: 32, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2, cloud_relay_gb: 25 };

function normalizeVmsChannels(raw, fallback = 32) {
  const parsed = Math.round(Number(raw));
  return Number.isFinite(parsed) && parsed >= 1 ? Math.min(256, parsed) : fallback;
}

export function isLicenseEffectiveActive(lic) {
  if (!lic) return false;
  if (String(lic.status || "").toLowerCase() !== "active") return false;
  const exp = String(lic.expires_at || "").trim();
  if (!exp || exp.startsWith("2099")) return true;
  const ts = Date.parse(exp.includes("T") ? exp : `${exp.replace(" ", "T")}Z`);
  return !Number.isFinite(ts) || Date.now() <= ts;
}

export function createLicensingService({ store, secrets }) {
  function issueOnlineLicenseJwt(device, orgName = "") {
    const lic = store.state.licenses.find((l) => l.device_id === device.id && l.license_mode === "online_jwt") || {
      plan_code: "trial",
      entitlements_json: { vms_channels: 0, acs_doors: 0, vdp_stations: 0, attendance_terminals: 0, cloud_relay_gb: 0 },
      status: "inactive",
      expires_at: new Date().toISOString(),
    };
    const isLifetime = lic.plan_code === "lifetime" || Boolean(lic.expires_at && String(lic.expires_at).startsWith("2099"));
    const effStatus = String(lic.status || "").toLowerCase() === "active" && !isLicenseEffectiveActive(lic)
      ? "expired"
      : String(lic.status || "inactive").toLowerCase();
    const expDateStr = isLifetime
      ? LIFETIME_EXP
      : new Date(lic.expires_at || Date.now()).toISOString().replace("T", " ").slice(0, 19);
    const graceHours = 720;
    const graceExpSec = Math.floor(Date.now() / 1000) + graceHours * 3600;
    const licExpSec = isLifetime ? graceExpSec : Math.min(graceExpSec, Math.floor(Date.parse(lic.expires_at || Date.now()) / 1000));

    const entitlements = lic.entitlements_json || {};
    return signRs256Jwt(
      {
        iss: "vigil-portal",
        typ: "online_license",
        mode: "online",
        sub: device.device_uid,
        device_uid: device.device_uid,
        org_id: device.org_id,
        company_name: orgName,
        site_name: device.telemetry_json?.site_name || device.site_name || device.device_uid,
        vpn_enabled: device.uplink_mode === "p2p" || device.uplink_mode === "isup5",
        allowed_subnets: Array.isArray(device.allowed_subnets) ? device.allowed_subnets : [],
        hardware_id: device.hardware_id || "",
        channel_limit: Number(entitlements.vms_channels ?? 32),
        entitlements,
        plan_type: lic.plan_code,
        is_lifetime: isLifetime,
        ...(lic.trial_override ? { trial_override: true } : {}),
        license_status: effStatus,
        license_expires_at: expDateStr,
        offline_grace_hours: graceHours,
        exp: Math.max(Math.floor(Date.now() / 1000) + 300, licExpSec),
      },
      secrets.license.privateKeyPem
    );
  }

  function grantOrUpdateLicense(actor, {
    orgId,
    deviceId,
    planCode = "1y",
    durationDays = null,
    entitlements = {},
    status = "active",
  }, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin/Partner role required to issue licenses." };
    }
    const cleanStatus = String(status || "active").trim().toLowerCase();
    if (!ALLOWED_LICENSE_STATUSES.has(cleanStatus)) {
      return { status: 400, error: "Invalid license status." };
    }
    const dev = store.state.devices.find((d) => d.id === deviceId && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };

    const cleanPlan = String(planCode || "1y").trim().toLowerCase();
    const parsedDays = Number(durationDays);
    const resolvedDays = Number.isFinite(parsedDays) && parsedDays > 0
      ? Math.min(3650, Math.round(parsedDays))
      : (PLAN_DEFAULT_DAYS[cleanPlan] || 30);
    const isLife = cleanPlan === "lifetime";
    const expiresAt = isLife
      ? "2099-12-31T23:59:59Z"
      : new Date(Date.now() + Math.max(1, resolvedDays) * 86400_000).toISOString();

    let lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const baseEnt = { ...DEFAULT_ENTITLEMENTS, ...(lic?.entitlements_json || {}) };
    const nextEnt = { ...baseEnt, ...(entitlements || {}) };
    nextEnt.vms_channels = normalizeVmsChannels(nextEnt.vms_channels, Number(baseEnt.vms_channels || 32));
    const nowIso = new Date().toISOString();

    if (!lic) {
      lic = {
        id: crypto.randomUUID(),
        org_id: orgId || dev.org_id,
        device_id: dev.id,
        license_mode: "online_jwt",
        plan_code: cleanPlan,
        entitlements_json: nextEnt,
        hardware_id_lock: dev.hardware_id || "",
        status: cleanStatus,
        expires_at: expiresAt,
        ...(cleanPlan === "trial" ? { trial_override: true } : {}),
        issued_by: actor.id,
        created_at: nowIso,
        updated_at: nowIso,
        updated_by: actor.id,
      };
      store.state.licenses.push(lic);
    } else {
      lic.plan_code = cleanPlan;
      lic.entitlements_json = nextEnt;
      lic.status = cleanStatus;
      lic.expires_at = expiresAt;
      lic.trial_override = cleanPlan === "trial";
      lic.hardware_id_lock = dev.hardware_id || lic.hardware_id_lock;
      lic.updated_at = nowIso;
      lic.updated_by = actor.id;
    }
    store.markDirty("licenses");
    appendAuditEntry(store, {
      orgId: dev.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "license_issue",
      targetRef: dev.device_uid,
      outcome: "success",
      details: { planCode: cleanPlan, durationDays: isLife ? null : resolvedDays, status: cleanStatus, entitlements: nextEnt },
    });
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    const jwt = issueOnlineLicenseJwt(dev, org?.name || "");
    return { status: 200, data: { ok: true, license: lic, license_jwt: jwt } };
  }

  function issueOfflineKey(actor, {
    orgId,
    deviceUid = "",
    hardwareId,
    planCode = "1y",
    durationDays = null,
    entitlements = {},
    prefix = "VGL1",
  }, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin/Partner role required to generate offline keys." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant offline license key issuance denied." };
    }
    const cleanUid = String(deviceUid || "").trim().toUpperCase();
    if (cleanUid) {
      const targetDev = store.state.devices.find((d) => d.device_uid === cleanUid);
      if (targetDev && !store.assertRecordScope(targetDev, actor)) {
        return { status: 403, error: "Target device is outside your authorized scope." };
      }
    }
    const cleanHw = String(hardwareId || "").trim();
    if (cleanHw.length < 16) {
      return { status: 400, error: "Valid hardware_id (>=16 hex chars) is mandatory for offline key locking." };
    }
    const jti = crypto.randomUUID();
    const cleanPlan = String(planCode || "1y").trim().toLowerCase();
    const parsedDays = Number(durationDays);
    const resolvedDays = Number.isFinite(parsedDays) && parsedDays > 0
      ? Math.min(3650, Math.round(parsedDays))
      : (PLAN_DEFAULT_DAYS[cleanPlan] || 365);
    const isLife = cleanPlan === "lifetime";
    const expStr = isLife
      ? LIFETIME_EXP
      : new Date(Date.now() + Math.max(1, resolvedDays) * 86400_000).toISOString().replace("T", " ").slice(0, 19);

    const nextEnt = {
      ...DEFAULT_ENTITLEMENTS,
      ...(entitlements || {}),
      vms_channels: normalizeVmsChannels(entitlements?.vms_channels, 32),
    };

    const token = signRs256Jwt(
      {
        iss: "vigil-portal",
        typ: "offline_license",
        jti,
        hardware_id: cleanHw,
        device_uid: deviceUid,
        plan_type: cleanPlan,
        is_lifetime: isLife,
        channel_limit: Number(nextEnt.vms_channels || 32),
        entitlements: nextEnt,
        license_expires_at: expStr,
      },
      secrets.license.privateKeyPem
    );
    const formattedKey = `${prefix}.${token}`;
    const keyRec = {
      id: crypto.randomUUID(),
      jti,
      org_id: targetOrg,
      device_uid: cleanUid,
      hardware_id: cleanHw,
      plan_code: cleanPlan,
      entitlements_json: nextEnt,
      expires_at: expStr,
      status: "active",
      key_preview: `${formattedKey.slice(0, 24)}...${formattedKey.slice(-10)}`,
      issued_by: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.offline_keys.push(keyRec);
    store.markDirty("offline_keys");
    appendAuditEntry(store, { orgId: keyRec.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "offline_key_issue", targetRef: jti, outcome: "success" });
    return { status: 201, data: { ok: true, key: keyRec, offlineKey: formattedKey } };
  }

  function verifyLicenseToken(token) {
    const clean = String(token || "").trim().replace(/^(?:VGL1|ABSNVR1)\./i, "");
    return verifyRs256Jwt(clean, secrets.license.publicKeyPem);
  }

  function publishOtaRelease(actor, { component = "nvr", version, commit, sha256, downloadUrl, notes = "" }, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only platform super_admin can publish signed OTA releases." };
    }
    if (!version || !sha256 || !downloadUrl || !/^https:\/\//i.test(downloadUrl)) {
      return { status: 400, error: "version, sha256, and HTTPS downloadUrl are required." };
    }
    const manifestCanonical = JSON.stringify({ component, version, commit: commit || "", sha256, downloadUrl });
    const edSignature = signEd25519Data(manifestCanonical, secrets.ota.privateKeyPem);
    const release = {
      id: crypto.randomUUID(),
      component,
      version,
      commit: commit || "",
      sha256,
      download_url: downloadUrl,
      signature: edSignature,
      notes,
      published_by: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.ota_releases.unshift(release);
    store.markDirty("ota_releases");
    appendAuditEntry(store, { actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "ota_publish", targetRef: `${component}:${version}`, outcome: "success" });
    return { status: 201, data: { ok: true, release, otaPublicKeyPem: secrets.ota.publicKeyPem } };
  }

  return {
    issueOnlineLicenseJwt,
    grantOrUpdateLicense,
    issueOfflineKey,
    verifyLicenseToken,
    publishOtaRelease,
  };
}
