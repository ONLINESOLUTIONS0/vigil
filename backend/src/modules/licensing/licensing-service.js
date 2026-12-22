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
const DEFAULT_ENTITLEMENTS = { vms_channels: 32, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2, ai_channels: 0, cloud_relay_gb: 25 };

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

export function computeEffectiveLicenseStatus(lic, nowMs = Date.now()) {
  if (!lic) return "unlicensed";
  const st = String(lic.status || "active").toLowerCase();
  if (st !== "active") return st;
  const isLifetime = lic.plan_code === "lifetime" || Boolean(lic.expires_at && String(lic.expires_at).startsWith("2099"));
  if (!isLifetime && lic.expires_at) {
    const expMs = Date.parse(lic.expires_at);
    if (Number.isFinite(expMs) && expMs <= nowMs) {
      return "expired";
    }
  }
  return "active";
}

export function resolveDeploymentMeta(lic, device = null, fallbackMode = "commercial_vms") {
  const rawMode = String(
    lic?.deployment_mode ||
    lic?.entitlements_json?.deployment_mode ||
    device?.telemetry_json?.deployment_mode ||
    fallbackMode ||
    "commercial_vms"
  ).trim().toLowerCase();
  const deploymentMode = rawMode === "non_commercial_hardware" ? "non_commercial_hardware" : "commercial_vms";
  const rawBinding = String(
    lic?.hardware_binding ||
    lic?.entitlements_json?.hardware_binding ||
    (deploymentMode === "non_commercial_hardware" ? "hardware_locked" : "portable")
  ).trim().toLowerCase();
  const hardwareBinding = rawBinding === "hardware_locked" ? "hardware_locked" : "portable";
  const portable = deploymentMode === "commercial_vms" && hardwareBinding === "portable";
  const nonCommercial = deploymentMode === "non_commercial_hardware";
  return { deploymentMode, hardwareBinding, portable, nonCommercial };
}

function resolveOfflineGraceHours(planCode, lic = null) {
  const explicit = Number(lic?.offline_grace_hours);
  if (Number.isFinite(explicit) && explicit >= 1 && explicit <= 8760) return Math.round(explicit);
  const p = String(planCode || "").trim().toLowerCase();
  if (p === "trial") return 24;
  if (p === "1m") return 168;
  return 720;
}

export function createLicensingService({ store, secrets }) {
  function issueOnlineLicenseJwt(device, orgName = "") {
    const lic = store.state.licenses.find((l) => l.device_id === device.id && l.license_mode === "online_jwt") || {
      plan_code: device.telemetry_json?.deployment_mode === "non_commercial_hardware" ? "lifetime" : "trial",
      deployment_mode: device.telemetry_json?.deployment_mode || "commercial_vms",
      hardware_binding: device.telemetry_json?.deployment_mode === "non_commercial_hardware" ? "hardware_locked" : "portable",
      entitlements_json: device.telemetry_json?.deployment_mode === "non_commercial_hardware"
        ? { vms_channels: Number(device.telemetry_json?.hardware_channels || 8), acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 }
        : { vms_channels: 0, acs_doors: 0, vdp_stations: 0, attendance_terminals: 0, cloud_relay_gb: 0 },
      status: device.telemetry_json?.deployment_mode === "non_commercial_hardware" ? "active" : "inactive",
      expires_at: device.telemetry_json?.deployment_mode === "non_commercial_hardware" ? "2099-12-31T23:59:59Z" : new Date().toISOString(),
    };
    const meta = resolveDeploymentMeta(lic, device);
    const isLifetime = meta.nonCommercial || lic.plan_code === "lifetime" || Boolean(lic.expires_at && String(lic.expires_at).startsWith("2099"));
    const effStatus = String(lic.status || "").toLowerCase() === "active" && !isLifetime && !isLicenseEffectiveActive(lic)
      ? "expired"
      : String(lic.status || "inactive").toLowerCase();
    const expDateStr = isLifetime
      ? LIFETIME_EXP
      : new Date(lic.expires_at || Date.now()).toISOString().replace("T", " ").slice(0, 19);
    const effPlanCode = meta.nonCommercial ? "lifetime" : lic.plan_code;
    const graceHours = resolveOfflineGraceHours(effPlanCode, lic);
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
        deployment_mode: meta.deploymentMode,
        hardware_binding: meta.hardwareBinding,
        portable: meta.portable,
        non_commercial: meta.nonCommercial,
        channel_limit: Number(entitlements.vms_channels ?? 32),
        entitlements,
        plan_type: meta.nonCommercial ? "lifetime" : lic.plan_code,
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

  function resolveExpiryIso({ planCode, durationDays, expiresAt = "", existingLic = null, extendFromExisting = false }) {
    if (planCode === "lifetime") return "2099-12-31T23:59:59Z";
    if (expiresAt) {
      const clean = String(expiresAt).trim();
      const parsed = Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(clean) ? `${clean}T23:59:59Z` : clean);
      if (!Number.isFinite(parsed)) {
        throw new Error("Invalid expiresAt date format.");
      }
      return new Date(parsed).toISOString();
    }
    const days = Math.max(1, Number(durationDays || 30));
    const nowMs = Date.now();
    let baseMs = nowMs;
    if (extendFromExisting && existingLic && computeEffectiveLicenseStatus(existingLic, nowMs) === "active" && existingLic.expires_at) {
      const prevExpMs = Date.parse(existingLic.expires_at);
      if (Number.isFinite(prevExpMs) && prevExpMs > nowMs && !String(existingLic.expires_at).startsWith("2099")) {
        baseMs = prevExpMs;
      }
    }
    return new Date(baseMs + days * 86400_000).toISOString();
  }

  function grantOrUpdateLicense(actor, {
    orgId,
    deviceId = "",
    deviceUid = "",
    hardwareId = "",
    planCode = "1y",
    durationDays = null,
    expiresAt = "",
    extendFromExisting = false,
    deploymentMode = "",
    hardwareBinding = "",
    entitlements = {},
    status = "active",
    force = false,
  }, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin/Partner role required to issue licenses." };
    }
    const cleanStatus = String(status || "active").trim().toLowerCase();
    if (!ALLOWED_LICENSE_STATUSES.has(cleanStatus)) {
      return { status: 400, error: "Invalid license status." };
    }
    const normUid = String(deviceUid || "").trim().toUpperCase();
    const dev = store.state.devices.find(
      (d) => ((deviceId && d.id === deviceId) || (normUid && d.device_uid === normUid)) && store.assertRecordScope(d, actor)
    );
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    if (!dev.hardware_id && hardwareId && String(hardwareId).trim().length >= 16) {
      dev.hardware_id = String(hardwareId).trim();
    }

    let lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const meta = resolveDeploymentMeta(
      { deployment_mode: deploymentMode || lic?.deployment_mode, hardware_binding: hardwareBinding || lic?.hardware_binding },
      dev,
      "commercial_vms"
    );
    if (meta.nonCommercial && !dev.hardware_id && String(hardwareId || "").trim().length < 16) {
      return { status: 400, error: "Valid hardware_id (>=16 hex chars) is required for Non-Commercial Hardware NVR." };
    }
    const cleanPlan = meta.nonCommercial ? "lifetime" : String(planCode || "1y").trim().toLowerCase();
    const parsedDays = Number(durationDays);
    const resolvedDays = Number.isFinite(parsedDays) && parsedDays > 0
      ? Math.min(3650, Math.round(parsedDays))
      : (PLAN_DEFAULT_DAYS[cleanPlan] || 30);
    const isLife = cleanPlan === "lifetime";

    let resolvedExpiresAt;
    try {
      resolvedExpiresAt = resolveExpiryIso({ planCode: cleanPlan, durationDays: resolvedDays, expiresAt, existingLic: lic, extendFromExisting });
    } catch (err) {
      return { status: 400, error: err.message };
    }

    const baseEnt = { ...DEFAULT_ENTITLEMENTS, ...(lic?.entitlements_json || {}) };
    const nextEnt = {
      ...baseEnt,
      ...(entitlements || {}),
      deployment_mode: meta.deploymentMode,
      hardware_binding: meta.hardwareBinding,
      non_commercial: meta.nonCommercial,
    };
    nextEnt.vms_channels = normalizeVmsChannels(nextEnt.vms_channels, Number(baseEnt.vms_channels || 32));
    const activeOnlineCams = Number(dev.telemetry_json?.online_cameras || 0);
    if (!force && activeOnlineCams > 0 && nextEnt.vms_channels < activeOnlineCams) {
      return { status: 400, error: `Cannot reduce license to ${nextEnt.vms_channels} CH below ${activeOnlineCams} active online cameras.` };
    }
    const nowIso = new Date().toISOString();

    dev.telemetry_json = {
      ...(dev.telemetry_json || {}),
      deployment_mode: meta.deploymentMode,
      non_commercial: meta.nonCommercial,
    };
    store.markDirty("devices");

    if (!lic) {
      lic = {
        id: crypto.randomUUID(),
        org_id: orgId || dev.org_id,
        device_id: dev.id,
        license_mode: "online_jwt",
        plan_code: cleanPlan,
        deployment_mode: meta.deploymentMode,
        hardware_binding: meta.hardwareBinding,
        entitlements_json: nextEnt,
        hardware_id_lock: meta.portable ? "" : (dev.hardware_id || ""),
        status: cleanStatus,
        expires_at: resolvedExpiresAt,
        ...(cleanPlan === "trial" ? { trial_override: true } : {}),
        issued_by: actor.id,
        created_at: nowIso,
        updated_at: nowIso,
        updated_by: actor.id,
      };
      store.state.licenses.push(lic);
    } else {
      lic.plan_code = cleanPlan;
      lic.deployment_mode = meta.deploymentMode;
      lic.hardware_binding = meta.hardwareBinding;
      lic.entitlements_json = nextEnt;
      lic.status = cleanStatus;
      lic.expires_at = resolvedExpiresAt;
      lic.trial_override = cleanPlan === "trial";
      lic.hardware_id_lock = meta.portable ? "" : (dev.hardware_id || lic.hardware_id_lock);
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
      details: { planCode: cleanPlan, deploymentMode: meta.deploymentMode, hardwareBinding: meta.hardwareBinding, durationDays: isLife ? null : resolvedDays, status: cleanStatus, expiresAt: resolvedExpiresAt, entitlements: nextEnt },
    });
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    const jwt = issueOnlineLicenseJwt(dev, org?.name || "");
    return { status: 200, data: { ok: true, license: lic, license_jwt: jwt } };
  }

  function grantLicenseFromPaidOrder({
    device,
    planCode = "1y",
    durationDays = 365,
    isLifetime = false,
    deploymentMode = "",
    hardwareBinding = "",
    entitlements = { vms_channels: 32, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 },
    extendFromExisting = true,
    orderNumber = "",
    customerEmail = "",
    ip = "",
  }) {
    let lic = store.state.licenses.find((l) => l.device_id === device.id && l.license_mode === "online_jwt");
    // Preserve existing deployment_mode/hardware_binding on upgrades/renewals unless explicitly changed
    const meta = resolveDeploymentMeta(
      {
        deployment_mode: deploymentMode || lic?.deployment_mode || device.telemetry_json?.deployment_mode || "commercial_vms",
        hardware_binding: hardwareBinding || lic?.hardware_binding || "",
      },
      device,
      "commercial_vms"
    );
    const prevIsLifetime = Boolean(
      lic &&
      String(lic.status || "").toLowerCase() === "active" &&
      (lic.plan_code === "lifetime" || String(lic.expires_at || "").startsWith("2099"))
    );
    // Security invariant: never let a timed order downgrade an active lifetime license
    const effectivePlan = (prevIsLifetime || isLifetime || planCode === "lifetime" || meta.nonCommercial)
      ? "lifetime"
      : String(planCode || "1y");
    const prevChannels = Number(lic?.entitlements_json?.vms_channels || 0);
    const reqChannels = Number(entitlements?.vms_channels || 0);
    const mergedEnt = {
      ...(lic?.entitlements_json || {}),
      ...(entitlements || {}),
      vms_channels: prevIsLifetime ? Math.max(prevChannels, reqChannels || prevChannels || 32) : (reqChannels || prevChannels || 32),
      deployment_mode: meta.deploymentMode,
      hardware_binding: meta.hardwareBinding,
      non_commercial: meta.nonCommercial,
    };
    const resolvedExpiresAt = prevIsLifetime
      ? "2099-12-31T23:59:59Z"
      : resolveExpiryIso({
          planCode: effectivePlan,
          durationDays,
          existingLic: lic,
          extendFromExisting,
        });
    const nowIso = new Date().toISOString();
    const graceHours = resolveOfflineGraceHours(effectivePlan, lic);

    if (!lic) {
      lic = {
        id: crypto.randomUUID(),
        org_id: device.org_id,
        device_id: device.id,
        license_mode: "online_jwt",
        plan_code: effectivePlan,
        deployment_mode: meta.deploymentMode,
        hardware_binding: meta.hardwareBinding,
        entitlements_json: mergedEnt,
        hardware_id_lock: meta.portable ? "" : (device.hardware_id || ""),
        status: "active",
        offline_grace_hours: graceHours,
        expires_at: resolvedExpiresAt,
        issued_by: null,
        created_at: nowIso,
        updated_at: nowIso,
      };
      store.state.licenses.push(lic);
    } else {
      lic.plan_code = effectivePlan;
      lic.deployment_mode = meta.deploymentMode;
      lic.hardware_binding = meta.hardwareBinding;
      lic.entitlements_json = mergedEnt;
      lic.status = "active";
      lic.offline_grace_hours = graceHours;
      lic.expires_at = resolvedExpiresAt;
      lic.hardware_id_lock = meta.portable ? "" : (device.hardware_id || lic.hardware_id_lock);
      lic.updated_at = nowIso;
    }
    device.telemetry_json = {
      ...(device.telemetry_json || {}),
      deployment_mode: meta.deploymentMode,
      non_commercial: meta.nonCommercial,
    };
    store.markDirty("devices");
    store.markDirty("licenses");
    appendAuditEntry(store, {
      orgId: device.org_id,
      actorEmail: customerEmail || "self-service-checkout",
      actorIp: ip,
      action: "self_service_license_activate",
      targetRef: device.device_uid,
      outcome: "success",
      details: { orderNumber, planCode: effectivePlan, deploymentMode: meta.deploymentMode, preservedLifetime: prevIsLifetime, expiresAt: resolvedExpiresAt, entitlements: mergedEnt },
    });
    const org = store.state.organizations.find((o) => o.id === device.org_id);
    const jwt = issueOnlineLicenseJwt(device, org?.name || "");
    return { license: lic, license_jwt: jwt };
  }

  function issueOfflineKey(actor, {
    orgId,
    deviceUid = "",
    hardwareId = "",
    planCode = "1y",
    durationDays = null,
    expiresAt = "",
    deploymentMode = "commercial_vms",
    hardwareBinding = "",
    portable = false,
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
    const normUid = String(deviceUid || "").trim().toUpperCase();
    let matchedDev = null;
    if (normUid) {
      matchedDev = store.state.devices.find((d) => d.device_uid === normUid) || null;
      if (matchedDev && !store.assertRecordScope(matchedDev, actor)) {
        return { status: 403, error: "Target device is outside your authorized scope." };
      }
    }
    const isNonComm = String(deploymentMode || "").trim().toLowerCase() === "non_commercial_hardware";
    const isPortable = !isNonComm && (Boolean(portable) || String(hardwareBinding || "").trim().toLowerCase() === "portable" || String(hardwareId || "").trim() === "*");
    const rawHw = String(hardwareId || matchedDev?.hardware_id || "").trim();
    const cleanHw = isPortable && !rawHw ? "*" : rawHw;
    if (!isPortable && cleanHw.length < 16) {
      return { status: 400, error: "Valid hardware_id (>=16 hex chars) is mandatory for hardware-locked offline keys." };
    }
    const cleanPlan = isNonComm ? "lifetime" : String(planCode || "1y").trim().toLowerCase();
    const jti = crypto.randomUUID();
    const parsedDays = Number(durationDays);
    const resolvedDays = Number.isFinite(parsedDays) && parsedDays > 0
      ? Math.min(3650, Math.round(parsedDays))
      : (PLAN_DEFAULT_DAYS[cleanPlan] || 365);
    const isLife = cleanPlan === "lifetime";
    let expStr = LIFETIME_EXP;
    if (!isLife) {
      try {
        const iso = resolveExpiryIso({ planCode: cleanPlan, durationDays: resolvedDays, expiresAt });
        expStr = iso.replace("T", " ").slice(0, 19);
      } catch (err) {
        return { status: 400, error: err.message };
      }
    }

    const effBinding = isPortable ? "portable" : "hardware_locked";
    const effMode = isNonComm ? "non_commercial_hardware" : "commercial_vms";
    const mergedEnt = {
      ...DEFAULT_ENTITLEMENTS,
      ...(entitlements || {}),
      deployment_mode: effMode,
      hardware_binding: effBinding,
      non_commercial: isNonComm,
    };
    mergedEnt.vms_channels = normalizeVmsChannels(mergedEnt.vms_channels, 32);

    const token = signRs256Jwt(
      {
        iss: "vigil-portal",
        typ: "offline_license",
        jti,
        hardware_id: cleanHw,
        device_uid: normUid,
        deployment_mode: effMode,
        hardware_binding: effBinding,
        portable: isPortable,
        non_commercial: isNonComm,
        plan_type: cleanPlan,
        is_lifetime: isLife,
        channel_limit: Number(mergedEnt.vms_channels || 32),
        entitlements: mergedEnt,
        license_expires_at: expStr,
      },
      secrets.license.privateKeyPem
    );
    const formattedKey = `${prefix}.${token}`;
    const keyRec = {
      id: crypto.randomUUID(),
      jti,
      org_id: targetOrg,
      device_uid: normUid,
      hardware_id: cleanHw,
      plan_code: cleanPlan,
      deployment_mode: effMode,
      hardware_binding: effBinding,
      entitlements_json: mergedEnt,
      expires_at: expStr,
      status: "active",
      key_preview: `${formattedKey.slice(0, 24)}...${formattedKey.slice(-10)}`,
      issued_by: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.offline_keys.push(keyRec);
    store.markDirty("offline_keys");
    appendAuditEntry(store, { orgId: keyRec.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "offline_key_issue", targetRef: jti, outcome: "success", details: { deploymentMode: effMode, hardwareBinding: effBinding } });
    return { status: 201, data: { ok: true, key: keyRec, offlineKey: formattedKey } };
  }

  function provisionHardwareNvr(actor, {
    orgId = "",
    deviceUid = "",
    hardwareId = "",
    channels = 8,
    siteName = "",
  } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin or Partner role required to provision factory NVR hardware." };
    }
    const cleanHw = String(hardwareId || "").trim();
    if (cleanHw.length < 16) {
      return { status: 400, error: "Valid factory Hardware Machine ID (>=16 hex chars) is mandatory for non-commercial NVR boxes." };
    }
    const ch = Math.max(1, Math.min(256, Number.parseInt(channels, 10) || 8));
    const normUid = String(deviceUid || `VGL-NVR-${crypto.createHash("sha256").update(cleanHw).digest("hex").slice(0, 8)}`).trim().toUpperCase();
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant factory provisioning denied." };
    }

    let dev = store.state.devices.find((d) => d.device_uid === normUid)
      || store.state.devices.find((d) => d.hardware_id && d.hardware_id === cleanHw && d.device_category === "nvr");
    if (dev && dev.hardware_id && dev.hardware_id !== cleanHw) {
      return { status: 409, error: `Device UID ${normUid} is already bound to a different factory Hardware ID.` };
    }
    if (!dev) {
      dev = {
        id: crypto.randomUUID(),
        org_id: targetOrg,
        site_id: null,
        parent_device_id: null,
        device_uid: normUid,
        hardware_id: cleanHw,
        device_category: "nvr",
        protocol: "isup5",
        firmware_version: "5.0.2",
        uplink_mode: "p2p",
        stream_enc_hash: "",
        isup_key_hash: "",
        online: false,
        lan_ip: "",
        vpn_ip: "",
        web_port: 3443,
        last_heartbeat_at: null,
        telemetry_json: {
          claim_status: "unclaimed",
          site_name: String(siteName || `Vigil NVR-${ch}CH (${normUid})`).slice(0, 120),
          deployment_mode: "non_commercial_hardware",
          hardware_binding: "hardware_locked",
          non_commercial: true,
          hardware_model: `VGL-NVR-${ch}CH`,
          hardware_channels: ch,
        },
        created_at: new Date().toISOString(),
      };
      store.state.devices.push(dev);
    } else {
      dev.hardware_id = cleanHw;
      dev.telemetry_json = {
        ...(dev.telemetry_json || {}),
        ...(siteName ? { site_name: String(siteName).slice(0, 120) } : {}),
        deployment_mode: "non_commercial_hardware",
        hardware_binding: "hardware_locked",
        non_commercial: true,
        hardware_model: `VGL-NVR-${ch}CH`,
        hardware_channels: ch,
      };
    }
    store.markDirty("devices");

    const granted = grantOrUpdateLicense(actor, {
      orgId: dev.org_id,
      deviceId: dev.id,
      deviceUid: dev.device_uid,
      hardwareId: cleanHw,
      planCode: "lifetime",
      deploymentMode: "non_commercial_hardware",
      hardwareBinding: "hardware_locked",
      entitlements: {
        vms_channels: ch,
        acs_doors: 4,
        vdp_stations: 2,
        attendance_terminals: 2,
        deployment_mode: "non_commercial_hardware",
        hardware_binding: "hardware_locked",
        non_commercial: true,
      },
      status: "active",
    }, ip);
    if (granted.status !== 200) return granted;

    const factoryOff = issueOfflineKey(actor, {
      orgId: dev.org_id,
      deviceUid: dev.device_uid,
      hardwareId: cleanHw,
      planCode: "lifetime",
      deploymentMode: "non_commercial_hardware",
      hardwareBinding: "hardware_locked",
      portable: false,
      entitlements: { vms_channels: ch, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 },
      prefix: "VGL1",
    }, ip);
    if (factoryOff.status !== 201) return factoryOff;

    appendAuditEntry(store, {
      orgId: dev.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "factory_hardware_nvr_provision",
      targetRef: `${dev.device_uid}:${ch}CH`,
      outcome: "success",
      details: { hardwareId: cleanHw, channels: ch },
    });

    return {
      status: 201,
      data: {
        ok: true,
        device: dev,
        license: granted.data.license,
        license_jwt: granted.data.license_jwt,
        factoryKey: factoryOff.data.offlineKey,
        keyRecord: factoryOff.data.key,
        publicKeyPem: secrets.license.publicKeyPem,
      },
    };
  }

  function verifyLicenseToken(token) {
    const clean = String(token || "").trim().replace(/^(?:VGL1|ABSNVR1)\./i, "");
    return verifyRs256Jwt(clean, secrets.license.publicKeyPem);
  }

  function persistOtaRelease({
    component = "nvr",
    channel = "all",
    version,
    commit = "",
    branch = "main",
    sha256,
    fileName = "",
    downloadUrl,
    bundleSignature = "",
    targetDeviceUids = [],
    notes = "",
    actorId = null,
    actorEmail = "ci-ota",
    ip = "",
  }) {
    const cleanTargets = Array.isArray(targetDeviceUids)
      ? [...new Set(targetDeviceUids.map((u) => String(u || "").trim().toUpperCase()).filter(Boolean))]
      : [];
    const effectiveCommit = String(commit || version || "").trim();
    const manifestCanonical = JSON.stringify({ component, version, commit: effectiveCommit, sha256, downloadUrl });
    const edSignature = signEd25519Data(manifestCanonical, secrets.ota.privateKeyPem);
    const release = {
      id: crypto.randomUUID(),
      component,
      channel: String(channel || "all").trim().toLowerCase() || "all",
      version,
      commit: effectiveCommit,
      branch: String(branch || "main").trim() || "main",
      sha256,
      file_name: String(fileName || "").trim(),
      download_url: downloadUrl,
      signature: edSignature,
      bundle_signature: String(bundleSignature || "").trim(),
      target_device_uids: cleanTargets,
      notes,
      published_by: actorId,
      created_at: new Date().toISOString(),
    };
    store.state.ota_releases.unshift(release);
    store.markDirty("ota_releases");
    appendAuditEntry(store, {
      actorUserId: actorId,
      actorEmail,
      actorIp: ip,
      action: "ota_publish",
      targetRef: `${component}:${version}`,
      outcome: "success",
      details: { channel: release.channel, targetDeviceUids: cleanTargets },
    });
    return { status: 201, data: { ok: true, release, otaPublicKeyPem: secrets.ota.publicKeyPem } };
  }

  function publishOtaRelease(actor, {
    component = "nvr",
    channel = "",
    version,
    commit = "",
    branch = "main",
    sha256,
    downloadUrl,
    targetDeviceUids = [],
    notes = "",
  }, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only platform super_admin can publish signed OTA releases." };
    }
    if (!version || !sha256 || !downloadUrl || !/^(https:\/\/|\/api\/v1\/ota\/download\/)/i.test(downloadUrl)) {
      return { status: 400, error: "version, sha256, and HTTPS downloadUrl are required." };
    }
    const inferredChan = channel || (component.includes("windows") ? "windows" : component.includes("linux") ? "linux" : "all");
    return persistOtaRelease({
      component,
      channel: inferredChan,
      version,
      commit,
      branch,
      sha256,
      downloadUrl,
      targetDeviceUids,
      notes,
      actorId: actor.id,
      actorEmail: actor.email,
      ip,
    });
  }

  function recordUploadedOtaBundle({
    channel = "linux",
    component = "",
    version = "",
    commit = "",
    branch = "main",
    message = "",
    ciSignature = "",
    bundleSignature = "",
    targetDeviceUids = [],
    sha256,
    fileName = "",
    downloadUrl,
    actorId = null,
    actorEmail = "ci-ota",
    ip = "",
  }) {
    const cleanChan = String(channel || "linux").trim().toLowerCase() || "linux";
    const resolvedComp = String(component || (cleanChan === "mobile" ? "mobile" : (cleanChan === "all" ? "nvr" : `nvr-${cleanChan}`))).trim();
    const resolvedVer = String(version || (commit ? `git-${String(commit).slice(0, 12)}` : new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-"))).trim();
    const notesParts = [];
    if (message) notesParts.push(String(message));
    notesParts.push(`channel=${cleanChan}`);
    if (branch) notesParts.push(`branch=${branch}`);
    return persistOtaRelease({
      component: resolvedComp,
      channel: cleanChan,
      version: resolvedVer,
      commit: String(commit || resolvedVer).trim(),
      branch,
      sha256,
      fileName,
      downloadUrl,
      bundleSignature: ciSignature || bundleSignature,
      targetDeviceUids,
      notes: notesParts.join(" | "),
      actorId,
      actorEmail,
      ip,
    });
  }

  function resolveOtaReleaseForNvr({ deviceUid = "", channel = "linux", releaseId = "" } = {}) {
    const cleanId = String(releaseId || "").trim();
    if (cleanId) {
      return store.state.ota_releases.find((r) => r.id === cleanId) || null;
    }
    const normUid = String(deviceUid || "").trim().toUpperCase();
    const normChan = String(channel || "linux").trim().toLowerCase() || "linux";
    const matchesChannel = (r) => {
      if (String(r.component || "").toLowerCase() === "mobile") return false;
      const rc = String(r.channel || "").toLowerCase();
      if (rc === "all" || rc === normChan) return true;
      const comp = String(r.component || "").toLowerCase();
      return comp === "nvr" || comp === `nvr-${normChan}`;
    };

    if (normUid) {
      const dev = store.state.devices.find((d) => d.device_uid === normUid);
      const pinnedId = dev?.telemetry_json?.target_ota_release_id;
      if (pinnedId) {
        const pinned = store.state.ota_releases.find((r) => r.id === pinnedId);
        if (pinned) return pinned;
      }
      const targeted = store.state.ota_releases.find(
        (r) => Array.isArray(r.target_device_uids) && r.target_device_uids.includes(normUid) && matchesChannel(r)
      );
      if (targeted) return targeted;
    }

    return store.state.ota_releases.find(
      (r) => (!Array.isArray(r.target_device_uids) || r.target_device_uids.length === 0) && matchesChannel(r)
    ) || null;
  }

  function pinOtaReleaseToDevices(actor, { releaseId = "", deviceUids = [], clear = false } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin or Partner role required to target OTA releases." };
    }
    let rel = null;
    if (!clear) {
      rel = store.state.ota_releases.find((r) => r.id === releaseId);
      if (!rel) return { status: 404, error: "OTA release not found." };
    }
    const reqUids = Array.isArray(deviceUids) ? deviceUids.map((u) => String(u || "").trim().toUpperCase()).filter(Boolean) : [];
    const matched = [];
    for (const uid of reqUids) {
      const dev = store.state.devices.find((d) => d.device_uid === uid && store.assertRecordScope(d, actor));
      if (!dev) continue;
      dev.telemetry_json = {
        ...(dev.telemetry_json || {}),
        target_ota_release_id: clear ? "" : rel.id,
        target_ota_pinned_at: clear ? "" : new Date().toISOString(),
      };
      matched.push(dev);
    }
    if (!matched.length) {
      return { status: 404, error: "No authorized NVR devices matched." };
    }
    store.markDirty("devices");
    appendAuditEntry(store, {
      orgId: actor.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: clear ? "ota_pin_clear" : "ota_pin_devices",
      targetRef: clear ? reqUids.join(",") : `${rel.version} -> ${matched.map((d) => d.device_uid).join(",")}`,
      outcome: "success",
    });
    return { status: 200, data: { ok: true, release: rel, devicesUpdated: matched.map((d) => d.device_uid) } };
  }

  function setLicenseStatus(actor, licenseId, { status = "active" } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin/Partner role required to update license status." };
    }
    const cleanStatus = String(status || "").trim().toLowerCase();
    if (!["active", "suspended", "revoked"].includes(cleanStatus)) {
      return { status: 400, error: "Invalid status. Use 'active', 'suspended', or 'revoked'." };
    }
    const lic = store.state.licenses.find((l) => l.id === licenseId && store.assertRecordScope(l, actor));
    if (!lic) return { status: 404, error: "License not found in authorized scope." };
    lic.status = cleanStatus;
    store.markDirty("licenses");
    const dev = store.state.devices.find((d) => d.id === lic.device_id);
    const org = dev ? store.state.organizations.find((o) => o.id === dev.org_id) : null;
    appendAuditEntry(store, {
      orgId: lic.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "license_status_change",
      targetRef: dev?.device_uid || lic.id,
      outcome: "success",
      details: { status: cleanStatus },
    });
    const jwt = dev ? issueOnlineLicenseJwt(dev, org?.name || "") : "";
    return { status: 200, data: { ok: true, license: lic, ...(jwt ? { license_jwt: jwt } : {}) } };
  }

  function revokeOfflineKey(actor, idOrJti, { reason = "" } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin/Partner role required to revoke offline keys." };
    }
    const clean = String(idOrJti || "").trim();
    const rec = store.state.offline_keys.find(
      (k) => (k.id === clean || k.jti === clean) && store.assertRecordScope(k, actor)
    );
    if (!rec) return { status: 404, error: "Offline key not found in authorized scope." };
    const nowIso = new Date().toISOString();
    rec.status = "revoked";
    rec.revoked_at = rec.revoked_at || nowIso;
    rec.revoke_reason = String(reason || "Admin revoked").trim().slice(0, 240);
    rec.updated_at = nowIso;
    store.markDirty("offline_keys");
    appendAuditEntry(store, {
      orgId: rec.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "offline_key_revoke",
      targetRef: rec.jti,
      outcome: "success",
      details: { deviceUid: rec.device_uid || "", reason: rec.revoke_reason },
    });
    return { status: 200, data: { ok: true, key: rec } };
  }

  function buildSignedLicenseCrl() {
    const revoked = store.state.offline_keys
      .filter((k) => k.status === "revoked" || Boolean(k.revoked_at))
      .map((k) => ({
        jti: k.jti,
        device_uid: k.device_uid || "",
        revoked_at: k.revoked_at || k.updated_at || k.created_at,
        reason: k.revoke_reason || "",
      }))
      .sort((a, b) => String(a.jti).localeCompare(String(b.jti)));
    const payload = {
      iss: "vigil-portal",
      generated_at: new Date().toISOString(),
      revoked_count: revoked.length,
      revoked_jtis: revoked.map((r) => r.jti),
      entries: revoked,
    };
    const canonical = JSON.stringify({ revoked_jtis: payload.revoked_jtis, generated_at: payload.generated_at });
    const signature = signEd25519Data(canonical, secrets.ota.privateKeyPem);
    return {
      ok: true,
      ...payload,
      signature,
      signing_public_key_pem: secrets.ota.publicKeyPem,
    };
  }

  function getOrCreateWallet(partnerOrgId) {
    if (!Array.isArray(store.state.partner_credit_wallets)) store.state.partner_credit_wallets = [];
    let w = store.state.partner_credit_wallets.find((x) => x.partner_org_id === partnerOrgId);
    if (!w) {
      w = { id: crypto.randomUUID(), partner_org_id: partnerOrgId, channel_credits: 0, door_credits: 0, ai_credits: 0, updated_at: new Date().toISOString() };
      store.state.partner_credit_wallets.push(w);
    }
    return w;
  }

  function topUpPartnerCredits(actor, { partnerOrgId, channelCredits = 0, doorCredits = 0, aiCredits = 0, note = "" } = {}, ip = "") {
    if (actor.role !== "super_admin") return { status: 403, error: "Only super_admin can credit partner pools." };
    const partner = store.state.organizations.find((o) => o.id === partnerOrgId && o.org_type === "partner");
    if (!partner) return { status: 404, error: "Partner organization not found." };
    const chD = Math.max(0, Math.round(Number(channelCredits || 0)));
    const drD = Math.max(0, Math.round(Number(doorCredits || 0)));
    const aiD = Math.max(0, Math.round(Number(aiCredits || 0)));
    if (chD + drD + aiD <= 0) return { status: 400, error: "Provide at least one positive credit amount." };
    const w = getOrCreateWallet(partner.id);
    w.channel_credits += chD;
    w.door_credits += drD;
    w.ai_credits += aiD;
    w.updated_at = new Date().toISOString();
    if (!Array.isArray(store.state.partner_credit_ledger)) store.state.partner_credit_ledger = [];
    const entry = {
      id: crypto.randomUUID(),
      partner_org_id: partner.id,
      entry_type: "topup",
      channel_delta: chD,
      door_delta: drD,
      ai_delta: aiD,
      device_uid: "",
      note: String(note || "Super admin top-up").trim().slice(0, 300),
      actor_user_id: actor.id,
      created_at: new Date().toISOString(),
    };
    store.state.partner_credit_ledger.unshift(entry);
    store.markDirty("partner_credit_wallets");
    store.markDirty("partner_credit_ledger");
    appendAuditEntry(store, { orgId: partner.id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "partner_credit_topup", targetRef: partner.slug, outcome: "success", details: { chD, drD, aiD } });
    return { status: 200, data: { ok: true, wallet: w, entry } };
  }

  function getPartnerWallet(actor, partnerOrgId = "") {
    const targetOrg = actor.role === "super_admin" ? (partnerOrgId || actor.org_id) : actor.org_id;
    if (!["super_admin", "partner_admin"].includes(actor.role)) return { status: 403, error: "Partner or Admin role required." };
    const wallet = (store.state.partner_credit_wallets || []).find((x) => x.partner_org_id === targetOrg) || {
      partner_org_id: targetOrg, channel_credits: 0, door_credits: 0, ai_credits: 0,
    };
    const ledger = (store.state.partner_credit_ledger || []).filter((e) => actor.role === "super_admin" && !partnerOrgId ? true : e.partner_org_id === targetOrg).slice(0, 100);
    return { status: 200, data: { ok: true, wallet, wallets: actor.role === "super_admin" ? store.state.partner_credit_wallets : [wallet], ledger } };
  }

  function redeemPartnerCreditsForDevice(actor, { deviceId = "", deviceUid = "", channels = 0, acsDoors = 0, aiChannels = 0, planCode = "1y", durationDays = 365 } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) return { status: 403, error: "Partner or Admin role required." };
    const normUid = String(deviceUid || "").trim().toUpperCase();
    const dev = store.state.devices.find((d) => ((deviceId && d.id === deviceId) || (normUid && d.device_uid === normUid)) && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Device not found in authorized scope." };
    const chNeed = Math.max(0, Math.round(Number(channels || 0)));
    const drNeed = Math.max(0, Math.round(Number(acsDoors || 0)));
    const aiNeed = Math.max(0, Math.round(Number(aiChannels || 0)));
    if (chNeed + drNeed + aiNeed <= 0) return { status: 400, error: "Specify positive channel/door/AI credits to redeem." };
    const partnerOrgId = actor.role === "partner_admin" ? actor.org_id : (store.state.organizations.find((o) => o.id === dev.org_id)?.parent_org_id || actor.org_id);
    const w = getOrCreateWallet(partnerOrgId);
    if (w.channel_credits < chNeed || w.door_credits < drNeed || w.ai_credits < aiNeed) {
      return { status: 402, error: `Insufficient partner credit pool (available: ${w.channel_credits} CH, ${w.door_credits} doors, ${w.ai_credits} AI).` };
    }
    const existingLic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    const prevEnt = existingLic?.entitlements_json || {};
    const granted = grantOrUpdateLicense(actor, {
      orgId: dev.org_id,
      deviceId: dev.id,
      planCode,
      durationDays,
      extendFromExisting: true,
      entitlements: {
        ...prevEnt,
        ...(chNeed > 0 ? { vms_channels: chNeed } : {}),
        ...(drNeed > 0 ? { acs_doors: drNeed } : {}),
        ...(aiNeed > 0 ? { ai_channels: aiNeed } : {}),
      },
      status: "active",
    }, ip);
    if (granted.status !== 200) return granted;
    w.channel_credits -= chNeed;
    w.door_credits -= drNeed;
    w.ai_credits -= aiNeed;
    w.updated_at = new Date().toISOString();
    const entry = {
      id: crypto.randomUUID(),
      partner_org_id: partnerOrgId,
      entry_type: "debit",
      channel_delta: -chNeed,
      door_delta: -drNeed,
      ai_delta: -aiNeed,
      device_uid: dev.device_uid,
      note: `Redeemed for ${dev.device_uid} (${planCode})`,
      actor_user_id: actor.id,
      created_at: new Date().toISOString(),
    };
    if (!Array.isArray(store.state.partner_credit_ledger)) store.state.partner_credit_ledger = [];
    store.state.partner_credit_ledger.unshift(entry);
    store.markDirty("partner_credit_wallets");
    store.markDirty("partner_credit_ledger");
    return { status: 200, data: { ok: true, wallet: w, entry, license: granted.data.license, license_jwt: granted.data.license_jwt } };
  }

  function migrateLicenseHardware(actor, licenseId, { newHardwareId = "", reason = "", mode = "online" } = {}, ip = "") {
    const cleanHw = String(newHardwareId || "").trim();
    if (cleanHw.length < 16) return { status: 400, error: "Valid newHardwareId (>=16 hex chars) is required." };
    const lic = store.state.licenses.find((l) => l.id === licenseId && store.assertRecordScope(l, actor));
    if (!lic) return { status: 404, error: "License not found in authorized scope." };
    const dev = store.state.devices.find((d) => d.id === lic.device_id);
    if (!dev) return { status: 404, error: "Linked device not found." };
    const isDirect = store.hasDirectOrgOwnership(actor, dev.org_id);
    if (!isDirect || !["super_admin", "partner_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Forbidden to migrate this license." };
    }
    const cleanMode = mode === "dead_server" ? "dead_server" : "online";
    if (!Array.isArray(store.state.hardware_migrations)) store.state.hardware_migrations = [];
    const nowIso = new Date().toISOString();
    const oldHw = dev.hardware_id || lic.hardware_id_lock || "";
    if (cleanMode === "dead_server" && actor.role !== "super_admin") {
      const pending = {
        id: crypto.randomUUID(),
        org_id: dev.org_id,
        device_id: dev.id,
        device_uid: dev.device_uid,
        license_id: lic.id,
        old_hardware_id: oldHw,
        new_hardware_id: cleanHw,
        mode: "dead_server",
        status: "pending",
        reason: String(reason || "Dead server reset requested").trim().slice(0, 300),
        requested_by: actor.id,
        approved_by: null,
        created_at: nowIso,
        resolved_at: null,
      };
      store.state.hardware_migrations.unshift(pending);
      store.markDirty("hardware_migrations");
      appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "license_migration_request", targetRef: dev.device_uid, outcome: "success", details: { oldHw, newHw: cleanHw, mode: cleanMode } });
      return { status: 202, data: { ok: true, pending: true, migration: pending } };
    }
    dev.hardware_id = cleanHw;
    lic.hardware_id_lock = lic.hardware_binding === "portable" ? "" : cleanHw;
    lic.deactivated_at = null;
    lic.updated_at = nowIso;
    lic.updated_by = actor.id;
    const mig = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      device_uid: dev.device_uid,
      license_id: lic.id,
      old_hardware_id: oldHw,
      new_hardware_id: cleanHw,
      mode: cleanMode,
      status: "completed",
      reason: String(reason || "Hardware migration").trim().slice(0, 300),
      requested_by: actor.id,
      approved_by: actor.id,
      created_at: nowIso,
      resolved_at: nowIso,
    };
    store.state.hardware_migrations.unshift(mig);
    store.markDirty("devices");
    store.markDirty("licenses");
    store.markDirty("hardware_migrations");
    const org = store.state.organizations.find((o) => o.id === dev.org_id);
    const jwt = issueOnlineLicenseJwt(dev, org?.name || "");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "license_hardware_migrate", targetRef: dev.device_uid, outcome: "success", details: { oldHw, newHw: cleanHw, mode: cleanMode } });
    return { status: 200, data: { ok: true, migration: mig, license: lic, license_jwt: jwt } };
  }

  function resolveHardwareMigration(actor, migrationId, { action = "approve" } = {}, ip = "") {
    if (actor.role !== "super_admin") return { status: 403, error: "Only super_admin can approve dead-server resets." };
    const mig = (store.state.hardware_migrations || []).find((m) => m.id === migrationId);
    if (!mig) return { status: 404, error: "Migration request not found." };
    if (mig.status !== "pending") return { status: 409, error: `Migration already ${mig.status}.` };
    const nowIso = new Date().toISOString();
    mig.approved_by = actor.id;
    mig.resolved_at = nowIso;
    if (action !== "approve") {
      mig.status = "rejected";
      store.markDirty("hardware_migrations");
      return { status: 200, data: { ok: true, migration: mig } };
    }
    const dev = store.state.devices.find((d) => d.id === mig.device_id);
    const lic = store.state.licenses.find((l) => l.id === mig.license_id);
    if (!dev || !lic) return { status: 404, error: "Device or license missing." };
    dev.hardware_id = mig.new_hardware_id;
    lic.hardware_id_lock = lic.hardware_binding === "portable" ? "" : mig.new_hardware_id;
    lic.updated_at = nowIso;
    lic.updated_by = actor.id;
    mig.status = "completed";
    store.markDirty("devices");
    store.markDirty("licenses");
    store.markDirty("hardware_migrations");
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "license_dead_server_approved", targetRef: dev.device_uid, outcome: "success" });
    return { status: 200, data: { ok: true, migration: mig, license: lic } };
  }

  return {
    issueOnlineLicenseJwt,
    grantOrUpdateLicense,
    setLicenseStatus,
    grantLicenseFromPaidOrder,
    issueOfflineKey,
    revokeOfflineKey,
    buildSignedLicenseCrl,
    topUpPartnerCredits,
    getPartnerWallet,
    redeemPartnerCreditsForDevice,
    migrateLicenseHardware,
    resolveHardwareMigration,
    provisionHardwareNvr,
    verifyLicenseToken,
    publishOtaRelease,
    recordUploadedOtaBundle,
    resolveOtaReleaseForNvr,
    pinOtaReleaseToDevices,
  };
}
