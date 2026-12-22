const DEFAULT_PUBLIC_PROFILE = {
  company_name: "Aief Business Solutions Private Limited",
  brand_name: "ABSNet Vigil",
  tagline: "Enterprise AI Surveillance, Cloud NVR Relay & Unified Physical Security",
  about_text:
    "Centralized multi-site VMS, Face Recognition, ANPR, Access Control, VDP Intercom, and Biometric Attendance — built for Zero-VPN remote monitoring and air-gapped deployments.",
  support_email: "support@absnet.in",
  support_phone: "",
  whatsapp_number: "",
  website: "https://vigil.absnet.in",
  address: "Enterprise Security & AI Surveillance Solutions · India",
  support_hours: "Mon–Sat · 9:30 AM – 6:30 PM IST",
  pricing_plans: [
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
  ],
};

const state = {
  user: null,
  orgs: [],
  actingOrgId: "",
  lastLoginPass: "",
  activeTab: "overview",
  activeSubtab: "",
  authOptions: { channels: [], defaultChannel: "email", anyEnabled: false },
  selectedResetChannel: "email",
  devices: [],
  sites: [],
  users: [],
  licenses: [],
  offlineKeys: [],
  nvrOta: null,
  publicProfile: DEFAULT_PUBLIC_PROFILE,
  billingCycle: "yearly",
  deviceFilter: "all",
  siteFilter: "",
  inspectedDeviceUid: "",
  nvrSearch: "",
  nvrFilter: "all",
  userSearch: "",
  otherSearch: "",
  otherCategory: "all",
};

const $ = (id) => document.getElementById(id);

let toastTimer = null;
function showToast(message, type = "info") {
  const el = $("toastBanner");
  if (!el) return;
  el.textContent = String(message || "");
  el.className = `toast ${type}`;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.add("hidden");
  }, 3500);
}

function openDrawer() {
  const shell = $("appShell");
  const backdrop = $("sidebarBackdrop");
  const menuBtn = $("mobileMenuBtn");
  if (!shell) return;
  shell.classList.add("drawer-open");
  backdrop?.classList.remove("hidden");
  document.body.classList.add("drawer-locked");
  menuBtn?.setAttribute("aria-expanded", "true");
}

function closeDrawer() {
  const shell = $("appShell");
  const backdrop = $("sidebarBackdrop");
  const menuBtn = $("mobileMenuBtn");
  if (!shell) return;
  shell.classList.remove("drawer-open");
  backdrop?.classList.add("hidden");
  document.body.classList.remove("drawer-locked");
  menuBtn?.setAttribute("aria-expanded", "false");
}

function toggleDrawer() {
  if ($("appShell")?.classList.contains("drawer-open")) {
    closeDrawer();
  } else {
    openDrawer();
  }
}

const MODAL_META = {
  modalBindNvr: { title: "Bind Online NVR via UID & Verification Code" },
  modalMintClaim: { title: "Mint Onboarding Claim Code" },
  modalRegisterDevice: { title: "Register Device to Unified Ecosystem", wide: true },
  modalCreateSite: { title: "Create Site / Branch Location" },
  modalCreateDoor: { title: "Provision Access Door / VDP Relay" },
  modalCreatePerson: { title: "Enroll Authorized Door Credential" },
  modalLinkageRule: { title: "Create Cross-Device Event Linkage Rule", wide: true },
  modalOnlineGrant: { title: "Grant / Renew Online License", wide: true },
  modalOfflineKey: { title: "Generate Signed Offline Key (VGL1.)", wide: true },
  modalProvisionHw: { title: "Provision Factory Hardware NVR Box", wide: true },
  modalUploadOta: { title: "Upload NVR OTA Bundle (.tar.gz)" },
  modalPublishOta: { title: "Link External GitHub / Signed OTA Release" },
  modalBillingPlan: { title: "Add / Edit Customer Plan", wide: true },
  modalChannelSlab: { title: "Add / Edit Channel Pricing Slab" },
  invoiceModal: { title: "License Invoice & Activation Certificate", wide: true },
  modalCreateUser: { title: "Provision Portal Operator / User" },
  modalUserContacts: { title: "Update User OTP Contact Channels" },
  modalShareDevice: { title: "Share Device / NVR Access" },
  modalCreateOrg: { title: "Create Customer or Partner Organization" },
  modalPartnerGrant: { title: "Approve Temporary Partner Support Access" },
  modalApiClient: { title: "External Integration OpenAPI Client (HMAC-SHA256)" },
};

function openModal(paneId, titleOverride = "") {
  const overlay = $("modalOverlay");
  const pane = $(paneId);
  if (!overlay || !pane) return;
  overlay.querySelectorAll(".modal-pane").forEach((el) => el.classList.add("hidden"));
  pane.classList.remove("hidden");
  const meta = MODAL_META[paneId] || {};
  $("modalDialogTitle").textContent = titleOverride || meta.title || "Action";
  $("modalDialog")?.classList.toggle("modal-lg", Boolean(meta.wide));
  overlay.classList.remove("hidden");
  document.body.classList.add("modal-locked");
}

function closeModal() {
  const overlay = $("modalOverlay");
  if (!overlay) return;
  overlay.classList.add("hidden");
  overlay.querySelectorAll(".modal-pane").forEach((el) => el.classList.add("hidden"));
  document.body.classList.remove("modal-locked");
}

function closeInspector() {
  state.inspectedDeviceUid = "";
  state.inspectorTab = "overview";
  $("deviceInspectorCard")?.classList.add("hidden");
  document.body.classList.remove("modal-locked");
}

function switchInspectorTab(tab = "overview") {
  const safeTab = ["overview", "settings", "licensing"].includes(tab) ? tab : "overview";
  state.inspectorTab = safeTab;
  document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.inspectorTab === safeTab);
  });
  $("inspectorPaneOverview")?.classList.toggle("hidden", safeTab !== "overview");
  $("inspectorPaneSettings")?.classList.toggle("hidden", safeTab !== "settings");
  $("inspectorPaneLicensing")?.classList.toggle("hidden", safeTab !== "licensing");
  if (safeTab === "settings" && state.inspectedDeviceUid) {
    loadInspectorSettings(state.inspectedDeviceUid);
  }
}

function setVal(id, v) {
  const el = $(id);
  if (el) el.value = v === undefined || v === null ? "" : String(v);
}

function setChk(id, v) {
  const el = $(id);
  if (el) el.checked = Boolean(v);
}

function numOrUndef(id) {
  const raw = String($(id)?.value ?? "").trim();
  if (!raw) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function populateInspectorSettings(s = {}, meta = {}) {
  const sys = s.system || {};
  const net = s.network || {};
  const mail = net.email || {};
  const tg = net.telegram || {};
  const sec = s.security || {};
  const inb = s.inboundDialIn || {};
  const rec = s.recording || {};
  const face = s.faceRecognition || {};
  const anpr = s.vehicleAnpr || {};
  const evt = s.events || {};

  const badge = $("rsSyncBadge");
  if (badge) {
    const parts = [];
    parts.push(meta.updatedAt ? `Snapshot: ${String(meta.updatedAt).replace("T", " ").slice(0, 19)}` : "No settings snapshot received from NVR yet");
    if (meta.pending) parts.push("· Update queued (pending NVR sync)");
    badge.textContent = parts.join(" ");
  }

  setVal("rsSysDevName", sys.deviceName || sys.branding?.brandName || "");
  setVal("rsSysDevNo", sys.deviceNo ?? "");
  setVal("rsSysVideoStd", sys.videoStandard || "PAL");
  setVal("rsSysTz", sys.timezone || "");
  setVal("rsSysNtpSrv", sys.ntpServer || "");
  setChk("rsSysNtpEn", sys.ntpEnabled);
  setChk("rsSysAutoUpdate", sys.autoUpdate);
  setChk("rsSysAirGap", sys.airGapMode);

  setChk("rsNetDhcp", net.dhcp);
  setVal("rsNetHostIp", net.hostIp || "");
  setVal("rsNetMask", net.subnetMask || "");
  setVal("rsNetGw", net.gateway || "");
  setVal("rsNetDns1", net.dnsPrimary || "");
  setVal("rsNetRtspTx", net.rtspTransport || "tcp");
  setVal("rsNetHttpPort", sys.port ?? "");
  setVal("rsNetHttpsPort", net.httpsPort ?? "");
  setVal("rsNetRtspPort", net.rtspPort ?? "");
  setVal("rsNetHlsPort", net.hlsPort ?? "");
  setVal("rsNetWebrtcPort", net.webrtcPort ?? "");

  setVal("rsSecMaxFail", sec.maxFailedAttempts ?? "");
  setVal("rsSecTimeout", sec.sessionTimeoutMin ?? "");
  setChk("rsSecLockout", sec.loginLockout);
  setChk("rsSecTokenAuth", sec.streamTokenAuth);
  setChk("rsSecEnforceHttps", sec.enforceHttps);
  setChk("rsSecVpnOnly", sec.vpnOnlyAccess);
  setChk("rsSecSelfReg", sec.allowSelfRegister);
  setChk("rsSecSsh", sec.sshEnabled);
  setVal("rsAdminNewPwd", "");

  setChk("rsMailEn", mail.enabled);
  setChk("rsMailAttach", mail.attachImage !== false);
  setVal("rsMailHost", mail.smtpServer || "");
  setVal("rsMailPort", mail.smtpPort ?? "");
  setVal("rsMailEnc", mail.encryption || "STARTTLS");
  setVal("rsMailSender", mail.sender || "");
  setVal("rsMailUser", mail.username || "");
  setVal("rsMailPass", "");
  setVal("rsMailRecv1", mail.receiver1 || "");
  setVal("rsMailRecv2", mail.receiver2 || "");

  setChk("rsTgEn", tg.enabled);
  setVal("rsTgToken", "");
  setVal("rsTgChats", tg.chatIds || "");

  setVal("rsInbDahua", inb.dahuaPort ?? "");
  setVal("rsInbMatrix", inb.matrixPort ?? "");
  setVal("rsInbIsup", inb.isupPort ?? "");
  setVal("rsInbUniview", inb.univiewPort ?? "");
  setVal("rsInbTvt", inb.tvtPort ?? "");
  setChk("rsInbAutoDisc", inb.autoDiscover);
  setChk("rsInbAutoAdd", inb.autoAddDiscovered);

  setVal("rsRecDays", rec.retentionDays ?? "");
  setVal("rsRecQuota", rec.recordQuotaPct ?? "");
  setChk("rsRecEn", rec.enabled);
  setChk("rsRecOverwrite", rec.overwrite);
  setChk("rsFaceEn", face.enabled);
  setChk("rsAnprEn", anpr.enabled);
  setChk("rsEvtMotion", evt.motionEnabled);
}

function populateInspectorLicensing(dev, lic = null) {
  const sum = $("inspLicSummary");
  if (sum) {
    sum.textContent = "";
    const status = lic?.effective_status || dev.license_status || "-";
    const plan = lic?.plan_code || dev.license_plan || "1y";
    const channels = Number(lic?.entitlements_json?.vms_channels || dev.channel_limit || 32);
    const exp = formatExpiryDate(lic?.expires_at || dev.license_expires_at, plan === "lifetime");
    const mode = lic?.deployment_mode || dev.deployment_mode || "commercial_vms";
    for (const [k, v] of [
      ["Status", status],
      ["Plan", formatPlanLabel(plan)],
      ["Channel Limit", `${channels} CH`],
      ["Expiry", exp],
      ["Edition", mode === "non_commercial_hardware" ? "Hardware Locked" : "Commercial VMS (Floating)"],
    ]) {
      const cell = document.createElement("div");
      cell.className = "inspector-cell";
      const lbl = document.createElement("div");
      lbl.className = "small muted";
      lbl.textContent = k;
      const val = document.createElement("strong");
      val.textContent = String(v);
      cell.append(lbl, val);
      sum.appendChild(cell);
    }
  }
  const planCode = lic?.plan_code || dev.license_plan || "1y";
  setVal("inspLicPlan", planCode);
  setVal("inspLicChannels", Number(lic?.entitlements_json?.vms_channels || dev.channel_limit || 32));
  setVal("inspLicDays", computeRemainingDays(lic?.expires_at || dev.license_expires_at, planCode));
  setVal("inspLicExpiresAt", "");
  setVal("inspLicMode", lic?.deployment_mode || dev.deployment_mode || "commercial_vms");
  setVal("inspLicStatus", lic?.status || dev.license_status || "active");
  setChk("inspLicExtend", true);
}

async function loadInspectorSettings(deviceUid) {
  if (!deviceUid) return;
  const badge = $("rsSyncBadge");
  if (badge) badge.textContent = `Loading settings for ${deviceUid}...`;
  try {
    const res = await api(`/api/v1/devices/${encodeURIComponent(deviceUid)}/settings`);
    if (state.inspectedDeviceUid !== deviceUid) return;
    populateInspectorSettings(res.settings || {}, {
      updatedAt: res.settings_updated_at,
      pending: Boolean(res.pending_settings_update),
    });
  } catch (err) {
    if (badge) badge.textContent = `Settings error: ${err.message}`;
  }
}

function buildInspectorSettingsPatch() {
  const emailObj = {
    enabled: Boolean($("rsMailEn")?.checked),
    attachImage: Boolean($("rsMailAttach")?.checked),
    smtpServer: String($("rsMailHost")?.value || "").trim(),
    ...(numOrUndef("rsMailPort") !== undefined ? { smtpPort: numOrUndef("rsMailPort") } : {}),
    encryption: $("rsMailEnc")?.value || "STARTTLS",
    sender: String($("rsMailSender")?.value || "").trim(),
    username: String($("rsMailUser")?.value || "").trim(),
    receiver1: String($("rsMailRecv1")?.value || "").trim(),
    receiver2: String($("rsMailRecv2")?.value || "").trim(),
  };
  const mailPass = String($("rsMailPass")?.value || "");
  if (mailPass) emailObj.password = mailPass;

  const tgObj = {
    enabled: Boolean($("rsTgEn")?.checked),
    chatIds: String($("rsTgChats")?.value || "").trim(),
  };
  const tgTok = String($("rsTgToken")?.value || "");
  if (tgTok) tgObj.botToken = tgTok;

  const patch = {
    system: {
      ...(String($("rsSysDevName")?.value || "").trim() ? { deviceName: String($("rsSysDevName").value).trim() } : {}),
      ...(numOrUndef("rsSysDevNo") !== undefined ? { deviceNo: numOrUndef("rsSysDevNo") } : {}),
      videoStandard: $("rsSysVideoStd")?.value || "PAL",
      timezone: String($("rsSysTz")?.value || "").trim(),
      ntpServer: String($("rsSysNtpSrv")?.value || "").trim(),
      ntpEnabled: Boolean($("rsSysNtpEn")?.checked),
      autoUpdate: Boolean($("rsSysAutoUpdate")?.checked),
      airGapMode: Boolean($("rsSysAirGap")?.checked),
      ...(numOrUndef("rsNetHttpPort") !== undefined ? { port: numOrUndef("rsNetHttpPort") } : {}),
    },
    network: {
      dhcp: Boolean($("rsNetDhcp")?.checked),
      hostIp: String($("rsNetHostIp")?.value || "").trim(),
      subnetMask: String($("rsNetMask")?.value || "").trim(),
      gateway: String($("rsNetGw")?.value || "").trim(),
      dnsPrimary: String($("rsNetDns1")?.value || "").trim(),
      rtspTransport: $("rsNetRtspTx")?.value || "tcp",
      ...(numOrUndef("rsNetHttpsPort") !== undefined ? { httpsPort: numOrUndef("rsNetHttpsPort") } : {}),
      ...(numOrUndef("rsNetRtspPort") !== undefined ? { rtspPort: numOrUndef("rsNetRtspPort") } : {}),
      ...(numOrUndef("rsNetHlsPort") !== undefined ? { hlsPort: numOrUndef("rsNetHlsPort") } : {}),
      ...(numOrUndef("rsNetWebrtcPort") !== undefined ? { webrtcPort: numOrUndef("rsNetWebrtcPort") } : {}),
      email: emailObj,
      telegram: tgObj,
    },
    security: {
      ...(numOrUndef("rsSecMaxFail") !== undefined ? { maxFailedAttempts: numOrUndef("rsSecMaxFail") } : {}),
      ...(numOrUndef("rsSecTimeout") !== undefined ? { sessionTimeoutMin: numOrUndef("rsSecTimeout") } : {}),
      loginLockout: Boolean($("rsSecLockout")?.checked),
      streamTokenAuth: Boolean($("rsSecTokenAuth")?.checked),
      enforceHttps: Boolean($("rsSecEnforceHttps")?.checked),
      vpnOnlyAccess: Boolean($("rsSecVpnOnly")?.checked),
      allowSelfRegister: Boolean($("rsSecSelfReg")?.checked),
      sshEnabled: Boolean($("rsSecSsh")?.checked),
    },
    inboundDialIn: {
      ...(numOrUndef("rsInbDahua") !== undefined ? { dahuaPort: numOrUndef("rsInbDahua") } : {}),
      ...(numOrUndef("rsInbMatrix") !== undefined ? { matrixPort: numOrUndef("rsInbMatrix") } : {}),
      ...(numOrUndef("rsInbIsup") !== undefined ? { isupPort: numOrUndef("rsInbIsup") } : {}),
      ...(numOrUndef("rsInbUniview") !== undefined ? { univiewPort: numOrUndef("rsInbUniview") } : {}),
      ...(numOrUndef("rsInbTvt") !== undefined ? { tvtPort: numOrUndef("rsInbTvt") } : {}),
      autoDiscover: Boolean($("rsInbAutoDisc")?.checked),
      autoAddDiscovered: Boolean($("rsInbAutoAdd")?.checked),
    },
    recording: {
      ...(numOrUndef("rsRecDays") !== undefined ? { retentionDays: numOrUndef("rsRecDays") } : {}),
      ...(numOrUndef("rsRecQuota") !== undefined ? { recordQuotaPct: numOrUndef("rsRecQuota") } : {}),
      enabled: Boolean($("rsRecEn")?.checked),
      overwrite: Boolean($("rsRecOverwrite")?.checked),
    },
    faceRecognition: { enabled: Boolean($("rsFaceEn")?.checked) },
    vehicleAnpr: { enabled: Boolean($("rsAnprEn")?.checked) },
    events: { motionEnabled: Boolean($("rsEvtMotion")?.checked) },
  };
  return patch;
}

async function saveInspectorSettings() {
  const uid = state.inspectedDeviceUid;
  if (!uid) return;
  const msgEl = $("inspectorMsg");
  if (msgEl) msgEl.textContent = `Queuing settings update for ${uid}...`;
  try {
    const res = await api(`/api/v1/devices/${encodeURIComponent(uid)}/settings`, {
      method: "PUT",
      body: { settings: buildInspectorSettingsPatch() },
    });
    setVal("rsMailPass", "");
    setVal("rsTgToken", "");
    if (msgEl) msgEl.textContent = res.message || `Settings update queued for ${uid}.`;
    showToast(`Settings queued for ${uid}`, "ok");
    await loadInspectorSettings(uid);
  } catch (err) {
    if (msgEl) msgEl.textContent = `Settings save error: ${err.message}`;
    showToast(err.message, "error");
  }
}

async function applyInspectorRawJson() {
  const uid = state.inspectedDeviceUid;
  if (!uid) return;
  const msgEl = $("inspectorMsg");
  let parsed;
  try {
    parsed = JSON.parse(String($("rsRawJson")?.value || ""));
  } catch {
    if (msgEl) msgEl.textContent = "Invalid JSON in Advanced Raw JSON Patch.";
    return;
  }
  try {
    const res = await api(`/api/v1/devices/${encodeURIComponent(uid)}/settings`, {
      method: "PUT",
      body: { settings: parsed },
    });
    if (msgEl) msgEl.textContent = res.message || `Raw JSON patch queued for ${uid}.`;
    showToast(`Raw settings patch queued for ${uid}`, "ok");
    await loadInspectorSettings(uid);
  } catch (err) {
    if (msgEl) msgEl.textContent = `Raw JSON error: ${err.message}`;
    showToast(err.message, "error");
  }
}

async function saveInspectorLicense() {
  const uid = state.inspectedDeviceUid;
  if (!uid) return;
  const msgEl = $("inspectorMsg");
  const mode = $("inspLicMode")?.value || "commercial_vms";
  const channels = Number($("inspLicChannels")?.value || 32);
  if (msgEl) msgEl.textContent = `Updating license for ${uid}...`;
  try {
    const res = await api("/api/v1/licenses/grant", {
      method: "POST",
      body: {
        deviceUid: uid,
        planCode: $("inspLicPlan")?.value || "1y",
        deploymentMode: mode,
        hardwareBinding: mode === "non_commercial_hardware" ? "hardware_locked" : "portable",
        durationDays: Number($("inspLicDays")?.value || 365),
        expiresAt: $("inspLicExpiresAt")?.value || "",
        status: $("inspLicStatus")?.value || "active",
        extendFromExisting: Boolean($("inspLicExtend")?.checked),
        entitlements: { vms_channels: channels, acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 },
      },
    });
    const pushedTxt = res.pushed_to_nvr ? " (pushed live via WSS)" : " (will sync on next heartbeat)";
    if (msgEl) msgEl.textContent = `License updated: ${res.license?.status}, ${channels} CH${pushedTxt}.`;
    showToast(`License updated for ${uid}`, "ok");
    await refreshAll();
    await openDeviceInspector({ device_uid: uid }, "licensing", { preserveForm: false });
  } catch (err) {
    if (msgEl) msgEl.textContent = `License error: ${err.message}`;
    showToast(err.message, "error");
  }
}

function switchSubTab(group, subtab) {
  if (!group || !subtab) return;
  document.querySelectorAll(`.subtab-btn[data-subtab-group="${group}"]`).forEach((b) => {
    b.classList.toggle("active", b.dataset.subtab === subtab);
  });
  document.querySelectorAll(`.subtab-pane[data-subtab-group="${group}"]`).forEach((p) => {
    p.classList.toggle("hidden", p.dataset.subtabPane !== subtab);
  });
}

function switchTab(tabId, subtabId = null) {
  const aliasMap = {
    nvrs: ["devices", "nvrs"],
    fleet: ["devices", "all"],
    users: ["admin", "users"],
    orgs: ["admin", "orgs"],
    security: ["admin", "security"],
    smtp: ["notifications", "email"],
    messaging: ["notifications", "messaging"],
  };
  const defaultSubs = {
    devices: "all",
    acs: "doors",
    licensing: "online",
    billing: "orders",
    notifications: "channels",
    admin: "users",
  };
  let resolvedTab = tabId;
  let resolvedSub = subtabId;
  if (aliasMap[tabId]) {
    [resolvedTab, resolvedSub] = aliasMap[tabId];
  }
  if (!resolvedTab) return;
  if (!resolvedSub && defaultSubs[resolvedTab]) resolvedSub = defaultSubs[resolvedTab];
  const targetPanel = $(`tab-${resolvedTab}`);
  if (!targetPanel) return;

  state.activeTab = resolvedTab;
  state.activeSubtab = resolvedSub || "";
  let activeLabel = "";

  document.querySelectorAll(".nav-btn").forEach((b) => {
    const tabMatch = b.dataset.tab === resolvedTab;
    const subMatch = b.dataset.subtab ? b.dataset.subtab === resolvedSub : true;
    const isMatch = tabMatch && subMatch;
    b.classList.toggle("active", isMatch);
    if (isMatch) {
      activeLabel = b.querySelector("span")?.textContent?.trim() || b.textContent.trim();
    }
  });

  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  targetPanel.classList.remove("hidden");
  if (activeLabel) $("tabTitle").textContent = activeLabel;

  if (resolvedSub) switchSubTab(resolvedTab, resolvedSub);
  if (resolvedTab === "notifications") refreshNotificationsConsole().catch(() => {});

  const bottomBtns = document.querySelectorAll("#mobileBottomNav .bottom-nav-btn");
  let matchedBottom = false;
  bottomBtns.forEach((b) => {
    const isMatch = b.dataset.tab === resolvedTab;
    b.classList.toggle("active", isMatch);
    if (isMatch) matchedBottom = true;
  });
  if (!matchedBottom) {
    const moreBtn = document.querySelector('#mobileBottomNav .bottom-nav-btn[data-action="open-menu"]');
    moreBtn?.classList.add("active");
  }

  closeDrawer();
  if (window.matchMedia("(max-width: 768px)").matches) {
    window.scrollTo({ top: 0, behavior: "instant" });
  }
}

function updateOrgLabel(orgId) {
  const org = state.orgs.find((o) => String(o.id) === String(orgId));
  const labelEl = $("sidebarOrgLabel");
  if (labelEl) {
    labelEl.textContent = org
      ? `${org.name} (${org.org_type})`
      : state.orgs.length > 1 || state.user?.role === "super_admin"
        ? `All Organizations (${state.orgs.length})`
        : "Platform Root";
  }
}

const BADGE_CLASS_MAP = {
  online: "ok",
  "online (wss relay)": "ok",
  bound: "ok",
  active: "ok",
  enabled: "ok",
  allow: "ok",
  present: "ok",
  offline: "danger",
  deny: "danger",
  absent: "danger",
  revoked: "danger",
  expired: "danger",
  suspended: "danger",
  ring: "warn",
  alert: "warn",
  late: "warn",
  unclaimed: "warn",
  "unclaimed (ready)": "warn",
  pending: "warn",
  off: "muted",
  "nvr / vms": "nvr",
  "ip camera": "info",
  "access controller": "info",
  "vdp door station": "info",
  "vdp indoor monitor": "info",
  "attendance terminal": "info",
  "super admin": "warn",
  "partner admin": "info",
  "org owner": "nvr",
  operator: "ok",
  viewer: "muted",
};

const ROLE_LABELS = {
  super_admin: "Super Admin",
  partner_admin: "Partner Admin",
  org_owner: "Org Owner",
  operator: "Operator",
  viewer: "Viewer",
};

const ACCESS_LABELS = {
  owner: "Owner",
  org_member: "Org",
  shared: "Shared",
  local_bookmark: "Local",
};

const PLAN_LABELS = {
  trial: "7-Day Trial",
  "1m": "1 Month",
  "3m": "3 Months",
  "6m": "6 Months",
  "1y": "1 Year",
  lifetime: "Lifetime",
  custom: "Custom",
};

const PLAN_DEFAULT_DAYS = {
  trial: 7,
  "1m": 30,
  "3m": 90,
  "6m": 180,
  "1y": 365,
};

function formatPlanLabel(code) {
  const key = String(code || "").trim().toLowerCase();
  return PLAN_LABELS[key] || (key ? key.toUpperCase() : "-");
}

function formatExpiryDate(expiresAt, isLifetime = false) {
  const raw = String(expiresAt || "").trim();
  if (isLifetime || raw.startsWith("2099")) return "Lifetime";
  return raw ? raw.slice(0, 10) : "-";
}

function computeRemainingDays(expiresAt, fallbackPlan = "1y") {
  const ms = Date.parse(expiresAt || "");
  if (!Number.isFinite(ms)) return PLAN_DEFAULT_DAYS[fallbackPlan] || 30;
  return Math.max(1, Math.min(3650, Math.ceil((ms - Date.now()) / 86400_000)));
}

function renderNvrOtaStatus() {
  const ota = state.nvrOta || {};
  const fmt = (entry) => entry?.bundle_ready
    ? `Commit ${entry.commit} · ${String(entry.updated_at || "").slice(0, 16).replace("T", " ")} · ${(Number(entry.size_bytes || 0) / (1024 * 1024)).toFixed(2)} MB`
    : (ota.githubProxyConfigured ? "Served via GitHub Private Proxy (ota-latest)" : "Not uploaded yet");
  if ($("otaWindowsStatus")) $("otaWindowsStatus").textContent = fmt(ota.windows);
  if ($("otaLinuxStatus")) $("otaLinuxStatus").textContent = fmt(ota.linux);
}

function formatRoleLabel(role) {
  return ROLE_LABELS[role] || String(role || "-");
}

function buildCellNode(rawValue) {
  if (rawValue instanceof Node) return rawValue;
  const text = String(rawValue ?? "");
  const badgeVariant = BADGE_CLASS_MAP[text.trim().toLowerCase()];
  if (!badgeVariant) return null;
  const span = document.createElement("span");
  span.className = `badge ${badgeVariant}`;
  span.textContent = text;
  return span;
}

async function api(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.actingOrgId) headers["X-Acting-Org-Id"] = state.actingOrgId;
  if (opts.body && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(url, { credentials: "same-origin", ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function renderTable(container, headers, rows, actionBuilder = null, emptyMessage = "No records yet.") {
  if (!container) return;
  container.textContent = "";
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = emptyMessage;
    container.appendChild(empty);
    return;
  }

  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const hr = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    hr.appendChild(th);
  }
  if (actionBuilder) {
    const th = document.createElement("th");
    th.textContent = "Action";
    hr.appendChild(th);
  }
  thead.appendChild(hr);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const row of rows) {
    const tr = document.createElement("tr");
    row.cells.forEach((cell, idx) => {
      const td = document.createElement("td");
      td.dataset.label = headers[idx] || "";
      const badge = buildCellNode(cell);
      if (badge) {
        td.appendChild(badge);
      } else {
        td.textContent = String(cell ?? "");
      }
      tr.appendChild(td);
    });
    if (actionBuilder) {
      const td = document.createElement("td");
      td.dataset.label = "Action";
      const btn = actionBuilder(row.raw);
      if (btn) {
        td.className = "cell-action";
        td.appendChild(btn);
      } else {
        td.className = "empty-action";
      }
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

function formatMinorPrice(minor, currency = "INR") {
  const zeroDec = ["JPY", "KRW", "VND"].includes(String(currency || "INR").toUpperCase());
  const amt = zeroDec ? Number(minor || 0) : Number(minor || 0) / 100;
  try {
    return new Intl.NumberFormat("en-IN", { style: "currency", currency: currency || "INR", maximumFractionDigits: zeroDec ? 0 : 2 }).format(amt);
  } catch {
    return `${currency} ${amt}`;
  }
}

function matchesDeviceFilter(d, filter) {
  if (state.siteFilter && d.site_id !== state.siteFilter) return false;
  if (filter === "all") return true;
  if (filter === "vdp") return String(d.device_category || "").startsWith("vdp");
  return d.device_category === filter;
}

async function openDeviceInspector(dev, initialTab = "overview", { preserveForm = false } = {}) {
  if (!dev) return;
  state.inspectedDeviceUid = dev.device_uid;
  const card = $("deviceInspectorCard");
  card.classList.remove("hidden");
  document.body.classList.add("modal-locked");
  if (!preserveForm) switchInspectorTab(initialTab);

  let details = null;
  try {
    details = await api(`/api/v1/devices/${encodeURIComponent(dev.device_uid)}/details`);
    if (details?.device) dev = details.device;
  } catch {}

  $("inspectorTitle").textContent = `${dev.device_uid}${dev.site_name ? ` · ${dev.site_name}` : ""}`;
  $("inspectorSub").textContent = `${dev.device_category} · ${dev.protocol} · ${dev.online ? "Online" : "Offline"}${dev.relay_connected ? " · P2P Relay Active" : ""}${dev.customer_company ? ` · ${dev.customer_company}` : ""}`;

  const consoleBtn = $("inspectorOpenConsoleBtn");
  if (dev.device_category === "nvr" && dev.claim_status !== "unclaimed") {
    consoleBtn.href = `/api/nvr/relay/${encodeURIComponent(dev.device_uid)}/`;
    consoleBtn.classList.remove("hidden");
  } else {
    consoleBtn.classList.add("hidden");
  }
  const renewBtn = $("inspectorRenewBtn");
  if (renewBtn) {
    renewBtn.href = `/activate?device_uid=${encodeURIComponent(dev.device_uid)}`;
  }
  const unbindBtn = $("inspectorUnbindBtn");
  if (unbindBtn) {
    unbindBtn.classList.toggle("hidden", dev.claim_status === "unclaimed");
  }
  const inspOtaSel = $("inspectorOtaSelect");
  const mainOtaSel = $("otaReleaseSelect");
  if (inspOtaSel) {
    const prevVal = inspOtaSel.value;
    inspOtaSel.textContent = "";
    const opts = mainOtaSel ? Array.from(mainOtaSel.options) : [];
    if (opts.length) {
      for (const o of opts) {
        const clone = document.createElement("option");
        clone.value = o.value;
        clone.textContent = o.textContent;
        inspOtaSel.appendChild(clone);
      }
      inspOtaSel.value = (prevVal && Array.from(inspOtaSel.options).some((o) => o.value === prevVal))
        ? prevVal
        : (mainOtaSel.value || inspOtaSel.options[0].value);
    } else {
      const empty = document.createElement("option");
      empty.value = "";
      empty.textContent = "No OTA package published yet";
      inspOtaSel.appendChild(empty);
    }
  }

  const siteSel = $("inspectorSiteSelect");
  if (siteSel) {
    siteSel.textContent = "";
    const noneOpt = document.createElement("option");
    noneOpt.value = "";
    noneOpt.textContent = "-- No Site Assigned --";
    siteSel.appendChild(noneOpt);
    for (const s of state.sites) {
      const opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = s.name;
      if (dev.site_id === s.id) opt.selected = true;
      siteSel.appendChild(opt);
    }
  }

  const fmtTs = (v) => (v ? String(v).replace("T", " ").slice(0, 19) : "-");
  const ownerSummary = dev.claim_status === "unclaimed"
    ? "Unclaimed"
    : ([dev.owner_name, dev.owner_email].filter(Boolean).join(" · ") || "Bound");
  const reportedParts = [];
  if (dev.reported_owner_email) reportedParts.push(dev.reported_owner_email);
  if (dev.reported_owner_phone) reportedParts.push(dev.reported_owner_phone);
  const reportedSummary = reportedParts.length ? reportedParts.join(" · ") : "-";
  const buildStr = `v${dev.firmware_version || "-"}${dev.nvr_commit ? ` (${dev.nvr_commit})` : ""}${dev.nvr_channel ? ` · ${dev.nvr_channel}` : ""}`;
  const hwShort = dev.hardware_id ? `${String(dev.hardware_id).slice(0, 12)}…` : "-";
  const otaStr = dev.ota_last_status
    ? `${dev.ota_last_status}${dev.ota_last_result ? ` — ${String(dev.ota_last_result).slice(0, 48)}` : ""}`
    : (dev.target_ota_release_id ? "Pinned (pending check-in)" : "-");

  const meta = $("inspectorMeta");
  meta.textContent = "";
  const items = [
    ["Status", `${dev.online ? "Online" : "Offline"}${dev.relay_connected ? " · WSS Relay" : ""}`, ""],
    ["Last Heartbeat", fmtTs(dev.last_heartbeat_at), ""],
    ["Claim / Verified Owner", ownerSummary, ""],
    ["NVR Reported Email / Mobile", reportedSummary, Array.isArray(dev.reported_registered_emails) ? dev.reported_registered_emails.join(", ") : ""],
    ["LAN / VPN IP", `${dev.lan_ip || "-"} / ${dev.vpn_ip || "-"}`, ""],
    ["Health (CPU / RAM / Disk)", `${dev.cpu_pct ?? "-"}% / ${dev.ram_pct ?? "-"}% / ${dev.disk_used_pct ?? "-"}%${dev.cpu_temp_c != null ? ` (${dev.cpu_temp_c}°C)` : ""}`, ""],
    ["Cameras", `${dev.online_cameras || 0} online / ${dev.total_cameras || dev.camera_count || 0} total`, ""],
    ["Build / Commit / Channel", buildStr, ""],
    ["License / Channels", `${dev.license_status || "-"} (${dev.channel_limit || 32} CH)`, ""],
    ["Expiry", dev.license_expires_at ? dev.license_expires_at.slice(0, 10) : "-", ""],
    ["Hardware ID", hwShort, dev.hardware_id || ""],
    ["Last OTA Status", otaStr, dev.ota_last_result || ""],
  ];
  for (const [k, v, titleTxt] of items) {
    const cell = document.createElement("div");
    cell.className = "inspector-cell";
    if (titleTxt) cell.title = titleTxt;
    const lbl = document.createElement("div");
    lbl.className = "small muted";
    lbl.textContent = k;
    const val = document.createElement("strong");
    val.textContent = v;
    cell.append(lbl, val);
    meta.appendChild(cell);
  }

  const camsWrap = $("inspectorCamerasWrap");
  const camsBox = $("inspectorCameras");
  camsBox.textContent = "";
  if (Array.isArray(dev.cached_cameras) && dev.cached_cameras.length) {
    camsWrap.classList.remove("hidden");
    for (const c of dev.cached_cameras) {
      const chip = document.createElement("div");
      chip.className = "cam-chip";
      chip.textContent = `CH${c.channel || 1} · ${c.name || c.id} (${c.online ? "Online" : "Offline"})`;
      camsBox.appendChild(chip);
    }
  } else {
    camsWrap.classList.add("hidden");
  }

  if ($("inspectorCmdsTable")) {
    const cmdRows = [
      ...(details?.commands || []).map((c) => ({ raw: c, cells: ["Cmd", c.command_type, c.status, c.result || "-", fmtTs(c.created_at)] })),
      ...(details?.backups || []).map((b) => ({ raw: b, cells: ["Backup", `#${b.id}`, `${b.size_bytes} B`, "Encrypted", fmtTs(b.created_at)] })),
    ];
    renderTable($("inspectorCmdsTable"), ["Type", "Action", "Status", "Detail", "Time"], cmdRows.slice(0, 12), null, "No commands or backups yet.");
  }
  if ($("inspectorAlertsTable")) {
    renderTable(
      $("inspectorAlertsTable"),
      ["Category", "Outcome", "Mode", "Time"],
      (details?.alerts || []).slice(0, 10).map((a) => ({
        raw: a,
        cells: [a.event_category || "alert", a.outcome || "-", a.verify_mode || "-", fmtTs(a.occurred_at)],
      })),
      null,
      "No recent alerts for this device."
    );
  }

  if (!preserveForm) {
    populateInspectorLicensing(dev, details?.license || null);
    $("inspectorMsg").textContent = "";
  }
}

async function sendDeviceCmd(deviceUid, commandType) {
  const msgEl = $("inspectorMsg");
  if (msgEl) msgEl.textContent = `Dispatching ${commandType} to ${deviceUid}...`;
  try {
    const res = await api("/api/v1/devices/command", {
      method: "POST",
      body: { deviceUid, commandType },
    });
    if (msgEl) msgEl.textContent = `Queued ${commandType} (${res.command?.id?.slice(0, 8)}).`;
  } catch (err) {
    if (msgEl) msgEl.textContent = err.message;
  }
}

function renderUnifiedFleetTable() {
  const filtered = state.devices.filter((d) => matchesDeviceFilter(d, state.deviceFilter));
  if ($("fleetCountBadge")) {
    $("fleetCountBadge").textContent = `${filtered.length} of ${state.devices.length} device(s)`;
  }
  renderTable(
    $("devicesTable"),
    ["Device UID", "Site / Name", "Type", "Protocol", "Connectivity", "License / CH", "Claim"],
    filtered.map((d) => ({
      raw: d,
      cells: [
        d.device_uid,
        d.site_name || "-",
        d.device_category,
        d.protocol,
        `${d.online ? "Online" : "Offline"}${d.relay_connected ? " · P2P" : ""}`,
        `${d.license_status || "active"} (${d.channel_limit || 32} CH)`,
        d.claim_status === "unclaimed" ? "Unclaimed" : "Bound",
      ],
    })),
    (d) => {
      const wrap = document.createElement("div");
      wrap.className = "row-gap";

      const ctrlBtn = document.createElement("button");
      ctrlBtn.type = "button";
      ctrlBtn.className = "btn primary sm";
      ctrlBtn.textContent = "Control";
      ctrlBtn.addEventListener("click", () => openDeviceInspector(d, "overview"));
      wrap.appendChild(ctrlBtn);

      if (d.device_category === "nvr") {
        const setBtn = document.createElement("button");
        setBtn.type = "button";
        setBtn.className = "btn secondary sm";
        setBtn.textContent = "⚙ Settings";
        setBtn.addEventListener("click", () => openDeviceInspector(d, "settings"));
        wrap.appendChild(setBtn);

        const licBtn = document.createElement("button");
        licBtn.type = "button";
        licBtn.className = "btn secondary sm";
        licBtn.textContent = "License";
        licBtn.addEventListener("click", () => openDeviceInspector(d, "licensing"));
        wrap.appendChild(licBtn);
      }

      if (d.claim_status !== "unclaimed") {
        const unbindBtn = document.createElement("button");
        unbindBtn.type = "button";
        unbindBtn.className = "btn secondary sm";
        unbindBtn.textContent = "Unbind";
        unbindBtn.addEventListener("click", async () => {
          await api("/api/v1/devices/unbind", { method: "POST", body: { device_uid: d.device_uid } });
          await refreshAll();
        });
        wrap.appendChild(unbindBtn);
      }
      return wrap;
    }
  );
}

function formatConnectionStatus(d) {
  if (d.relay_connected) return "Online (WSS Relay)";
  return d.online ? "Online" : "Offline";
}

function buildTextStack(primaryText, secondaryText = "") {
  const wrap = document.createElement("div");
  wrap.className = "cell-stack";
  const main = document.createElement("span");
  main.textContent = primaryText || "-";
  wrap.appendChild(main);
  if (secondaryText) {
    const sub = document.createElement("span");
    sub.className = "cell-sub";
    sub.textContent = secondaryText;
    wrap.appendChild(sub);
  }
  return wrap;
}

function buildNvrUsersNode(dev) {
  if (dev.claim_status === "unclaimed") {
    const sub = dev.reported_owner_email
      ? `Reported: ${dev.reported_owner_email}${dev.reported_owner_phone ? ` · ${dev.reported_owner_phone}` : ""}`
      : "Ready to bind via Claim Form";
    return buildTextStack("Unclaimed", sub);
  }
  const connected = Array.isArray(dev.connected_users) ? dev.connected_users : [];
  const ownerPrimary = dev.owner_name || dev.owner_email || connected[0]?.full_name || connected[0]?.email || "-";
  const extras = [];
  if (dev.owner_email && dev.owner_name && dev.owner_email !== dev.owner_name) {
    extras.push(dev.owner_email);
  }
  const others = connected.filter((u) => u.email !== dev.owner_email);
  if (others.length) {
    extras.push(`+${others.length} linked: ${others.slice(0, 2).map((u) => u.email).join(", ")}`);
  }
  return buildTextStack(ownerPrimary, extras.join(" · "));
}

function buildUserNvrsNode(user) {
  const nvrs = Array.isArray(user.linked_nvrs) ? user.linked_nvrs : [];
  if (!nvrs.length) {
    const none = document.createElement("span");
    none.className = "cell-sub";
    none.textContent = "No NVR connected";
    return none;
  }
  const list = document.createElement("div");
  list.className = "chip-list";
  for (const nvr of nvrs) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = `nvr-chip ${nvr.online ? "is-online" : "is-offline"}`;
    chip.title = `${nvr.device_uid} — ${nvr.site_name || nvr.device_uid} (${nvr.relay_connected ? "WSS Relay Online" : nvr.online ? "Online" : "Offline"})`;
    chip.addEventListener("click", () => {
      state.nvrSearch = nvr.device_uid;
      state.nvrFilter = "all";
      const searchEl = $("nvrSearchInput");
      const filterEl = $("nvrStatusFilter");
      if (searchEl) searchEl.value = nvr.device_uid;
      if (filterEl) filterEl.value = "all";
      switchTab("devices", "nvrs");
      renderNvrsSection();
    });

    const dot = document.createElement("span");
    dot.className = "chip-dot";
    const uidSpan = document.createElement("span");
    const siteTag = nvr.site_name && nvr.site_name !== nvr.device_uid ? ` (${nvr.site_name})` : "";
    const roleTag = ACCESS_LABELS[nvr.access_type] || "";
    uidSpan.textContent = `${nvr.device_uid}${siteTag}${roleTag ? ` · ${roleTag}` : ""}`;
    chip.append(dot, uidSpan);
    list.appendChild(chip);
  }
  return list;
}

function renderNvrsSection() {
  const nvrs = state.devices.filter((d) => d.device_category === "nvr");
  const q = state.nvrSearch.trim().toLowerCase();
  const mode = state.nvrFilter;
  const filtered = nvrs.filter((d) => {
    if (mode === "online" && !d.online) return false;
    if (mode === "claimed" && d.claim_status === "unclaimed") return false;
    if (mode === "unclaimed" && d.claim_status !== "unclaimed") return false;
    if (!q) return true;
    const userText = (d.connected_users || []).map((u) => `${u.full_name} ${u.email}`).join(" ");
    const hay = `${d.device_uid} ${d.site_name || ""} ${d.org_name || ""} ${d.owner_name || ""} ${d.owner_email || ""} ${d.reported_owner_email || ""} ${d.reported_owner_phone || ""} ${d.nvr_commit || ""} ${d.license_status || ""} ${d.lan_ip || ""} ${d.vpn_ip || ""} ${userText}`.toLowerCase();
    return hay.includes(q);
  });

  renderTable(
    $("nvrsTable"),
    ["NVR UID", "Site / Name", "Owner / Reported Email", "Connection", "License / Build", "LAN IP / Cameras"],
    filtered.map((d) => ({
      raw: d,
      cells: [
        d.device_uid,
        buildTextStack(d.site_name || d.device_uid, d.org_name || "-"),
        buildNvrUsersNode(d),
        buildTextStack(formatConnectionStatus(d), d.claim_status === "unclaimed" ? "Unclaimed" : "Bound"),
        buildTextStack(
          `${d.license_status || "-"} (${d.channel_limit || 32} CH)`,
          `v${d.firmware_version || "-"}${d.nvr_commit ? ` (${d.nvr_commit})` : ""}`
        ),
        buildTextStack(d.lan_ip || d.vpn_ip || "-", `${d.camera_count || 0} cam (${d.online_cameras || 0} online)`),
      ],
    })),
    (d) => {
      const wrap = document.createElement("div");
      wrap.className = "action-group";

      const ctrlBtn = document.createElement("button");
      ctrlBtn.type = "button";
      ctrlBtn.className = "btn primary sm";
      ctrlBtn.textContent = "Details";
      ctrlBtn.addEventListener("click", () => openDeviceInspector(d, "overview"));
      wrap.appendChild(ctrlBtn);

      const setBtn = document.createElement("button");
      setBtn.type = "button";
      setBtn.className = "btn secondary sm";
      setBtn.textContent = "Settings";
      setBtn.addEventListener("click", () => openDeviceInspector(d, "settings"));
      wrap.appendChild(setBtn);

      const licBtn = document.createElement("button");
      licBtn.type = "button";
      licBtn.className = "btn secondary sm";
      licBtn.textContent = "License";
      licBtn.addEventListener("click", () => openDeviceInspector(d, "licensing"));
      wrap.appendChild(licBtn);

      if (d.claim_status === "unclaimed") {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn primary sm";
        b.textContent = "Bind / Claim";
        b.addEventListener("click", () => {
          const form = $("claimNvrForm");
          if (!form) return;
          const uidInput = form.querySelector('input[name="device_uid"]');
          const codeInput = form.querySelector('input[name="verify_code"]');
          if (uidInput) uidInput.value = d.device_uid;
          openModal("modalBindNvr", `Bind NVR · ${d.device_uid}`);
          codeInput?.focus();
        });
        wrap.appendChild(b);
        return wrap;
      }
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn secondary sm";
      b.textContent = "Unbind";
      b.addEventListener("click", async () => {
        try {
          await api("/api/v1/devices/unbind", { method: "POST", body: { device_uid: d.device_uid } });
          showToast(`Unbound ${d.device_uid}`, "ok");
          await refreshAll();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
      wrap.appendChild(b);
      return wrap;
    },
    "No NVRs match the current filter."
  );
}

function renderUsersSection() {
  const q = state.userSearch.trim().toLowerCase();
  const filtered = state.users.filter((u) => {
    if (!q) return true;
    const nvrText = (u.linked_nvrs || []).map((n) => `${n.device_uid} ${n.site_name || ""}`).join(" ");
    const hay = `${u.full_name || ""} ${u.email || ""} ${u.role || ""} ${u.org_name || ""} ${nvrText}`.toLowerCase();
    return hay.includes(q);
  });

  const isAdmin = ["super_admin", "partner_admin", "org_owner"].includes(state.user?.role);
  renderTable(
    $("usersTable"),
    ["Full Name", "Email & OTP Contacts", "Role", "Organization", "Connected NVR(s)", "Status", "MFA"],
    filtered.map((u) => {
      const contactParts = [u.phone ? `Mob: ${u.phone}` : "", u.telegram_chat_id ? `TG: ${u.telegram_chat_id}` : ""].filter(Boolean).join(" · ");
      return {
        raw: u,
        cells: [
          u.full_name || "-",
          buildTextStack(u.email, contactParts || "Email only"),
          formatRoleLabel(u.role),
          u.org_name || "-",
          buildUserNvrsNode(u),
          u.status === "pending_verification" ? "Pending" : (u.status === "active" ? "Active" : "Suspended"),
          u.mfa_enabled ? "Enabled" : "Off",
        ],
      };
    }),
    isAdmin ? (u) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn secondary sm";
      b.textContent = "Contacts";
      b.addEventListener("click", () => {
        if ($("editContactUserId")) $("editContactUserId").value = u.id;
        if ($("editContactUserLabel")) $("editContactUserLabel").textContent = `${u.full_name || u.email} (${u.email})`;
        if ($("editContactPhone")) $("editContactPhone").value = u.phone || "";
        if ($("editContactTelegram")) $("editContactTelegram").value = u.telegram_chat_id || "";
        if ($("editContactMsg")) $("editContactMsg").textContent = "";
        openModal("modalUserContacts", `OTP Contacts · ${u.email}`);
      });
      return b;
    } : null,
    "No users match the current filter."
  );

  const dl = $("shareUserList");
  if (dl) {
    dl.textContent = "";
    for (const u of state.users) {
      if (u.status !== "active") continue;
      const opt = document.createElement("option");
      opt.value = u.email;
      opt.textContent = `${u.full_name || u.email} (${u.org_name || u.role})`;
      dl.appendChild(opt);
    }
  }
}

function renderOtherDevicesSection() {
  const others = state.devices.filter((d) => d.device_category !== "nvr");
  const q = state.otherSearch.trim().toLowerCase();
  const cat = state.otherCategory;
  const filtered = others.filter((d) => {
    if (cat !== "all" && d.device_category !== cat) return false;
    if (!q) return true;
    const hay = `${d.device_uid} ${d.category_label || d.device_category} ${d.protocol || ""} ${d.org_name || ""} ${d.hardware_id || ""}`.toLowerCase();
    return hay.includes(q);
  });

  renderTable(
    $("otherDevicesTable"),
    ["Device UID", "Device Type", "Protocol", "Organization", "Status", "Claim Status", "Hardware ID"],
    filtered.map((d) => ({
      raw: d,
      cells: [
        d.device_uid,
        d.category_label || d.device_category,
        d.protocol,
        d.org_name || "-",
        formatConnectionStatus(d),
        d.claim_status === "unclaimed" ? "Unclaimed (Ready)" : "Bound",
        d.hardware_id || "-",
      ],
    })),
    (d) => {
      if (d.claim_status === "unclaimed") return null;
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn secondary sm";
      b.textContent = "Unbind";
      b.addEventListener("click", async () => {
        try {
          await api("/api/v1/devices/unbind", { method: "POST", body: { device_uid: d.device_uid } });
          showToast(`Unbound ${d.device_uid}`, "ok");
          await refreshAll();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
      return b;
    },
    "No non-NVR hardware registered yet."
  );
}

async function refreshAll() {
  const refreshBtn = $("refreshAllBtn");
  if (refreshBtn) {
    refreshBtn.disabled = true;
    refreshBtn.textContent = "Refreshing...";
  }
  try {
    const [devs, sitesRes, usrs, doors, vdp, lics, offKeys, shares, shareInvs, grantsRes, handoversRes, unbindReqsRes, creditsRes, migsRes, otaRes, rulesRes, orgsRes, logs, evs] = await Promise.all([
      api("/api/v1/devices"),
      api("/api/v1/sites").catch(() => ({ sites: [] })),
      api("/api/v1/users").catch(() => ({ users: [] })),
      api("/api/v1/acs/doors"),
      api("/api/v1/vdp/calls"),
      api("/api/v1/licenses"),
      api("/api/v1/licenses/offline-keys").catch(() => ({ keys: [] })),
      api("/api/v1/shares").catch(() => ({ shares: [] })),
      api("/api/v1/shares/invites").catch(() => ({ invites: [] })),
      api("/api/v1/partner-grants").catch(() => ({ grants: [] })),
      api("/api/v1/devices/handovers").catch(() => ({ handovers: [] })),
      api("/api/v1/devices/unbind-requests").catch(() => ({ requests: [] })),
      api("/api/v1/partners/credits").catch(() => ({ wallets: [] })),
      api("/api/v1/licenses/migrations").catch(() => ({ migrations: [] })),
      api("/api/v1/ota/releases").catch(() => ({ releases: [] })),
      api("/api/v1/acs/linkage-rules").catch(() => ({ rules: [] })),
      api("/api/v1/orgs").catch(() => ({ organizations: [] })),
      api("/api/v1/audit-logs"),
      api("/api/v1/events"),
    ]);

    state.devices = devs.devices || [];
    state.sites = sitesRes.sites || [];
    if (orgsRes?.organizations?.length) state.orgs = orgsRes.organizations;
    state.users = usrs.users || [];
    state.licenses = lics.licenses || [];
    state.offlineKeys = offKeys.keys || [];
    state.nvrOta = otaRes?.nvrOta || null;

    const nvrs = state.devices.filter((d) => d.device_category === "nvr");
    const otherDevices = state.devices.filter((d) => d.device_category !== "nvr");
    const onlineNvrsCount = nvrs.filter((d) => d.online || d.relay_connected).length;
    const unclaimedNvrsCount = nvrs.filter((d) => d.claim_status === "unclaimed").length;
    const usersWithNvrCount = state.users.filter((u) => (u.linked_nvrs || []).length > 0).length;
    const activeVdpCalls = (vdp.calls || []).filter((c) => c.status === "ring").length;
    const activeLicCount = state.licenses.filter((l) => l.status === "active").length;

    const setBadge = (name, val) => {
      document.querySelectorAll(`[data-badge="${name}"]`).forEach((el) => { el.textContent = String(val); });
    };
    setBadge("devices", state.devices.length);
    setBadge("nvrs", nvrs.length);
    setBadge("other", otherDevices.length);
    setBadge("users", state.users.length);
    if ($("navCountDevices")) $("navCountDevices").textContent = String(state.devices.length);
    if ($("fleetTabCount")) $("fleetTabCount").textContent = String(state.devices.length);
    if ($("navCountNvrs")) $("navCountNvrs").textContent = String(nvrs.length);
    if ($("navCountUsers")) $("navCountUsers").textContent = String(state.users.length);
    if ($("navCountOther")) $("navCountOther").textContent = String(otherDevices.length);

    const siteFilterEl = $("fleetSiteFilter");
    if (siteFilterEl) {
      const prev = state.siteFilter;
      siteFilterEl.textContent = "";
      const allOpt = document.createElement("option");
      allOpt.value = "";
      allOpt.textContent = "All Sites";
      siteFilterEl.appendChild(allOpt);
      for (const s of state.sites) {
        const opt = document.createElement("option");
        opt.value = s.id;
        opt.textContent = s.name;
        if (s.id === prev) opt.selected = true;
        siteFilterEl.appendChild(opt);
      }
    }

    const kpis = [
      { label: "NVRs & iVMS", val: nvrs.length, sub: `${onlineNvrsCount} online · ${unclaimedNvrsCount} unclaimed`, tab: "devices", subtab: "nvrs" },
      { label: "Portal Users", val: state.users.length, sub: `${usersWithNvrCount} connected to NVR`, tab: "admin", subtab: "users" },
      { label: "Unified Fleet", val: state.devices.length, sub: `${otherDevices.length} Cameras / ACS / VDP`, tab: "devices", subtab: "all" },
      { label: "Access Doors", val: (doors.doors || []).length, sub: `${activeVdpCalls} active VDP calls`, tab: "acs", subtab: "doors" },
      { label: "Active Licenses", val: activeLicCount, sub: `${state.offlineKeys.length} offline keys`, tab: "licensing", subtab: "online" },
      { label: "Audit Entries", val: (logs.logs || []).length, sub: `${(evs.events || []).length} security events`, tab: "admin", subtab: "security" },
    ];
    const kpiWrap = $("overviewKpis");
    kpiWrap.textContent = "";
    for (const kpi of kpis) {
      const box = document.createElement("button");
      box.type = "button";
      box.className = "kpi-box clickable";
      box.addEventListener("click", () => switchTab(kpi.tab, kpi.subtab));
      const t = document.createElement("div");
      t.className = "muted small";
      t.textContent = kpi.label;
      const v = document.createElement("div");
      v.className = "kpi-val";
      v.textContent = String(kpi.val);
      const s = document.createElement("div");
      s.className = "kpi-sub";
      s.textContent = kpi.sub;
      box.append(t, v, s);
      kpiWrap.appendChild(box);
    }

    if ($("overviewDeviceSummaryTable")) {
      renderTable(
        $("overviewDeviceSummaryTable"),
        ["Device UID", "Site", "Category", "Status", "Cameras / CH", "License"],
        state.devices.slice(0, 20).map((d) => ({
          raw: d,
          cells: [
            d.device_uid,
            d.site_name || "-",
            d.category_label || d.device_category,
            `${d.online ? "Online" : "Offline"}${d.relay_connected ? " (Relay)" : ""}`,
            `${d.online_cameras || 0}/${d.total_cameras || d.channel_limit || 0}`,
            `${d.license_status || "active"}`,
          ],
        })),
        (d) => {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn secondary sm";
          b.textContent = "Manage";
          b.addEventListener("click", () => {
            switchTab("devices", "all");
            openDeviceInspector(d);
          });
          return b;
        }
      );
    }

    if ($("sitesTable")) {
      const countBySite = new Map();
      for (const d of state.devices) {
        if (!d.site_id) continue;
        countBySite.set(d.site_id, (countBySite.get(d.site_id) || 0) + 1);
      }
      renderTable(
        $("sitesTable"),
        ["Site / Branch", "Address", "Timezone", "Assigned Devices", "Created"],
        state.sites.map((s) => ({
          raw: s,
          cells: [s.name, s.address || "-", s.timezone || "Asia/Kolkata", `${countBySite.get(s.id) || 0} device(s)`, String(s.created_at || "").slice(0, 10)],
        })),
        (s) => {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn secondary sm";
          b.textContent = "Filter Fleet";
          b.addEventListener("click", () => {
            state.siteFilter = s.id;
            if ($("fleetSiteFilter")) $("fleetSiteFilter").value = s.id;
            switchTab("devices", "all");
            renderUnifiedFleetTable();
          });
          return b;
        },
        "No sites or branches created yet."
      );
    }

    renderNvrsSection();
    renderUsersSection();
    renderOtherDevicesSection();
    renderUnifiedFleetTable();
    if (state.inspectedDeviceUid) {
      const updatedDev = state.devices.find((d) => d.device_uid === state.inspectedDeviceUid);
      if (updatedDev) openDeviceInspector(updatedDev, state.inspectorTab || "overview", { preserveForm: true });
    }

    const populateDeviceSelect = (el, blankLabel = "") => {
      if (!el) return;
      const prev = el.value;
      el.textContent = "";
      if (blankLabel) {
        const b = document.createElement("option");
        b.value = "";
        b.textContent = blankLabel;
        el.appendChild(b);
      }
      for (const d of state.devices) {
        const opt = document.createElement("option");
        opt.value = d.id;
        opt.textContent = `${d.device_uid} · ${d.site_name || d.category_label || d.device_category}`;
        if (d.id === prev) opt.selected = true;
        el.appendChild(opt);
      }
    };
    populateDeviceSelect($("doorDeviceSelect"));
    populateDeviceSelect($("shareDeviceSelect"));
    renderShareChannelPicker();
    populateDeviceSelect($("linkageSourceDevice"), "Any Device in Org");
    populateDeviceSelect($("linkageTargetDevice"), "-- Select Target Device --");

    const grantSel = $("grantDeviceSelect");
    const offSel = $("offlineDeviceSelect");
    if (grantSel) {
      const prevGrant = grantSel.value;
      grantSel.textContent = "";
      const blank = document.createElement("option");
      blank.value = "";
      blank.textContent = "-- Select device (or enter UID below) --";
      grantSel.appendChild(blank);
      for (const d of state.devices) {
        const opt = document.createElement("option");
        opt.value = d.id;
        opt.dataset.uid = d.device_uid;
        opt.dataset.hw = d.hardware_id || "";
        opt.textContent = `${d.device_uid} · ${d.site_name || d.device_category} (${d.claim_status})`;
        if (d.id === prevGrant) opt.selected = true;
        grantSel.appendChild(opt);
      }
    }
    if (offSel) {
      const prevOff = offSel.value;
      offSel.textContent = "";
      const blank = document.createElement("option");
      blank.value = "";
      blank.textContent = "-- Select device to auto-fill Hardware ID --";
      offSel.appendChild(blank);
      for (const d of state.devices) {
        const opt = document.createElement("option");
        opt.value = d.device_uid;
        opt.dataset.hw = d.hardware_id || "";
        opt.textContent = `${d.device_uid}${d.hardware_id ? ` · ${d.hardware_id.slice(0, 12)}...` : " (no Hardware ID)"}`;
        if (d.device_uid === prevOff) opt.selected = true;
        offSel.appendChild(opt);
      }
    }

    renderTable(
      $("doorsTable"),
      ["Door Name", "Index", "Mode", "Multi-Card", "SIP Ext"],
      (doors.doors || []).map((d) => ({ raw: d, cells: [d.door_name, d.door_index, d.door_mode, d.multi_card_count, d.sip_extension || "-"] })),
      (door) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn primary sm";
        b.textContent = "Remote Unlock";
        b.addEventListener("click", async () => {
          try {
            await api(`/api/v1/acs/doors/${encodeURIComponent(door.id)}/unlock`, { method: "POST", body: { cmd: "open" } });
            $("acsStatusText").textContent = `Unlocked door: ${door.door_name}`;
            showToast(`Unlocked ${door.door_name}`, "ok");
            await refreshAll();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
        return b;
      }
    );

    renderTable(
      $("vdpCallsTable"),
      ["Call ID", "Caller", "Callee", "Status", "Started"],
      (vdp.calls || []).map((c) => ({
        raw: c,
        cells: [c.id, c.caller_ext, c.callee_ext, c.status, c.started_at],
      })),
      (call) => {
        if (call.status !== "ring") return null;
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn primary sm";
        b.textContent = "Unlock Door";
        b.addEventListener("click", async () => {
          await api(`/api/v1/vdp/calls/${encodeURIComponent(call.id)}/unlock`, { method: "POST", body: {} });
          await refreshAll();
        });
        return b;
      }
    );

    const devById = new Map(state.devices.map((d) => [d.id, d]));
    const isAdmin = ["super_admin", "partner_admin"].includes(state.user?.role);
    renderTable(
      $("licensesTable"),
      ["Device UID", "Edition / Lock", "Plan", "Channels", "Status", "Expires"],
      state.licenses.map((l) => {
        const dev = devById.get(l.device_id);
        const mode = l.deployment_mode || l.entitlements_json?.deployment_mode || "commercial_vms";
        const modeText = mode === "non_commercial_hardware" ? "Hardware NVR (Locked)" : "Commercial VMS (Floating)";
        return {
          raw: l,
          cells: [
            buildTextStack(dev?.device_uid || l.device_uid || l.device_id, l.site_name || dev?.site_name || l.org_name || ""),
            modeText,
            formatPlanLabel(l.plan_code),
            `${Number(l.vms_channels || l.entitlements_json?.vms_channels || 32)} CH`,
            String(l.effective_status || l.status || "active").toUpperCase(),
            formatExpiryDate(l.expires_at, l.is_lifetime),
          ],
        };
      }),
      (l) => {
        const dev = devById.get(l.device_id);
        const wrap = document.createElement("div");
        wrap.className = "row-gap";
        if (dev?.device_uid) {
          const upgLink = document.createElement("a");
          upgLink.className = "btn secondary sm";
          upgLink.href = `/activate?device_uid=${encodeURIComponent(dev.device_uid)}&channels=${encodeURIComponent(String(l.entitlements_json?.vms_channels || 8))}`;
          upgLink.target = "_blank";
          upgLink.rel = "noopener";
          upgLink.textContent = "Upgrade / Renew";
          wrap.appendChild(upgLink);
        }
        if (isAdmin) {
          const nextStatus = l.status === "active" ? "suspended" : "active";
          const stBtn = document.createElement("button");
          stBtn.type = "button";
          stBtn.className = l.status === "active" ? "btn danger sm" : "btn primary sm";
          stBtn.textContent = l.status === "active" ? "Suspend" : "Reactivate";
          stBtn.addEventListener("click", async () => {
            await api(`/api/v1/licenses/${encodeURIComponent(l.id)}/status`, { method: "POST", body: { status: nextStatus } });
            showToast(`License updated to ${nextStatus}`, nextStatus === "active" ? "ok" : "info");
            await refreshAll();
          });
          wrap.appendChild(stBtn);
          const migBtn = document.createElement("button");
          migBtn.type = "button";
          migBtn.className = "btn secondary sm";
          migBtn.textContent = "Migrate HW";
          migBtn.addEventListener("click", async () => {
            const newHw = window.prompt(`Enter new Hardware ID (>=16 chars) for ${l.device_uid || l.id}:`);
            if (!newHw || newHw.trim().length < 16) return;
            await api(`/api/v1/licenses/${encodeURIComponent(l.id)}/migrate-hardware`, { method: "POST", body: { newHardwareId: newHw.trim(), mode: "online", reason: "Console migration" } });
            showToast("License hardware ID migrated", "ok");
            await refreshAll();
          });
          wrap.appendChild(migBtn);
        }
        return wrap.childNodes.length ? wrap : null;
      },
      "No cloud licenses issued in this scope yet."
    );

    if ($("partnerWalletsTable")) {
      const orgNameById = new Map(state.orgs.map((o) => [o.id, o.name]));
      renderTable(
        $("partnerWalletsTable"),
        ["Partner Org", "Channel Credits", "Door Credits", "AI Credits"],
        (creditsRes?.wallets || []).map((w) => ({
          raw: w,
          cells: [orgNameById.get(w.partner_org_id) || w.partner_org_id, w.channel_credits || 0, w.door_credits || 0, w.ai_credits || 0],
        })),
        null,
        "No partner credit pools provisioned yet."
      );
    }

    if ($("hwMigrationsTable")) {
      renderTable(
        $("hwMigrationsTable"),
        ["Device UID", "Mode", "New Hardware", "Status"],
        (migsRes?.migrations || []).map((m) => ({
          raw: m,
          cells: [m.device_uid, m.mode, String(m.new_hardware_id || "").slice(0, 12) + "…", m.status],
        })),
        state.user?.role === "super_admin" ? (m) => {
          if (m.status !== "pending") return null;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn primary sm";
          b.textContent = "Approve Reset";
          b.addEventListener("click", async () => {
            await api(`/api/v1/licenses/migrations/${encodeURIComponent(m.id)}/resolve`, { method: "POST", body: { action: "approve" } });
            showToast("Dead-server migration approved", "ok");
            await refreshAll();
          });
          return b;
        } : null,
        "No hardware migrations recorded."
      );
    }

    if ($("handoversTable")) {
      renderTable(
        $("handoversTable"),
        ["Customer Email", "Devices", "Grant Scope", "Status"],
        (handoversRes?.handovers || []).map((h) => ({
          raw: h,
          cells: [h.customer_email, (h.device_ids_json || []).length, h.requested_grant_scope || "None", h.status],
        })),
        (h) => {
          if (h.status !== "pending" || String(state.user?.email || "").toLowerCase() !== h.customer_email) return null;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn primary sm";
          b.textContent = "Accept Site";
          b.addEventListener("click", async () => {
            await api("/api/v1/devices/handovers/accept", { method: "POST", body: { handoverId: h.id, approveMaintenanceGrant: true } });
            showToast("Site handover accepted", "ok");
            await refreshAll();
          });
          return b;
        },
        "No site handovers pending."
      );
    }

    if ($("unbindRequestsTable")) {
      renderTable(
        $("unbindRequestsTable"),
        ["Device UID", "Requester", "Reason", "Status"],
        (unbindReqsRes?.requests || []).map((r) => ({
          raw: r,
          cells: [r.device_uid, r.requester_email, r.reason || "-", r.status],
        })),
        (r) => {
          if (r.status !== "pending" || !["super_admin", "org_owner"].includes(state.user?.role)) return null;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn danger sm";
          b.textContent = "Approve Unbind";
          b.addEventListener("click", async () => {
            await api(`/api/v1/devices/unbind-requests/${encodeURIComponent(r.id)}/resolve`, { method: "POST", body: { action: "approve" } });
            showToast("Unbind request approved", "ok");
            await refreshAll();
          });
          return b;
        },
        "No unbind requests."
      );
    }

    if ($("offlineKeysTable")) {
      renderTable(
        $("offlineKeysTable"),
        ["Device UID", "Hardware ID", "Plan", "Mode", "Status", "Expires", "Preview"],
        state.offlineKeys.map((k) => ({
          raw: k,
          cells: [
            k.device_uid || "-",
            k.hardware_id,
            formatPlanLabel(k.plan_code),
            k.deployment_mode === "non_commercial_hardware" ? "Locked" : "Portable",
            k.status || "active",
            formatExpiryDate(k.expires_at, String(k.plan_code || "").toLowerCase() === "lifetime"),
            k.key_preview || "-",
          ],
        })),
        isAdmin ? (k) => {
          if (k.status === "revoked") return null;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn danger sm";
          b.textContent = "Revoke Key";
          b.addEventListener("click", async () => {
            if (!window.confirm(`Revoke offline key ${k.jti}?`)) return;
            await api(`/api/v1/licenses/offline-keys/${encodeURIComponent(k.id)}/revoke`, { method: "POST", body: { reason: "Revoked from console" } });
            showToast("Offline key revoked and added to CRL", "ok");
            await refreshAll();
          });
          return b;
        } : null,
        "No offline license keys issued yet."
      );
    }

    renderNvrOtaStatus();

    if ($("otaPubKeyBox") && otaRes?.otaPublicKeyPem) {
      $("otaPubKeyBox").textContent = `Ed25519 OTA Public Key:\n${otaRes.otaPublicKeyPem}`;
      $("otaPubKeyBox").classList.remove("hidden");
    }
    const releasesList = otaRes?.releases || [];
    const relById = new Map(releasesList.map((r) => [r.id, r]));
    const otaSel = $("otaReleaseSelect");
    if (otaSel) {
      const prevRel = otaSel.value;
      otaSel.textContent = "";
      const nvrRels = releasesList.filter((r) => String(r.component || "") !== "mobile");
      if (!nvrRels.length) {
        const b = document.createElement("option");
        b.value = "";
        b.textContent = "-- Upload or publish an OTA release first --";
        otaSel.appendChild(b);
      }
      for (const r of nvrRels) {
        const opt = document.createElement("option");
        opt.value = r.id;
        const scopeTag = Array.isArray(r.target_device_uids) && r.target_device_uids.length
          ? `Targeted (${r.target_device_uids.length} NVR)`
          : "Fleet";
        opt.textContent = `${r.component} · ${r.version} [${r.channel || "all"} · ${scopeTag}]`;
        if (r.id === prevRel) opt.selected = true;
        otaSel.appendChild(opt);
      }
    }
    if ($("otaReleasesTable")) {
      renderTable(
        $("otaReleasesTable"),
        ["Component", "Version", "Channel", "Target Scope", "Commit", "SHA-256", "Published"],
        releasesList.map((r) => ({
          raw: r,
          cells: [
            r.component,
            r.version,
            r.channel || "all",
            Array.isArray(r.target_device_uids) && r.target_device_uids.length ? r.target_device_uids.join(", ") : "Fleet Wide",
            r.commit ? r.commit.slice(0, 12) : "-",
            String(r.sha256 || "").slice(0, 16) + "...",
            String(r.created_at || "").slice(0, 16),
          ],
        })),
        (r) => {
          if (!r.download_url || !/^(https:\/\/|\/api\/v1\/ota\/download\/)/i.test(r.download_url)) return null;
          const a = document.createElement("a");
          a.className = "btn secondary sm";
          a.href = r.download_url;
          a.target = "_blank";
          a.rel = "noopener";
          a.textContent = "Download";
          return a;
        }
      );
    }
    if ($("otaDevicesTable")) {
      const nvrDevs = state.devices.filter((d) => d.device_category === "nvr");
      const prevChecked = new Set(Array.from(document.querySelectorAll(".ota-dev-chk:checked")).map((c) => c.dataset.uid));
      const table = document.createElement("table");
      const thead = document.createElement("thead");
      const hr = document.createElement("tr");
      for (const h of ["Pick", "Device UID", "Site", "Current Ver", "Connectivity", "Pinned Package", "OTA Status", "Actions"]) {
        const th = document.createElement("th");
        th.textContent = h;
        hr.appendChild(th);
      }
      thead.appendChild(hr);
      table.appendChild(thead);
      const tbody = document.createElement("tbody");
      for (const d of nvrDevs) {
        const tr = document.createElement("tr");
        const tdChk = document.createElement("td");
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.className = "ota-dev-chk";
        chk.dataset.uid = d.device_uid;
        chk.checked = prevChecked.has(d.device_uid);
        tdChk.appendChild(chk);

        const pinnedRel = d.target_ota_release_id ? relById.get(d.target_ota_release_id) : null;
        const cells = [
          d.device_uid,
          d.site_name || "-",
          d.firmware_version || "-",
          `${d.online ? "Online" : "Offline"}${d.relay_connected ? " · P2P" : ""}`,
          pinnedRel ? `${pinnedRel.version} (${pinnedRel.channel || "all"})` : "Fleet Auto",
          d.ota_last_result || d.ota_last_status || "-",
        ];
        tr.appendChild(tdChk);
        for (const val of cells) {
          const td = document.createElement("td");
          td.textContent = String(val ?? "");
          tr.appendChild(td);
        }

        const tdAct = document.createElement("td");
        const wrap = document.createElement("div");
        wrap.className = "row-gap";
        const pushBtn = document.createElement("button");
        pushBtn.type = "button";
        pushBtn.className = "btn primary sm";
        pushBtn.textContent = "Update This NVR";
        pushBtn.addEventListener("click", async () => {
          await pushSelectedOtaToDevices([d.device_uid]);
        });
        wrap.appendChild(pushBtn);
        if (d.target_ota_release_id) {
          const clrBtn = document.createElement("button");
          clrBtn.type = "button";
          clrBtn.className = "btn secondary sm";
          clrBtn.textContent = "Clear Pin";
          clrBtn.addEventListener("click", async () => {
            await api("/api/v1/ota/pin", { method: "POST", body: { deviceUids: [d.device_uid], clear: true } });
            await refreshAll();
          });
          wrap.appendChild(clrBtn);
        }
        tdAct.appendChild(wrap);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      $("otaDevicesTable").textContent = "";
      $("otaDevicesTable").appendChild(table);
    }

    if ($("linkageRulesTable")) {
      renderTable(
        $("linkageRulesTable"),
        ["Rule Name", "Trigger Source", "Match Criteria", "Actions", "Status"],
        (rulesRes?.rules || []).map((r) => {
          const srcDev = devById.get(r.source_device_id);
          const matchParts = [r.event_match_json?.event_category, r.event_match_json?.outcome].filter(Boolean);
          const actParts = (r.actions_json || []).map((a) => {
            const tgt = devById.get(a.device_id);
            return `${a.type}${tgt ? ` → ${tgt.device_uid}` : ""}${a.preset ? ` (${a.preset})` : ""}`;
          });
          return {
            raw: r,
            cells: [r.rule_name, srcDev?.device_uid || "Any Device", matchParts.join(" · ") || "All Events", actParts.join(", ") || "-", r.enabled ? "Enabled" : "Disabled"],
          };
        })
      );
    }

    const syncOrgSelectors = () => {
      const scopeSel = $("orgScopeSelect");
      if (scopeSel) {
        const prevScope = state.actingOrgId || scopeSel.value;
        scopeSel.textContent = "";
        const showAll = state.user?.role === "super_admin" || state.orgs.length > 1;
        if (showAll) {
          const allOpt = document.createElement("option");
          allOpt.value = "";
          allOpt.textContent = `All Organizations (${state.orgs.length})`;
          scopeSel.appendChild(allOpt);
        }
        for (const o of state.orgs) {
          const opt = document.createElement("option");
          opt.value = o.id;
          opt.textContent = `${o.name} (${o.org_type})`;
          if (o.id === prevScope) opt.selected = true;
          scopeSel.appendChild(opt);
        }
        scopeSel.value = state.actingOrgId;
      }
      const userOrgSel = $("userOrgSelect");
      if (userOrgSel) {
        const prevUserOrg = userOrgSel.value;
        userOrgSel.textContent = "";
        for (const o of state.orgs) {
          const opt = document.createElement("option");
          opt.value = o.id;
          opt.textContent = `${o.name} (${o.org_type})`;
          if (o.id === prevUserOrg) opt.selected = true;
          userOrgSel.appendChild(opt);
        }
      }
      const grantPartnerSel = $("grantPartnerOrgSelect");
      if (grantPartnerSel) {
        grantPartnerSel.textContent = "";
        const partners = state.orgs.filter((o) => o.org_type === "partner");
        if (!partners.length) {
          const b = document.createElement("option");
          b.value = "";
          b.textContent = "-- No partner orgs created yet --";
          grantPartnerSel.appendChild(b);
        }
        for (const o of partners) {
          const opt = document.createElement("option");
          opt.value = o.id;
          opt.textContent = `${o.name} (${o.slug})`;
          grantPartnerSel.appendChild(opt);
        }
      }
    };
    syncOrgSelectors();

    if ($("orgsTable")) {
      renderTable($("orgsTable"), ["Name", "Type", "Slug", "Status", "Created"], state.orgs.map((o) => ({
        raw: o,
        cells: [o.name, o.org_type, o.slug, o.status, String(o.created_at || "").slice(0, 10)],
      })));
    }

    if ($("partnerGrantsTable")) {
      renderTable(
        $("partnerGrantsTable"),
        ["Partner", "Customer Org", "Scope", "Expires", "Status"],
        (grantsRes?.grants || []).map((g) => ({
          raw: g,
          cells: [
            g.partner_org_name || g.partner_org_id,
            g.customer_org_name || g.customer_org_id,
            g.scope,
            String(g.expires_at || "").slice(0, 16).replace("T", " "),
            g.status || "active",
          ],
        })),
        (g) => {
          if (g.status !== "active") return null;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn danger sm";
          b.textContent = "Revoke";
          b.addEventListener("click", async () => {
            await api(`/api/v1/partner-grants/${encodeURIComponent(g.id)}`, { method: "DELETE" });
            showToast("Partner support grant revoked", "ok");
            await refreshAll();
          });
          return b;
        },
        "No partner support grants issued yet."
      );
    }

    if ($("sharesTable")) {
      renderTable(
        $("sharesTable"),
        ["Device", "Grantee", "Cameras", "Permissions", "Schedule", "Expires", "Status"],
        (shares.shares || []).map((s) => {
          const dev = devById.get(s.device_id);
          const chList = Array.isArray(s.allowed_channels) && s.allowed_channels.length && !s.allowed_channels.includes("*")
            ? s.allowed_channels.join(", ")
            : "All";
          const perms = [
            s.can_live ? "Live" : "",
            s.can_playback ? "Playback" : "",
            s.can_ptz ? "PTZ" : "",
            s.can_talk ? "Talk" : "",
            s.can_export ? "Export" : "",
            s.can_unlock_door ? "Door" : "",
            s.can_receive_alerts ? "Alerts" : "",
          ].filter(Boolean).join(", ");
          const sched = s.schedule_json?.start && s.schedule_json?.end
            ? `${s.schedule_json.start}-${s.schedule_json.end}`
            : "Always";
          const st = s.revoked_at ? "Revoked" : (s.paused_at ? "Paused" : "Active");
          return {
            raw: s,
            cells: [dev?.device_uid || s.device_id, s.grantee_email || s.grantee_user_id, chList, perms || "Live", sched, String(s.expires_at || "").slice(0, 10), st],
          };
        }),
        (s) => {
          if (s.revoked_at) return null;
          const grp = document.createElement("div");
          grp.className = "row-gap";
          const pBtn = document.createElement("button");
          pBtn.type = "button";
          pBtn.className = "btn secondary sm";
          pBtn.textContent = s.paused_at ? "Resume" : "Pause";
          pBtn.addEventListener("click", async () => {
            await api(`/api/v1/shares/${encodeURIComponent(s.id)}`, { method: "PATCH", body: { paused: !s.paused_at } });
            await refreshAll();
          });
          grp.appendChild(pBtn);
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn danger sm";
          b.textContent = "Revoke";
          b.addEventListener("click", async () => {
            await api(`/api/v1/shares/${encodeURIComponent(s.id)}`, { method: "DELETE" });
            await refreshAll();
          });
          grp.appendChild(b);
          return grp;
        },
        "No active device shares yet."
      );
    }

    if ($("shareInvitesTable")) {
      renderTable(
        $("shareInvitesTable"),
        ["Device", "Recipient", "Channel", "Status", "Expires"],
        (shareInvs?.invites || []).map((inv) => ({
          raw: inv,
          cells: [
            inv.device_uid || inv.device_id,
            inv.recipient_email || inv.recipient_phone || "QR Token",
            inv.delivery_channel || "email",
            inv.status || "pending",
            String(inv.expires_at || "").slice(0, 16).replace("T", " "),
          ],
        })),
        (inv) => {
          if (inv.status !== "pending") return null;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "btn danger sm";
          b.textContent = "Cancel";
          b.addEventListener("click", async () => {
            await api(`/api/v1/shares/invites/${encodeURIComponent(inv.id)}`, { method: "DELETE" });
            await refreshAll();
          });
          return b;
        },
        "No pending share invitations."
      );
    }

    await refreshBillingConsole().catch(() => {});

    renderTable($("recentEventsTable"), ["Time", "Category", "Outcome", "Mode"], (evs.events || []).map((e) => ({
      raw: e,
      cells: [e.occurred_at, e.event_category, e.outcome, e.verify_mode],
    })));

    renderTable($("auditLogsTable"), ["Seq", "Action", "Outcome", "Target", "Entry Hash"], (logs.logs || []).map((l) => ({
      raw: l,
      cells: [l.seq_id, l.action, l.outcome, l.target_ref, String(l.entry_hash || "").slice(0, 16) + "..."],
    })));
  } finally {
    if (refreshBtn) {
      refreshBtn.disabled = false;
      refreshBtn.textContent = "Refresh";
    }
  }
}

async function enterPortal(meData) {
  state.user = meData.user;
  state.orgs = meData.organizations || [];
  $("loginView").classList.add("hidden");
  $("appShell").classList.remove("hidden");
  $("curUserBadge").textContent = `${state.user.email} (${formatRoleLabel(state.user.role)})`;
  const mfaBadge = $("mfaStatusBadge");
  if (mfaBadge) {
    mfaBadge.textContent = state.user.mfa_enabled ? "2FA Active" : "2FA Not Enabled";
    mfaBadge.className = `pill-badge ${state.user.mfa_enabled ? "ok" : "warn"}`;
  }
  const isPlatformAdmin = ["super_admin", "partner_admin"].includes(state.user.role);
  $("adminBillingConfigGrid")?.classList.toggle("hidden", !isPlatformAdmin);
  $("openNewPlanBtn")?.classList.toggle("hidden", !isPlatformAdmin);
  $("openNewSlabBtn")?.classList.toggle("hidden", !isPlatformAdmin);
  document.querySelectorAll('.subtab-btn[data-subtab-group="billing"]').forEach((btn) => {
    if (["plans", "gateways", "smtp"].includes(btn.dataset.subtab)) {
      btn.classList.toggle("hidden", !isPlatformAdmin);
    }
  });
  const sel = $("orgScopeSelect");
  sel.textContent = "";
  const showAllOption = state.user.role === "super_admin" || state.orgs.length > 1;
  if (showAllOption) {
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = `All Organizations (${state.orgs.length})`;
    sel.appendChild(allOpt);
  }
  for (const o of state.orgs) {
    const opt = document.createElement("option");
    opt.value = o.id;
    opt.textContent = `${o.name} (${o.org_type})`;
    sel.appendChild(opt);
  }
  state.actingOrgId = showAllOption ? "" : (state.orgs[0]?.id || state.user.org_id);
  sel.value = state.actingOrgId;
  updateOrgLabel(state.actingOrgId);

  const userOrgSel = $("userOrgSelect");
  if (userOrgSel) {
    userOrgSel.textContent = "";
    for (const o of state.orgs) {
      const opt = document.createElement("option");
      opt.value = o.id;
      opt.textContent = `${o.name} (${o.org_type})`;
      userOrgSel.appendChild(opt);
    }
    userOrgSel.value = state.user.org_id || state.orgs[0]?.id || "";
  }

  document.querySelectorAll('[data-open-modal="modalCreateUser"]').forEach((b) => {
    b.classList.toggle("hidden", !["super_admin", "partner_admin", "org_owner"].includes(state.user.role));
  });
  document.querySelectorAll('[data-open-modal="modalShareDevice"]').forEach((b) => {
    b.classList.toggle("hidden", state.user.role === "viewer");
  });
  $("companyProfileForm")?.classList.toggle("hidden", state.user.role !== "super_admin");
  populateCompanyProfileForm(state.publicProfile);

  await refreshAll();
}

function renderLandingProfile(profile = state.publicProfile) {
  const p = { ...DEFAULT_PUBLIC_PROFILE, ...(profile || {}) };
  state.publicProfile = p;
  if ($("landingBrandName")) $("landingBrandName").textContent = p.brand_name || "ABSNet Vigil";
  if ($("landingCompanyBadge")) $("landingCompanyBadge").textContent = p.company_name || "Aief Business Solutions Private Limited";
  if ($("landingTagline")) $("landingTagline").textContent = p.tagline || DEFAULT_PUBLIC_PROFILE.tagline;
  if ($("landingAboutText")) $("landingAboutText").textContent = p.about_text || DEFAULT_PUBLIC_PROFILE.about_text;
  if ($("landingCompanyName")) $("landingCompanyName").textContent = p.company_name || DEFAULT_PUBLIC_PROFILE.company_name;
  if ($("landingSupportHours")) $("landingSupportHours").textContent = p.support_hours || DEFAULT_PUBLIC_PROFILE.support_hours;
  if ($("landingAddress")) $("landingAddress").textContent = p.address || DEFAULT_PUBLIC_PROFILE.address;
  if ($("landingFooterCompany")) $("landingFooterCompany").textContent = `© ${p.company_name || "Aief Business Solutions Private Limited"} · ${p.brand_name || "ABSNet Vigil"}`;

  const grid = $("landingPricingGrid");
  if (grid) {
    grid.textContent = "";
    const plans = Array.isArray(p.pricing_plans) && p.pricing_plans.length ? p.pricing_plans : DEFAULT_PUBLIC_PROFILE.pricing_plans;
    const isYearly = state.billingCycle === "yearly";
    for (const plan of plans) {
      const card = document.createElement("article");
      card.className = `pricing-card${plan.featured ? " featured" : ""}`;

      const top = document.createElement("div");
      top.className = "pricing-top";
      const h3 = document.createElement("h3");
      h3.textContent = plan.name;
      const badge = document.createElement("span");
      badge.className = `badge ${plan.featured ? "info" : "muted"}`;
      badge.textContent = plan.channels || plan.badge || "";
      top.append(h3, badge);

      const priceRow = document.createElement("div");
      priceRow.className = "pricing-price-row";
      const amt = document.createElement("span");
      amt.className = "pricing-amount";
      amt.textContent = isYearly ? (plan.yearlyPrice || plan.monthlyPrice) : (plan.monthlyPrice || plan.yearlyPrice);
      const per = document.createElement("span");
      per.className = "pricing-period";
      per.textContent = isYearly ? (plan.yearlyPeriod || "/ year") : (plan.monthlyPeriod || "/ month");
      priceRow.append(amt, per);

      const desc = document.createElement("p");
      desc.className = "pricing-desc";
      desc.textContent = plan.description || "";

      const ul = document.createElement("ul");
      ul.className = "pricing-features";
      for (const feat of plan.features || []) {
        const li = document.createElement("li");
        li.textContent = feat;
        ul.appendChild(li);
      }

      const btn = document.createElement("a");
      btn.className = `btn ${plan.featured ? "primary" : "secondary"}`;
      btn.href = plan.id === "trial"
        ? "#landingLoginCard"
        : `/register?plan_code=${encodeURIComponent(plan.plan_code || plan.id || "ivms_onetime")}`;
      btn.textContent = plan.id === "trial" ? "Start Free Trial" : `Choose ${plan.name}`;
      if (plan.id === "trial") {
        btn.addEventListener("click", (e) => {
          e.preventDefault();
          $("landingLoginCard")?.scrollIntoView({ behavior: "smooth", block: "center" });
          $("loginEmail")?.focus();
        });
      }

      card.append(top, priceRow, desc, ul, btn);
      grid.appendChild(card);
    }
  }

  const actWrap = $("landingContactActions");
  if (actWrap) {
    actWrap.textContent = "";
    const addLink = (label, href, cls = "btn secondary", external = false) => {
      const a = document.createElement("a");
      a.className = cls;
      a.textContent = label;
      a.href = href;
      if (external) {
        a.target = "_blank";
        a.rel = "noopener noreferrer";
      }
      actWrap.appendChild(a);
    };
    if (p.support_email) addLink(`Email: ${p.support_email}`, `mailto:${p.support_email}`, "btn primary");
    if (p.support_phone) addLink(`Call Sales: ${p.support_phone}`, `tel:${p.support_phone.replace(/\s+/g, "")}`, "btn secondary");
    if (p.whatsapp_number) {
      const waDigits = String(p.whatsapp_number).replace(/[^\d]/g, "");
      if (waDigits) addLink(`WhatsApp: ${p.whatsapp_number}`, `https://wa.me/${waDigits}`, "btn secondary", true);
    }
    if (p.website && /^https?:\/\//i.test(String(p.website).trim())) {
      addLink(`Portal: ${p.website.replace(/^https?:\/\//i, "")}`, String(p.website).trim(), "btn secondary", true);
    }
    const signInBtn = document.createElement("button");
    signInBtn.type = "button";
    signInBtn.className = actWrap.children.length ? "btn secondary" : "btn primary";
    signInBtn.textContent = "Sign In to Manage Licenses";
    signInBtn.addEventListener("click", () => {
      $("landingLoginCard")?.scrollIntoView({ behavior: "smooth", block: "center" });
      $("loginEmail")?.focus();
    });
    actWrap.appendChild(signInBtn);
  }
}

function populateCompanyProfileForm(profile = state.publicProfile) {
  const p = { ...DEFAULT_PUBLIC_PROFILE, ...(profile || {}) };
  if ($("cpCompanyName")) $("cpCompanyName").value = p.company_name || "";
  if ($("cpBrandName")) $("cpBrandName").value = p.brand_name || "";
  if ($("cpTagline")) $("cpTagline").value = p.tagline || "";
  if ($("cpAboutText")) $("cpAboutText").value = p.about_text || "";
  if ($("cpSupportPhone")) $("cpSupportPhone").value = p.support_phone || "";
  if ($("cpWhatsappNumber")) $("cpWhatsappNumber").value = p.whatsapp_number || "";
  if ($("cpSupportEmail")) $("cpSupportEmail").value = p.support_email || "";
  if ($("cpWebsite")) $("cpWebsite").value = p.website || "";
  if ($("cpAddress")) $("cpAddress").value = p.address || "";
  if ($("cpSupportHours")) $("cpSupportHours").value = p.support_hours || "";
}

async function loadPublicLandingProfile() {
  renderLandingProfile(state.publicProfile);
  try {
    const res = await fetch("/api/public/company-profile", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    if (data?.profile) {
      renderLandingProfile(data.profile);
      populateCompanyProfileForm(data.profile);
    }
  } catch {}
}

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("authError").classList.add("hidden");
  try {
    state.lastLoginPass = $("loginPassword").value;
    const res = await api("/api/v1/auth/login", {
      method: "POST",
      body: { email: $("loginEmail").value, password: state.lastLoginPass, totpCode: $("loginTotp").value },
    });
    if (res.mfaRequired) {
      $("totpWrap").classList.remove("hidden");
      return;
    }
    if (res.user?.must_change_password) {
      $("loginForm").classList.add("hidden");
      $("pwRotateBox").classList.remove("hidden");
      return;
    }
    const me = await api("/api/v1/auth/me");
    await enterPortal(me);
  } catch (err) {
    $("authError").textContent = err.message;
    $("authError").classList.remove("hidden");
  }
});

$("rotatePwForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("authError").classList.add("hidden");
  try {
    await api("/api/v1/auth/change-password", {
      method: "POST",
      body: { currentPassword: state.lastLoginPass, newPassword: $("newAdminPw").value },
    });
    const me = await api("/api/v1/auth/me");
    await enterPortal(me);
  } catch (err) {
    $("authError").textContent = err.message;
    $("authError").classList.remove("hidden");
  }
});

function renderForgotChannels() {
  const bar = $("forgotChannelBar");
  const hint = $("forgotChannelHint");
  const empty = $("forgotEmptyNotice");
  const label = $("forgotInputLabel");
  const input = $("forgotEmailInput");
  const sendBtn = $("forgotSendBtn");
  const channels = Array.isArray(state.authOptions?.channels) ? state.authOptions.channels : [];
  if (!bar) return;

  bar.textContent = "";
  if (!channels.length) {
    bar.classList.add("hidden");
    if (empty) {
      empty.textContent = "No OTP delivery channel is enabled yet on this portal. Please contact the administrator to configure Email (SMTP), SMS, WhatsApp, or Telegram in Notifications & Channels.";
      empty.classList.remove("hidden");
    }
    if (hint) hint.textContent = "";
    if (sendBtn) sendBtn.disabled = true;
    return;
  }
  if (empty) empty.classList.add("hidden");
  if (sendBtn) sendBtn.disabled = false;
  if (!channels.some((c) => c.id === state.selectedResetChannel)) {
    state.selectedResetChannel = channels[0].id;
  }
  const active = channels.find((c) => c.id === state.selectedResetChannel) || channels[0];
  bar.classList.toggle("hidden", channels.length <= 1);
  for (const ch of channels) {
    const pill = document.createElement("button");
    pill.type = "button";
    pill.className = `forgot-channel-pill${ch.id === active.id ? " active" : ""}`;
    pill.textContent = ch.label;
    pill.addEventListener("click", () => {
      state.selectedResetChannel = ch.id;
      renderForgotChannels();
    });
    bar.appendChild(pill);
  }
  if (hint) hint.textContent = active.hint || "";
  if (label) label.textContent = active.inputLabel || "Account Email";
  if (input) {
    input.type = active.inputType || "text";
    input.placeholder = active.placeholder || "user@company.com";
  }
}

async function loadPublicAuthOptions() {
  try {
    const res = await fetch("/api/public/auth-options", { credentials: "same-origin" });
    const data = await res.json().catch(() => null);
    if (res.ok && data?.ok) {
      state.authOptions = data;
      state.selectedResetChannel = data.defaultChannel || "email";
    }
  } catch {}
  renderForgotChannels();
}

$("openForgotPwBtn")?.addEventListener("click", () => {
  $("authError").classList.add("hidden");
  $("loginForm").classList.add("hidden");
  $("forgotPwBox")?.classList.remove("hidden");
  if ($("loginEmail").value && !$("forgotEmailInput").value) {
    $("forgotEmailInput").value = $("loginEmail").value;
  }
  loadPublicAuthOptions();
});

$("backToLoginBtn")?.addEventListener("click", () => {
  $("forgotPwBox")?.classList.add("hidden");
  $("loginForm").classList.remove("hidden");
});

$("forgotRequestForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("forgotReqMsg");
  const channel = state.selectedResetChannel || "email";
  const identifier = $("forgotEmailInput").value.trim();
  msgEl.className = "small muted";
  msgEl.textContent = `Sending OTP via ${channel.toUpperCase()}...`;
  try {
    const res = await api("/api/v1/auth/forgot-password", {
      method: "POST",
      body: { channel, identifier, email: identifier },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = res.message || `If the account exists, a 6-digit OTP has been sent via ${channel.toUpperCase()}.`;
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("forgotResetForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("forgotResetMsg");
  const identifier = $("forgotEmailInput").value.trim();
  msgEl.className = "small muted";
  msgEl.textContent = "Verifying OTP & resetting password...";
  try {
    await api("/api/v1/auth/reset-password", {
      method: "POST",
      body: {
        channel: state.selectedResetChannel || "email",
        identifier,
        email: identifier,
        otp: $("resetOtpInput").value.trim(),
        newPassword: $("resetNewPwInput").value,
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = "Password updated! Returning to Sign In...";
    if (identifier.includes("@")) $("loginEmail").value = identifier;
    setTimeout(() => {
      $("forgotPwBox")?.classList.add("hidden");
      $("loginForm").classList.remove("hidden");
    }, 900);
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("mobileMenuBtn")?.addEventListener("click", toggleDrawer);
$("sidebarCloseBtn")?.addEventListener("click", closeDrawer);
$("sidebarBackdrop")?.addEventListener("click", closeDrawer);
$("modalCloseBtn")?.addEventListener("click", closeModal);
$("modalOverlay")?.addEventListener("click", (e) => {
  if (e.target === $("modalOverlay")) closeModal();
});
$("deviceInspectorCard")?.addEventListener("click", (e) => {
  if (e.target === $("deviceInspectorCard")) closeInspector();
});

document.addEventListener("click", (e) => {
  const modalBtn = e.target.closest("[data-open-modal]");
  if (modalBtn) {
    openModal(modalBtn.dataset.openModal);
    return;
  }
  const subBtn = e.target.closest(".subtab-btn[data-subtab-group]");
  if (subBtn) {
    switchSubTab(subBtn.dataset.subtabGroup, subBtn.dataset.subtab);
    return;
  }
  const gotoBtn = e.target.closest("[data-goto-tab]");
  if (gotoBtn) {
    switchTab(gotoBtn.dataset.gotoTab, gotoBtn.dataset.gotoSubtab || null);
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeDrawer();
    closeModal();
    closeInspector();
  }
});

const desktopMq = window.matchMedia("(min-width: 961px)");
desktopMq.addEventListener?.("change", (e) => {
  if (e.matches) closeDrawer();
});

$("navMenu").addEventListener("click", (e) => {
  const btn = e.target.closest(".nav-btn");
  if (!btn) return;
  switchTab(btn.dataset.tab, btn.dataset.subtab || null);
});

$("sidebarSearchInput")?.addEventListener("input", (e) => {
  const q = String(e.target.value || "").trim().toLowerCase();
  const menu = $("navMenu");
  if (!menu) return;
  const btns = [...menu.querySelectorAll(".nav-btn")];
  const groupVisible = new Map();
  for (const b of btns) {
    const label = b.textContent.toLowerCase();
    const match = !q || label.includes(q);
    b.classList.toggle("hidden", !match);
    if (match && b.dataset.group) groupVisible.set(b.dataset.group, true);
  }
  menu.querySelectorAll(".nav-group-label").forEach((lbl) => {
    lbl.classList.toggle("hidden", Boolean(q) && !groupVisible.get(lbl.dataset.group));
  });
});

$("userContactsForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const uid = $("editContactUserId")?.value || "";
  const msgEl = $("editContactMsg");
  if (!uid) return;
  if (msgEl) { msgEl.className = "small muted"; msgEl.textContent = "Saving contact channels..."; }
  try {
    await api(`/api/v1/users/${encodeURIComponent(uid)}/contacts`, {
      method: "PUT",
      body: {
        phone: $("editContactPhone")?.value.trim() || "",
        telegramChatId: $("editContactTelegram")?.value.trim() || "",
      },
    });
    showToast("User OTP contact channels saved", "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    if (msgEl) { msgEl.className = "error-text"; msgEl.textContent = err.message; }
  }
});

$("mobileBottomNav")?.addEventListener("click", (e) => {
  const btn = e.target.closest(".bottom-nav-btn");
  if (!btn) return;
  if (btn.dataset.action === "open-menu") {
    openDrawer();
    return;
  }
  switchTab(btn.dataset.tab);
});

$("deviceCategoryFilters")?.addEventListener("click", (e) => {
  const pill = e.target.closest(".filter-pill");
  if (!pill) return;
  document.querySelectorAll("#deviceCategoryFilters .filter-pill").forEach((p) => p.classList.remove("active"));
  pill.classList.add("active");
  state.deviceFilter = pill.dataset.cat || "all";
  renderUnifiedFleetTable();
});

$("fleetSiteFilter")?.addEventListener("change", (e) => {
  state.siteFilter = e.target.value;
  renderUnifiedFleetTable();
});

$("createSiteForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const res = await api("/api/v1/sites", { method: "POST", body: Object.fromEntries(fd) });
    const msg = `Site '${res.site?.name}' added.`;
    if ($("siteMsg")) $("siteMsg").textContent = msg;
    e.target.reset();
    showToast(msg, "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    if ($("siteMsg")) $("siteMsg").textContent = err.message;
    showToast(err.message, "error");
  }
});

$("inspectorAssignSiteBtn")?.addEventListener("click", async () => {
  if (!state.inspectedDeviceUid) return;
  const siteId = $("inspectorSiteSelect")?.value || "";
  await api("/api/v1/devices/assign-site", {
    method: "POST",
    body: { deviceUid: state.inspectedDeviceUid, siteId },
  });
  showToast("Site assigned", "ok");
  await refreshAll();
});

$("inspectorCloseBtn")?.addEventListener("click", closeInspector);
document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchInspectorTab(btn.dataset.inspectorTab));
});
$("rsRefreshBtn")?.addEventListener("click", () => state.inspectedDeviceUid && loadInspectorSettings(state.inspectedDeviceUid));
$("rsSavePushBtn")?.addEventListener("click", saveInspectorSettings);
$("rsApplyRawJsonBtn")?.addEventListener("click", applyInspectorRawJson);
$("rsResetAdminPwdBtn")?.addEventListener("click", async () => {
  const uid = state.inspectedDeviceUid;
  const newPassword = String($("rsAdminNewPwd")?.value || "");
  if (!uid) return;
  if (newPassword.length < 12) {
    if ($("inspectorMsg")) $("inspectorMsg").textContent = "Admin password must be at least 12 characters.";
    return;
  }
  if (!confirm(`Reset local admin password on ${uid}?`)) return;
  try {
    const res = await api("/api/v1/devices/command", {
      method: "POST",
      body: { deviceUid: uid, commandType: "reset_admin_password", payload: { username: "admin", newPassword } },
    });
    setVal("rsAdminNewPwd", "");
    if ($("inspectorMsg")) $("inspectorMsg").textContent = `Password reset command queued (${res.command?.id?.slice(0, 8)}).`;
    showToast(`Password reset queued for ${uid}`, "ok");
  } catch (err) {
    if ($("inspectorMsg")) $("inspectorMsg").textContent = err.message;
    showToast(err.message, "error");
  }
});
$("inspLicSaveBtn")?.addEventListener("click", saveInspectorLicense);
$("inspectorSyncBtn")?.addEventListener("click", () => state.inspectedDeviceUid && sendDeviceCmd(state.inspectedDeviceUid, "sync_license"));
$("inspectorBackupBtn")?.addEventListener("click", () => state.inspectedDeviceUid && sendDeviceCmd(state.inspectedDeviceUid, "backup_now"));
$("inspectorCopyUidBtn")?.addEventListener("click", async () => {
  const uid = state.inspectedDeviceUid;
  if (!uid) return;
  try {
    await navigator.clipboard.writeText(uid);
    showToast(`Copied ${uid}`, "ok");
  } catch {
    showToast(uid, "info");
  }
});
$("inspectorUnbindBtn")?.addEventListener("click", async () => {
  const uid = state.inspectedDeviceUid;
  if (!uid || !confirm(`Unbind ${uid} from its current account?`)) return;
  try {
    await api("/api/v1/devices/unbind", { method: "POST", body: { device_uid: uid } });
    showToast(`Unbound ${uid}`, "ok");
    await refreshAll();
    await openDeviceInspector({ device_uid: uid }, "overview", { preserveForm: false });
  } catch (err) {
    if ($("inspectorMsg")) $("inspectorMsg").textContent = err.message;
    showToast(err.message, "error");
  }
});
$("inspectorPushOtaBtn")?.addEventListener("click", async () => {
  if (!state.inspectedDeviceUid) return;
  const uid = state.inspectedDeviceUid;
  const msgEl = $("inspectorMsg");
  const relId = $("inspectorOtaSelect")?.value || $("otaReleaseSelect")?.value || "";
  if (!relId) {
    if (msgEl) msgEl.textContent = "Upload or select an OTA package first (Licensing → OTA Updates).";
    showToast("No OTA package selected.", "error");
    return;
  }
  if (msgEl) msgEl.textContent = `Queuing OTA update for ${uid}...`;
  try {
    const r = await api("/api/v1/ota/push", {
      method: "POST",
      body: { releaseId: relId, deviceUids: [uid] },
    });
    if (msgEl) msgEl.textContent = `OTA ${r.version || ""} queued for ${uid}.`;
    showToast(`OTA ${r.version || ""} queued for ${uid}`, "ok");
    await refreshAll();
    await openDeviceInspector({ device_uid: uid }, "overview", { preserveForm: true });
  } catch (err) {
    if (msgEl) msgEl.textContent = `OTA error: ${err.message}`;
    showToast(err.message, "error");
  }
});
$("inspectorRebootBtn")?.addEventListener("click", () => {
  if (state.inspectedDeviceUid && confirm(`Reboot ${state.inspectedDeviceUid}?`)) {
    sendDeviceCmd(state.inspectedDeviceUid, "reboot");
  }
});

$("orgScopeSelect").addEventListener("change", async (e) => {
  state.actingOrgId = e.target.value;
  updateOrgLabel(state.actingOrgId);
  try {
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("refreshAllBtn").addEventListener("click", async () => {
  try {
    await refreshAll();
    showToast("Data refreshed", "info");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
  location.reload();
});

document.querySelectorAll("[data-goto-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.gotoTab));
});

$("nvrSearchInput")?.addEventListener("input", (e) => {
  state.nvrSearch = e.target.value;
  renderNvrsSection();
});

$("nvrStatusFilter")?.addEventListener("change", (e) => {
  state.nvrFilter = e.target.value;
  renderNvrsSection();
});

$("userSearchInput")?.addEventListener("input", (e) => {
  state.userSearch = e.target.value;
  renderUsersSection();
});

$("otherDeviceSearchInput")?.addEventListener("input", (e) => {
  state.otherSearch = e.target.value;
  renderOtherDevicesSection();
});

$("otherCategoryFilter")?.addEventListener("change", (e) => {
  state.otherCategory = e.target.value;
  renderOtherDevicesSection();
});

$("createUserForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("createUserMsg");
  if (msgEl) {
    msgEl.className = "small muted";
    msgEl.textContent = "Creating portal user...";
  }
  try {
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd);
    const res = await api("/api/v1/users", { method: "POST", body });
    e.target.reset();
    if ($("userOrgSelect")) $("userOrgSelect").value = state.actingOrgId || state.user?.org_id || state.orgs[0]?.id || "";
    const msg = `Provisioned ${res.user?.email || body.email} (${res.user?.role || body.role})`;
    if (msgEl) {
      msgEl.className = "ok-text";
      msgEl.textContent = msg;
    }
    showToast(msg, "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    if (msgEl) {
      msgEl.className = "error-text";
      msgEl.textContent = err.message;
    }
    showToast(err.message, "error");
  }
});

$("registerDeviceForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const payload = Object.fromEntries(fd);
    await api("/api/v1/devices", { method: "POST", body: payload });
    e.target.reset();
    showToast(
      payload.category === "nvr" ? "NVR registered — view it in Devices & Sites" : "Hardware registered",
      "ok"
    );
    closeModal();
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("claimNvrForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = $("claimResult");
  try {
    const fd = new FormData(e.target);
    const res = await api("/api/v1/devices/claim", { method: "POST", body: Object.fromEntries(fd) });
    const msg = `Bound ${res.device?.device_uid || "NVR"} successfully!`;
    statusEl.textContent = msg;
    showToast(msg, "ok");
    e.target.reset();
    closeModal();
    await refreshAll();
  } catch (err) {
    statusEl.textContent = err.message;
    showToast(err.message, "error");
  }
});

$("pairingTokenForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const res = await api("/api/v1/devices/pairing-token", { method: "POST", body: Object.fromEntries(fd) });
    $("pairingResult").textContent = JSON.stringify(res, null, 2);
    $("pairingResult").classList.remove("hidden");
    showToast("Claim code minted", "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("createDoorForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    await api("/api/v1/acs/doors", { method: "POST", body: Object.fromEntries(fd) });
    e.target.reset();
    showToast("Door created", "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("flushSyncBtn").addEventListener("click", async () => {
  try {
    const r = await api("/api/v1/acs/sync-queue/flush", { method: "POST" });
    const msg = `Dispatched ${r.dispatchedCount} queued controller task(s).`;
    if ($("acsStatusText")) {
      $("acsStatusText").textContent = msg;
      $("acsStatusText").classList.remove("hidden");
    }
    showToast(msg, "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("forgiveApbBtn").addEventListener("click", async () => {
  try {
    await api("/api/v1/acs/anti-passback/forgive", { method: "POST", body: {} });
    const msg = "Anti-passback zone states cleared.";
    if ($("acsStatusText")) {
      $("acsStatusText").textContent = msg;
      $("acsStatusText").classList.remove("hidden");
    }
    showToast(msg, "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("createPersonForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    await api("/api/v1/acs/persons", { method: "POST", body: Object.fromEntries(fd) });
    e.target.reset();
    if ($("acsStatusText")) {
      $("acsStatusText").textContent = "Access credential provisioned and queued to controller.";
      $("acsStatusText").classList.remove("hidden");
    }
    showToast("Person enrolled", "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

function renderShareChannelPicker() {
  const box = $("shareChannelsBox");
  const sel = $("shareDeviceSelect");
  if (!box || !sel) return;
  box.textContent = "";
  const dev = state.devices.find((d) => d.id === sel.value);
  const cams = Array.isArray(dev?.cached_cameras) ? dev.cached_cameras : [];
  if (!cams.length) {
    const sp = document.createElement("span");
    sp.className = "small muted";
    sp.textContent = "All channels (no camera snapshot reported yet)";
    box.appendChild(sp);
    return;
  }
  for (const c of cams) {
    const lbl = document.createElement("label");
    lbl.className = "check-row small";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = String(c.id || c.channel);
    lbl.appendChild(cb);
    lbl.appendChild(document.createTextNode(` ${c.name || `CH ${c.channel}`}`));
    box.appendChild(lbl);
  }
}

$("shareDeviceSelect")?.addEventListener("change", renderShareChannelPicker);
$("shareModeSelect")?.addEventListener("change", (e) => {
  const mode = e.target.value;
  $("shareEmailWrap")?.classList.toggle("hidden", mode === "qr");
  const em = $("shareUserEmail");
  if (em) em.required = mode !== "qr";
});

$("shareDeviceForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("shareMsg");
  const outEl = $("shareInviteOut");
  msgEl.className = "small muted";
  msgEl.textContent = "Saving share...";
  outEl?.classList.add("hidden");
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    const mode = raw.shareMode || "direct";
    const checkedCh = Array.from(e.target.querySelectorAll("#shareChannelsBox input:checked")).map((x) => x.value);
    const schedule = raw.schedStart && raw.schedEnd
      ? { days: [0, 1, 2, 3, 4, 5, 6], start: raw.schedStart, end: raw.schedEnd, tzOffsetMin: -new Date().getTimezoneOffset() }
      : null;
    const payload = {
      deviceId: raw.deviceId,
      recipientEmail: raw.recipientEmail || "",
      allowedChannels: checkedCh.length ? checkedCh : ["*"],
      canLive: Boolean(e.target.querySelector('[name="canLive"]')?.checked),
      canPlayback: Boolean(e.target.querySelector('[name="canPlayback"]')?.checked),
      canPtz: Boolean(e.target.querySelector('[name="canPtz"]')?.checked),
      canTalk: Boolean(e.target.querySelector('[name="canTalk"]')?.checked),
      canExport: Boolean(e.target.querySelector('[name="canExport"]')?.checked),
      canUnlockDoor: Boolean(e.target.querySelector('[name="canUnlockDoor"]')?.checked),
      canReceiveAlerts: Boolean(e.target.querySelector('[name="canReceiveAlerts"]')?.checked),
      validHours: Number(raw.validHours || 24),
      ...(schedule ? { schedule } : {}),
    };
    if (mode === "direct") {
      await api("/api/v1/shares", { method: "POST", body: payload });
      msgEl.className = "ok-text";
      msgEl.textContent = `Device shared with ${raw.recipientEmail}.`;
      showToast(`Device shared with ${raw.recipientEmail}`, "ok");
      e.target.reset();
      closeModal();
    } else {
      const r = await api("/api/v1/shares/invite", { method: "POST", body: { ...payload, deliveryChannel: mode } });
      msgEl.className = "ok-text";
      msgEl.textContent = mode === "qr" ? "Share QR token generated (expires in 48h)." : `Invitation created for ${raw.recipientEmail}.`;
      if (outEl && r.inviteToken) {
        outEl.textContent = `Invite Token:\n${r.inviteToken}\n\nQR Payload:\n${r.qrPayload}`;
        outEl.classList.remove("hidden");
      }
      showToast("Share invitation created", "ok");
    }
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

function setBadgePill(elId, ready, enabled, readyText = "Active", disabledText = "Disabled", missingText = "Incomplete") {
  const el = $(elId);
  if (!el) return;
  if (ready) {
    el.textContent = readyText;
    el.className = "pill-badge ok";
  } else if (enabled) {
    el.textContent = missingText;
    el.className = "pill-badge warn";
  } else {
    el.textContent = disabledText;
    el.className = "pill-badge";
  }
}

function populateNotificationsConfig(c) {
  if (!c) return;
  if ($("cfgEmailEnabled")) $("cfgEmailEnabled").checked = c.emailEnabled !== false;
  if ($("cfgSmtpHost")) $("cfgSmtpHost").value = c.smtpHost || "";
  if ($("cfgSmtpPort")) $("cfgSmtpPort").value = String(c.smtpPort || 587);
  if ($("cfgSmtpSecure")) $("cfgSmtpSecure").value = c.smtpSecure || "starttls";
  if ($("cfgSmtpUser")) $("cfgSmtpUser").value = c.smtpUser || "";
  if ($("smtpPassStatus")) $("smtpPassStatus").textContent = c.hasSmtpPass ? (c.smtpConfigured ? "(Saved · Active)" : "(Saved)") : "(Not set)";
  if ($("cfgSmtpFromName")) $("cfgSmtpFromName").value = c.smtpFromName || "Vigil Portal";
  if ($("cfgSmtpFromEmail")) $("cfgSmtpFromEmail").value = c.smtpFromEmail || "";

  if ($("cfgSmsEnabled")) $("cfgSmsEnabled").checked = Boolean(c.smsEnabled);
  if ($("cfgSmsProvider")) $("cfgSmsProvider").value = c.smsProvider || "generic_http";
  if ($("cfgSmsApiUrl")) $("cfgSmsApiUrl").value = c.smsApiUrl || "";
  if ($("smsKeyStatus")) $("smsKeyStatus").textContent = c.hasSmsApiKey ? "(Saved)" : "(Not set)";
  if ($("cfgSmsSenderId")) $("cfgSmsSenderId").value = c.smsSenderId || "";
  if ($("cfgSmsDltTemplateId")) $("cfgSmsDltTemplateId").value = c.smsDltTemplateId || "";
  if ($("cfgSmsAlertTo")) $("cfgSmsAlertTo").value = c.smsAlertTo || "";

  if ($("cfgWhatsappEnabled")) $("cfgWhatsappEnabled").checked = Boolean(c.whatsappEnabled);
  if ($("cfgWhatsappProvider")) $("cfgWhatsappProvider").value = c.whatsappProvider || "meta_cloud";
  if ($("cfgWhatsappPhoneId")) $("cfgWhatsappPhoneId").value = c.whatsappPhoneId || "";
  if ($("cfgWhatsappApiUrl")) $("cfgWhatsappApiUrl").value = c.whatsappApiUrl || "";
  if ($("waTokenStatus")) $("waTokenStatus").textContent = c.hasWhatsappToken ? "(Saved)" : "(Not set)";
  if ($("cfgWhatsappTemplateName")) $("cfgWhatsappTemplateName").value = c.whatsappTemplateName || "";
  if ($("cfgWhatsappAlertTo")) $("cfgWhatsappAlertTo").value = c.whatsappAlertTo || "";

  if ($("cfgTgEnabled")) $("cfgTgEnabled").checked = Boolean(c.telegramEnabled);
  if ($("cfgTgOtpEnabled")) $("cfgTgOtpEnabled").checked = c.telegramOtpEnabled !== false;
  if ($("cfgTgBotUsername")) $("cfgTgBotUsername").value = c.telegramBotUsername || "";
  if ($("cfgTgChatId")) $("cfgTgChatId").value = c.telegramChatId || "";
  if ($("tgTokenStatus")) $("tgTokenStatus").textContent = c.hasTelegramToken ? "(Saved)" : "(Not set)";

  if ($("cfgWebhookEnabled")) $("cfgWebhookEnabled").checked = Boolean(c.webhookEnabled);
  if ($("cfgWebhookUrl")) $("cfgWebhookUrl").value = c.webhookUrl || "";
  if ($("whSecretStatus")) $("whSecretStatus").textContent = c.hasWebhookSecret ? "(Saved)" : "(Not set)";

  if ($("cfgFcmEnabled")) $("cfgFcmEnabled").checked = c.fcmEnabled !== false;
  if ($("fcmKeyStatus")) $("fcmKeyStatus").textContent = c.hasFcmServerKey ? "(Saved / Env)" : "(Not set)";

  if ($("cfgEnableExpiry")) $("cfgEnableExpiry").checked = c.enableExpiryReminders !== false;
  if ($("cfgEnableHealthAlerts")) $("cfgEnableHealthAlerts").checked = c.enableHealthAlerts !== false;
  if ($("cfgEnableRecoveryAlerts")) $("cfgEnableRecoveryAlerts").checked = c.enableRecoveryAlerts !== false;
  if ($("cfgOfflineMinutes")) $("cfgOfflineMinutes").value = String(c.offlineAlertMinutes || 15);
  if ($("cfgAlertEmailTo")) $("cfgAlertEmailTo").value = c.alertEmailTo || "";
  if ($("cfgDiskAlertPct")) $("cfgDiskAlertPct").value = String(c.diskAlertPct || 90);
  if ($("cfgCpuAlertPct")) $("cfgCpuAlertPct").value = String(c.cpuAlertPct || 95);

  setBadgePill("smtpCardBadge", c.smtpConfigured, c.emailEnabled !== false, "Active", "Disabled", "Needs SMTP");
  setBadgePill("smsCardBadge", c.smsConfigured, Boolean(c.smsEnabled), "Active", "Disabled", "Needs Gateway");
  setBadgePill("waCardBadge", c.whatsappConfigured, Boolean(c.whatsappEnabled), "Active", "Disabled", "Needs Credentials");
  setBadgePill("tgCardBadge", c.telegramConfigured || c.telegramOtpConfigured, Boolean(c.telegramEnabled), "Active", "Disabled", "Needs Bot Token");
  setBadgePill("whCardBadge", c.webhookConfigured, Boolean(c.webhookEnabled), "Active", "Disabled", "Needs URL");
  setBadgePill("fcmCardBadge", c.fcmConfigured, c.fcmEnabled !== false, "Active", "Disabled", "Needs Key");

  const grid = $("channelStatusCards");
  if (grid) {
    grid.textContent = "";
    const defs = [
      { title: "Email (SMTP)", desc: c.smtpConfigured ? `${c.smtpHost}:${c.smtpPort} · ${c.smtpFromEmail}` : "Configure host, sender & app password for Email OTP and invoices.", ready: Boolean(c.smtpConfigured), enabled: c.emailEnabled !== false, subtab: "email" },
      { title: "Mobile SMS", desc: c.smsConfigured ? `Provider: ${c.smsProvider || "generic_http"}` : "Enable MSG91, Fast2SMS, or HTTP API for SMS OTP & alerts.", ready: Boolean(c.smsConfigured), enabled: Boolean(c.smsEnabled), subtab: "messaging" },
      { title: "WhatsApp Business", desc: c.whatsappConfigured ? `Provider: ${c.whatsappProvider || "meta_cloud"}` : "Enable Meta Cloud API or HTTP gateway for WhatsApp OTP.", ready: Boolean(c.whatsappConfigured), enabled: Boolean(c.whatsappEnabled), subtab: "messaging" },
      { title: "Telegram Bot", desc: c.telegramConfigured || c.telegramOtpConfigured ? `Chat: ${c.telegramChatId || "Per-user OTP only"}` : "Connect a bot token for NOC alerts & Telegram OTP.", ready: Boolean(c.telegramConfigured || c.telegramOtpConfigured), enabled: Boolean(c.telegramEnabled), subtab: "bots" },
      { title: "Signed Webhook", desc: c.webhookConfigured ? c.webhookUrl : "Forward HMAC-signed offline & health events to Slack/SIEM.", ready: Boolean(c.webhookConfigured), enabled: Boolean(c.webhookEnabled), subtab: "bots" },
      { title: "Mobile Push (FCM)", desc: c.fcmConfigured ? "Ready for Android & iOS push alerts." : "Add FCM Server Key for live camera/door/recovery pushes.", ready: Boolean(c.fcmConfigured), enabled: c.fcmEnabled !== false, subtab: "alerts" },
    ];
    for (const d of defs) {
      const card = document.createElement("div");
      card.className = `channel-card${d.ready ? " is-ready" : ""}`;
      const head = document.createElement("div");
      head.className = "channel-card-head";
      const strong = document.createElement("strong");
      strong.textContent = d.title;
      const badge = document.createElement("span");
      badge.className = `pill-badge ${d.ready ? "ok" : (d.enabled ? "warn" : "")}`;
      badge.textContent = d.ready ? "Active" : (d.enabled ? "Needs Setup" : "Disabled");
      head.append(strong, badge);
      const p = document.createElement("p");
      p.textContent = d.desc;
      const foot = document.createElement("div");
      foot.className = "channel-card-foot";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn secondary sm";
      btn.textContent = d.ready ? "Manage" : "Configure";
      btn.addEventListener("click", () => switchTab("notifications", d.subtab));
      foot.appendChild(btn);
      card.append(head, p, foot);
      grid.appendChild(card);
    }
  }

  const otpList = [];
  if (c.smtpConfigured) otpList.push("Email");
  if (c.smsConfigured) otpList.push("SMS");
  if (c.whatsappConfigured) otpList.push("WhatsApp");
  if (c.telegramOtpConfigured) otpList.push("Telegram");
  if ($("activeOtpChannelsHint")) {
    $("activeOtpChannelsHint").textContent = otpList.length
      ? `Shown to users on Reset Password & mobile apps: ${otpList.join(" · ")}`
      : "None enabled yet — enable and configure at least one channel (Email, SMS, WhatsApp, or Telegram).";
  }
}

async function refreshNotificationsConsole() {
  const res = await api("/api/v1/notifications/config").catch(() => null);
  if (res?.config) populateNotificationsConfig(res.config);
}

async function refreshBillingConsole() {
  if (!$("billingPlansTable")) return;
  const [cfgRes, slabsRes, plansRes, regsRes, ordRes] = await Promise.all([
    api("/api/v1/billing/config").catch(() => null),
    api("/api/v1/billing/slabs").catch(() => null),
    api("/api/v1/billing/plans").catch(() => null),
    api("/api/v1/billing/registrations").catch(() => null),
    api("/api/v1/billing/orders").catch(() => null),
  ]);
  if (cfgRes?.config) {
    const c = cfgRes.config;
    const zeroDec = ["JPY", "KRW", "VND"].includes(String(c.currency || "INR").toUpperCase());
    $("cfgGatewayProvider").value = c.gatewayProvider || "sandbox";
    $("cfgCurrency").value = c.currency || "INR";
    if ($("cfgSlabStrategy")) $("cfgSlabStrategy").value = c.slabPricingStrategy || "graduated";
    if ($("cfgBaseInstallFee")) $("cfgBaseInstallFee").value = String(zeroDec ? (c.baseInstallationMinor || 0) : (c.baseInstallationMinor || 0) / 100);
    if ($("cfgMinChannels")) $("cfgMinChannels").value = String(c.minChannels || 1);
    if ($("cfgMaxChannels")) $("cfgMaxChannels").value = String(c.maxChannels || 256);
    if ($("cfgDefaultChannels")) $("cfgDefaultChannels").value = String(c.defaultChannels || 8);
    if ($("cfgTaxLabel")) $("cfgTaxLabel").value = c.taxLabel || "GST";
    if ($("cfgTaxRatePct")) $("cfgTaxRatePct").value = String(c.taxRatePct ?? 0);
    if ($("cfgTaxInclusive")) $("cfgTaxInclusive").checked = Boolean(c.taxInclusive);
    populateNotificationsConfig(c);
    if ($("webhookRzpUrl")) $("webhookRzpUrl").value = `${window.location.origin}/api/public/billing/webhook/razorpay`;
    if ($("webhookStripeUrl")) $("webhookStripeUrl").value = `${window.location.origin}/api/public/billing/webhook/stripe`;
    $("cfgCompanyName").value = c.companyName || "";
    $("cfgSupportEmail").value = c.supportEmail || "";
    $("cfgSupportPhone").value = c.supportPhone || "";
    $("cfgTermsUrl").value = c.termsUrl || "";
    $("cfgLandingTitle").value = c.landingTitle || "";
    $("cfgLandingSubtitle").value = c.landingSubtitle || "";
    $("cfgRzpKeyId").value = c.razorpayKeyId || "";
    $("cfgStripePub").value = c.stripePublishableKey || "";
    $("cfgAllowCheckout").checked = c.allowSelfServiceCheckout !== false;
    $("cfgAutoExtend").checked = c.autoExtendFromCurrentExpiry !== false;
    $("rzpSecretStatus").textContent = c.hasRazorpaySecret ? "(Saved)" : "(Not set)";
    $("rzpWebhookStatus").textContent = c.hasRazorpayWebhookSecret ? "(Saved)" : "(Not set)";
    $("stripeSecretStatus").textContent = c.hasStripeSecret ? "(Saved)" : "(Not set)";
    $("stripeWebhookStatus").textContent = c.hasStripeWebhookSecret ? "(Saved)" : "(Not set)";
  }
  if (slabsRes?.slabs && $("channelSlabsTable")) {
    renderTable(
      $("channelSlabsTable"),
      ["Slab", "Range", "Per Channel", "Flat Pack", "Status"],
      slabsRes.slabs.map((s) => ({
        raw: s,
        cells: [
          s.label,
          `${s.min_channels}–${s.max_channels} CH`,
          formatMinorPrice(s.per_channel_minor, s.currency),
          formatMinorPrice(s.flat_slab_minor, s.currency),
          s.active ? "Active" : "Hidden",
        ],
      })),
      (s) => {
        const wrap = document.createElement("div");
        wrap.className = "row-gap";
        const editBtn = document.createElement("button");
        editBtn.type = "button";
        editBtn.className = "btn secondary sm";
        editBtn.textContent = "Edit";
        editBtn.addEventListener("click", () => {
          const zeroDec = ["JPY", "KRW", "VND"].includes(String(s.currency || "INR").toUpperCase());
          $("slabFormHeading").textContent = `Editing Tier: ${s.label}`;
          $("slabEditId").value = s.id;
          $("slabLabelInput").value = s.label;
          $("slabMinInput").value = String(s.min_channels);
          $("slabMaxInput").value = String(s.max_channels);
          $("slabPerChInput").value = String(zeroDec ? s.per_channel_minor : s.per_channel_minor / 100);
          $("slabFlatInput").value = String(zeroDec ? s.flat_slab_minor : s.flat_slab_minor / 100);
          $("slabSortInput").value = String(s.sort_order || 10);
          $("slabActiveInput").checked = Boolean(s.active);
          openModal("modalChannelSlab", `Edit Channel Slab · ${s.label}`);
        });
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn danger sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
          await api(`/api/v1/billing/slabs/${encodeURIComponent(s.id)}`, { method: "DELETE" });
          await refreshBillingConsole();
        });
        wrap.append(editBtn, delBtn);
        return wrap;
      }
    );
  }
  if (plansRes?.plans) {
    renderTable(
      $("billingPlansTable"),
      ["Code", "Name", "Model", "Duration", "Price / Rate", "Badge", "Status"],
      plansRes.plans.map((p) => ({
        raw: p,
        cells: [
          p.plan_code,
          p.name,
          p.pricing_model === "channel_slab" ? `Slab (${p.rate_multiplier_pct}%)` : "Fixed",
          p.is_lifetime ? "Lifetime" : `${p.duration_days} days`,
          p.pricing_model === "channel_slab"
            ? `${p.include_base_fee ? "+Base Fee" : "No Base"}`
            : `${formatMinorPrice(p.price_minor, p.currency)} (${p.vms_channels} CH)`,
          p.badge || "-",
          p.active ? "Active" : "Hidden",
        ],
      })),
      (p) => {
        const wrap = document.createElement("div");
        wrap.className = "row-gap";
        const editBtn = document.createElement("button");
        editBtn.type = "button";
        editBtn.className = "btn secondary sm";
        editBtn.textContent = "Edit";
        editBtn.addEventListener("click", () => {
          $("planFormHeading").textContent = `Editing Plan: ${p.name}`;
          $("planEditId").value = p.id;
          $("planCodeInput").value = p.plan_code;
          $("planNameInput").value = p.name;
          if ($("planPricingModelInput")) $("planPricingModelInput").value = p.pricing_model || "fixed";
          if ($("planMultInput")) $("planMultInput").value = String(p.rate_multiplier_pct ?? 100);
          if ($("planIncludeBaseInput")) $("planIncludeBaseInput").checked = p.include_base_fee !== false;
          $("planCurrencyInput").value = p.currency || "INR";
          const zeroDec = ["JPY", "KRW", "VND"].includes(String(p.currency || "INR").toUpperCase());
          $("planPriceInput").value = String(zeroDec ? p.price_minor : p.price_minor / 100);
          $("planDurationInput").value = String(p.duration_days || 365);
          $("planLifetimeInput").checked = Boolean(p.is_lifetime);
          $("planChannelsInput").value = String(p.vms_channels || 32);
          $("planSortInput").value = String(p.sort_order || 10);
          $("planBadgeInput").value = p.badge || "";
          $("planActiveInput").checked = Boolean(p.active);
          $("planDescInput").value = p.description || "";
          $("planFeaturesInput").value = (p.features || []).join("\n");
          openModal("modalBillingPlan", `Edit Plan · ${p.name}`);
        });
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn danger sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
          await api(`/api/v1/billing/plans/${encodeURIComponent(p.id)}`, { method: "DELETE" });
          await refreshBillingConsole();
        });
        wrap.append(editBtn, delBtn);
        return wrap;
      }
    );
  }
  if (regsRes?.registrations && $("customerRegistrationsTable")) {
    const canSendLink = ["super_admin", "partner_admin"].includes(state.user?.role);
    renderTable(
      $("customerRegistrationsTable"),
      ["Customer", "Company / Site", "Contact", "System", "Cameras", "Plan", "Quote", "Device UID", "Status"],
      regsRes.registrations.map((r) => ({
        raw: r,
        cells: [
          r.full_name,
          `${r.company_name || "-"}${r.city ? ` (${r.city})` : ""}`,
          `${r.phone || "-"} · ${r.email}`,
          String(r.system_type || "ivms").toUpperCase(),
          `${r.camera_count || 0} CH`,
          r.plan_name || r.plan_code || "-",
          formatMinorPrice(r.quoted_amount_minor, r.currency),
          r.device_uid || "-",
          r.status,
        ],
      })),
      (r) => {
        const wrap = document.createElement("div");
        wrap.className = "row-gap";
        const q = new URLSearchParams();
        q.set("channels", String(r.camera_count || 8));
        if (r.device_uid) q.set("device_uid", r.device_uid);
        if (r.plan_code) q.set("plan_code", r.plan_code);
        const linkUrl = `${window.location.origin}/register?${q.toString()}`;

        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn secondary sm";
        copyBtn.textContent = "Copy Link";
        copyBtn.addEventListener("click", async () => {
          await navigator.clipboard?.writeText(linkUrl).catch(() => {});
          copyBtn.textContent = "Copied";
          setTimeout(() => { copyBtn.textContent = "Copy Link"; }, 1800);
        });
        wrap.appendChild(copyBtn);

        if (canSendLink && r.email && r.status !== "paid") {
          const emailBtn = document.createElement("button");
          emailBtn.type = "button";
          emailBtn.className = "btn primary sm";
          emailBtn.textContent = r.status === "link_sent" ? "Resend Link" : "Email Pay Link";
          emailBtn.addEventListener("click", async () => {
            emailBtn.disabled = true;
            try {
              await api(`/api/v1/billing/registrations/${encodeURIComponent(r.id)}/send-payment-link`, { method: "POST", body: {} });
              await refreshBillingConsole();
            } catch (err) {
              emailBtn.disabled = false;
              emailBtn.textContent = err.message.slice(0, 26);
            }
          });
          wrap.appendChild(emailBtn);
        }
        return wrap;
      }
    );
  }
  if (ordRes?.orders) {
    renderTable(
      $("billingOrdersTable"),
      ["Order #", "Device UID", "Plan & Channels", "Customer", "Amount", "Gateway", "Status", "License Expires"],
      ordRes.orders.map((o) => ({
        raw: o,
        cells: [
          o.order_number,
          o.device_uid,
          `${o.plan_name || o.plan_code}`,
          `${o.customer_name || "-"} (${o.customer_email || "-"})`,
          formatMinorPrice(o.amount_minor, o.currency),
          o.gateway,
          o.status,
          o.license_expires_at || "-",
        ],
      })),
      (o) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn secondary sm";
        b.textContent = "Invoice";
        b.addEventListener("click", () => {
          const lines = [
            `Order Number : ${o.order_number}`,
            `Status       : ${String(o.status || "").toUpperCase()}`,
            `Customer     : ${o.customer_name || "-"} (${o.customer_email || "-"})`,
            `Company/GST  : ${o.company_name || "-"}${o.tax_id ? ` | GSTIN: ${o.tax_id}` : ""}`,
            `Device UID   : ${o.device_uid}`,
            `Plan         : ${o.plan_name || o.plan_code}`,
            `Channels     : ${o.channel_count || o.entitlements_json?.vms_channels || 32} CH`,
            `Base Fee     : ${formatMinorPrice(o.base_installation_minor || 0, o.currency)}`,
            `Channel Cost : ${formatMinorPrice(o.channel_charge_minor || 0, o.currency)}`,
            ...(Number(o.tax_minor || 0) > 0
              ? [
                  `Taxable Sub  : ${formatMinorPrice(o.subtotal_minor ?? (o.amount_minor - o.tax_minor), o.currency)}`,
                  `${o.tax_label || "GST"} (${o.tax_rate_pct || 0}%) : ${formatMinorPrice(o.tax_minor, o.currency)}`,
                ]
              : []),
            `Total Paid   : ${formatMinorPrice(o.amount_minor, o.currency)} (${o.gateway})`,
            `License Exp  : ${o.is_lifetime ? "Lifetime (Perpetual)" : (o.license_expires_at || "-")}`,
            `Paid At      : ${o.paid_at || o.created_at}`,
          ];
          $("invBody").textContent = lines.join("\n");
          openModal("invoiceModal", `Invoice · ${o.order_number}`);
        });
        return b;
      }
    );
  }
}

$("invCloseBtn")?.addEventListener("click", closeModal);
$("invPrintBtn")?.addEventListener("click", () => window.print());

$("grantDeviceSelect")?.addEventListener("change", (e) => {
  const opt = e.target.selectedOptions?.[0];
  if (opt?.dataset?.uid) $("grantDeviceUidInput").value = opt.dataset.uid;
});

$("offlineDeviceSelect")?.addEventListener("change", (e) => {
  const opt = e.target.selectedOptions?.[0];
  if (opt?.value) $("offlineDeviceUidInput").value = opt.value;
  if (opt?.dataset?.hw) $("offlineHardwareIdInput").value = opt.dataset.hw;
});

$("onlineGrantForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("onlineGrantMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Applying license...";
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    const res = await api("/api/v1/licenses/grant", {
      method: "POST",
      body: {
        deviceId: raw.deviceId || "",
        deviceUid: raw.deviceUid || "",
        planCode: raw.planCode,
        deploymentMode: raw.deploymentMode || "commercial_vms",
        hardwareBinding: (raw.deploymentMode || "commercial_vms") === "non_commercial_hardware" ? "hardware_locked" : "portable",
        durationDays: Number(raw.durationDays || 365),
        expiresAt: raw.expiresAt || "",
        status: raw.status || "active",
        extendFromExisting: $("onlineGrantForm").querySelector('[name="extendFromExisting"]').checked,
        entitlements: { vms_channels: Number(raw.vmsChannels || 32), acs_doors: 4, vdp_stations: 2, attendance_terminals: 2 },
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = `License updated (${res.license?.status}, expires ${String(res.license?.expires_at || "").slice(0, 10)})`;
    showToast("Online license updated", "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("offlineKeyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("offlineKeyMsg");
  if (msgEl) {
    msgEl.className = "small muted";
    msgEl.textContent = "Signing offline key...";
  }
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    const mode = raw.deploymentMode || "commercial_vms";
    const hwVal = String(raw.hardwareId || "").trim();
    const isPortable = mode === "commercial_vms" && (!hwVal || hwVal === "*");
    const r = await api("/api/v1/licenses/offline-keys", {
      method: "POST",
      body: {
        deviceUid: raw.deviceUid || "",
        hardwareId: hwVal,
        deploymentMode: mode,
        hardwareBinding: isPortable ? "portable" : "hardware_locked",
        portable: isPortable,
        planCode: raw.planCode,
        durationDays: Number(raw.durationDays || 365),
        expiresAt: raw.expiresAt || "",
        entitlements: { vms_channels: Number(raw.vmsChannels || 32) },
      },
    });
    $("offlineKeyOut").textContent = r.offlineKey;
    $("offlineKeyOut").classList.remove("hidden");
    if (msgEl) {
      msgEl.className = "ok-text";
      msgEl.textContent = `Signed key generated (${r.key?.expires_at}).`;
    }
    showToast("Offline license key generated", "ok");
    await refreshAll();
  } catch (err) {
    if (msgEl) {
      msgEl.className = "error-text";
      msgEl.textContent = err.message;
    }
  }
});

$("provisionHardwareForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("provisionHardwareMsg");
  const outEl = $("factoryKeyOut");
  if (msgEl) {
    msgEl.className = "small muted";
    msgEl.textContent = "Provisioning factory hardware NVR key...";
  }
  try {
    const res = await api("/api/v1/licensing/provision-hardware-nvr", {
      method: "POST",
      body: {
        channels: Number($("factoryChannels")?.value || 8),
        hardwareId: $("factoryHardwareId")?.value.trim() || "",
        deviceUid: $("factoryDeviceUid")?.value.trim() || "",
        siteName: $("factorySiteName")?.value.trim() || "",
      },
    });
    if (outEl) {
      outEl.textContent = res.factoryKey || "";
      outEl.classList.remove("hidden");
    }
    if (msgEl) {
      msgEl.className = "ok-text";
      msgEl.textContent = `Provisioned ${res.device?.device_uid} (${res.license?.entitlements_json?.vms_channels} CH Lifetime Hardware-Locked).`;
    }
    await refreshAll();
  } catch (err) {
    if (msgEl) {
      msgEl.className = "error-text";
      msgEl.textContent = err.message;
    }
  }
});

$("exportFleetCsvBtn")?.addEventListener("click", async () => {
  try {
    const hdrs = state.token ? { Authorization: `Bearer ${state.token}` } : {};
    if (state.actingOrgId) hdrs["X-Acting-Org-Id"] = state.actingOrgId;
    const res = await fetch("/api/v1/devices/export.csv", { headers: hdrs, credentials: "same-origin" });
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "vigil-devices-fleet.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("Fleet CSV exported", "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("copyLandingUrlBtn")?.addEventListener("click", () => {
  const url = `${window.location.origin}/activate`;
  navigator.clipboard?.writeText(url);
  $("copyLandingUrlBtn").textContent = "Copied!";
  setTimeout(() => { $("copyLandingUrlBtn").textContent = "Copy URL"; }, 1500);
});

$("billingConfigForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("billingConfigMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Saving billing console settings...";
  try {
    await api("/api/v1/billing/config", {
      method: "PUT",
      body: {
        gatewayProvider: $("cfgGatewayProvider").value,
        currency: $("cfgCurrency").value,
        slabPricingStrategy: $("cfgSlabStrategy")?.value || "graduated",
        baseInstallationAmount: Number($("cfgBaseInstallFee")?.value || 0),
        minChannels: Number($("cfgMinChannels")?.value || 1),
        maxChannels: Number($("cfgMaxChannels")?.value || 256),
        defaultChannels: Number($("cfgDefaultChannels")?.value || 8),
        taxLabel: $("cfgTaxLabel")?.value.trim() || "GST",
        taxRatePct: Number($("cfgTaxRatePct")?.value || 0),
        taxInclusive: Boolean($("cfgTaxInclusive")?.checked),
        companyName: $("cfgCompanyName").value.trim(),
        supportEmail: $("cfgSupportEmail").value.trim(),
        supportPhone: $("cfgSupportPhone").value.trim(),
        termsUrl: $("cfgTermsUrl").value.trim(),
        landingTitle: $("cfgLandingTitle").value.trim(),
        landingSubtitle: $("cfgLandingSubtitle").value.trim(),
        razorpayKeyId: $("cfgRzpKeyId").value.trim(),
        razorpayKeySecret: $("cfgRzpSecret").value.trim(),
        razorpayWebhookSecret: $("cfgRzpWebhook").value.trim(),
        stripePublishableKey: $("cfgStripePub").value.trim(),
        stripeSecretKey: $("cfgStripeSecret").value.trim(),
        stripeWebhookSecret: $("cfgStripeWebhook").value.trim(),
        allowSelfServiceCheckout: $("cfgAllowCheckout").checked,
        autoExtendFromCurrentExpiry: $("cfgAutoExtend").checked,
      },
    });
    $("cfgRzpSecret").value = "";
    $("cfgRzpWebhook").value = "";
    $("cfgStripeSecret").value = "";
    $("cfgStripeWebhook").value = "";
    msgEl.className = "ok-text";
    msgEl.textContent = "Gateway & tax configuration saved.";
    await refreshBillingConsole();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("notifRefreshBtn")?.addEventListener("click", async () => {
  await refreshNotificationsConsole();
  showToast("Notification channel status refreshed", "info");
});

$("notificationsConfigForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("notifConfigMsg");
  if (msgEl) { msgEl.className = "small muted"; msgEl.textContent = "Saving notification & channel settings..."; }
  try {
    const res = await api("/api/v1/notifications/config", {
      method: "PUT",
      body: {
        emailEnabled: Boolean($("cfgEmailEnabled")?.checked),
        smtpHost: $("cfgSmtpHost")?.value.trim() || "",
        smtpPort: Number($("cfgSmtpPort")?.value || 587),
        smtpSecure: $("cfgSmtpSecure")?.value || "starttls",
        smtpUser: $("cfgSmtpUser")?.value.trim() || "",
        smtpPass: $("cfgSmtpPass")?.value.trim() || "",
        smtpFromName: $("cfgSmtpFromName")?.value.trim() || "Vigil Portal",
        smtpFromEmail: $("cfgSmtpFromEmail")?.value.trim() || "",
        smsEnabled: Boolean($("cfgSmsEnabled")?.checked),
        smsProvider: $("cfgSmsProvider")?.value || "generic_http",
        smsApiUrl: $("cfgSmsApiUrl")?.value.trim() || "",
        smsApiKey: $("cfgSmsApiKey")?.value.trim() || "",
        smsSenderId: $("cfgSmsSenderId")?.value.trim() || "",
        smsDltTemplateId: $("cfgSmsDltTemplateId")?.value.trim() || "",
        smsAlertTo: $("cfgSmsAlertTo")?.value.trim() || "",
        whatsappEnabled: Boolean($("cfgWhatsappEnabled")?.checked),
        whatsappProvider: $("cfgWhatsappProvider")?.value || "meta_cloud",
        whatsappPhoneId: $("cfgWhatsappPhoneId")?.value.trim() || "",
        whatsappApiUrl: $("cfgWhatsappApiUrl")?.value.trim() || "",
        whatsappApiToken: $("cfgWhatsappToken")?.value.trim() || "",
        whatsappTemplateName: $("cfgWhatsappTemplateName")?.value.trim() || "",
        whatsappAlertTo: $("cfgWhatsappAlertTo")?.value.trim() || "",
        telegramEnabled: Boolean($("cfgTgEnabled")?.checked),
        telegramOtpEnabled: Boolean($("cfgTgOtpEnabled")?.checked),
        telegramBotUsername: $("cfgTgBotUsername")?.value.trim() || "",
        telegramChatId: $("cfgTgChatId")?.value.trim() || "",
        telegramBotToken: $("cfgTgBotToken")?.value.trim() || "",
        webhookEnabled: Boolean($("cfgWebhookEnabled")?.checked),
        webhookUrl: $("cfgWebhookUrl")?.value.trim() || "",
        webhookSecret: $("cfgWebhookSecret")?.value.trim() || "",
        fcmEnabled: Boolean($("cfgFcmEnabled")?.checked),
        fcmServerKey: $("cfgFcmServerKey")?.value.trim() || "",
        enableExpiryReminders: Boolean($("cfgEnableExpiry")?.checked),
        enableHealthAlerts: Boolean($("cfgEnableHealthAlerts")?.checked),
        enableRecoveryAlerts: Boolean($("cfgEnableRecoveryAlerts")?.checked),
        offlineAlertMinutes: Number($("cfgOfflineMinutes")?.value || 15),
        alertEmailTo: $("cfgAlertEmailTo")?.value.trim() || "",
        diskAlertPct: Number($("cfgDiskAlertPct")?.value || 90),
        cpuAlertPct: Number($("cfgCpuAlertPct")?.value || 95),
      },
    });
    ["cfgSmtpPass", "cfgSmsApiKey", "cfgWhatsappToken", "cfgTgBotToken", "cfgWebhookSecret", "cfgFcmServerKey"].forEach((id) => {
      if ($(id)) $(id).value = "";
    });
    if (res?.config) populateNotificationsConfig(res.config);
    if (msgEl) { msgEl.className = "ok-text"; msgEl.textContent = "Notification channels & alert rules saved."; }
    showToast("Notification settings saved", "ok");
    loadPublicAuthOptions().catch(() => {});
  } catch (err) {
    if (msgEl) { msgEl.className = "error-text"; msgEl.textContent = err.message; }
    showToast(err.message, "error");
  }
});

function openNewPlanModal() {
  $("planFormHeading").textContent = "Add a new license plan shown on /activate & /register.";
  $("planEditId").value = "";
  $("billingPlanForm")?.reset();
  $("planActiveInput").checked = true;
  openModal("modalBillingPlan", "Add Customer License Plan");
}
$("resetPlanFormBtn")?.addEventListener("click", openNewPlanModal);
$("openNewPlanBtn")?.addEventListener("click", openNewPlanModal);

$("billingPlanForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("billingPlanMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Saving plan...";
  try {
    await api("/api/v1/billing/plans", {
      method: "POST",
      body: {
        id: $("planEditId").value || undefined,
        planCode: $("planCodeInput").value.trim(),
        name: $("planNameInput").value.trim(),
        pricingModel: $("planPricingModelInput")?.value || "fixed",
        rateMultiplierPct: Number($("planMultInput")?.value || 100),
        includeBaseFee: $("planIncludeBaseInput") ? $("planIncludeBaseInput").checked : true,
        currency: $("planCurrencyInput").value.trim(),
        priceAmount: Number($("planPriceInput").value || 0),
        durationDays: Number($("planDurationInput").value || 365),
        isLifetime: $("planLifetimeInput").checked,
        vmsChannels: Number($("planChannelsInput").value || 32),
        sortOrder: Number($("planSortInput").value || 10),
        badge: $("planBadgeInput").value.trim(),
        active: $("planActiveInput").checked,
        description: $("planDescInput").value.trim(),
        features: $("planFeaturesInput").value,
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = "Plan saved and published to /activate.";
    $("planEditId").value = "";
    showToast("Plan saved", "ok");
    closeModal();
    await refreshBillingConsole();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

function openNewSlabModal() {
  $("slabFormHeading").textContent = "Define camera channel range and pricing tier.";
  $("slabEditId").value = "";
  $("channelSlabForm")?.reset();
  $("slabActiveInput").checked = true;
  openModal("modalChannelSlab", "Add Channel Pricing Slab");
}
$("resetSlabFormBtn")?.addEventListener("click", openNewSlabModal);
$("openNewSlabBtn")?.addEventListener("click", openNewSlabModal);

$("channelSlabForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("channelSlabMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Saving channel slab...";
  try {
    await api("/api/v1/billing/slabs", {
      method: "POST",
      body: {
        id: $("slabEditId").value || undefined,
        label: $("slabLabelInput").value.trim(),
        minChannels: Number($("slabMinInput").value || 1),
        maxChannels: Number($("slabMaxInput").value || 8),
        perChannelAmount: Number($("slabPerChInput").value || 0),
        flatSlabAmount: Number($("slabFlatInput").value || 0),
        currency: $("cfgCurrency")?.value || "INR",
        sortOrder: Number($("slabSortInput").value || 10),
        active: $("slabActiveInput").checked,
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = "Channel slab updated.";
    $("slabEditId").value = "";
    showToast("Channel slab saved", "ok");
    closeModal();
    await refreshBillingConsole();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("createApiClientForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const r = await api("/api/v1/openapi/clients", { method: "POST", body: Object.fromEntries(fd) });
    $("apiClientOut").textContent = JSON.stringify({ appKey: r.client.app_key, appSecret: r.appSecret }, null, 2);
    $("apiClientOut").classList.remove("hidden");
    showToast("API client created", "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("verifyAuditBtn").addEventListener("click", async () => {
  try {
    const r = await api("/api/v1/audit-logs/verify", { method: "POST" });
    const msg = r.valid
      ? `Audit ledger INTACT (${r.totalEntries} entries, head ${String(r.headHash || "").slice(0, 16)}...)`
      : `Audit chain TAMPERED at seq #${r.brokenAtSeq}`;
    $("auditVerifyResult").textContent = msg;
    showToast(msg, r.valid ? "ok" : "error");
  } catch (err) {
    showToast(err.message, "error");
  }
});

function wireCopyUrlButton(btnId, inputId) {
  $(btnId)?.addEventListener("click", async () => {
    const val = $(inputId)?.value || "";
    if (val) await navigator.clipboard?.writeText(val).catch(() => {});
    const btn = $(btnId);
    if (btn) {
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = "Copy"; }, 1800);
    }
  });
}
wireCopyUrlButton("copyRzpWebhookBtn", "webhookRzpUrl");
wireCopyUrlButton("copyStripeWebhookBtn", "webhookStripeUrl");

async function sendChannelTest(channel, inputId, msgId) {
  const msgEl = $(msgId);
  if (msgEl) { msgEl.className = "small muted"; msgEl.textContent = `Sending ${channel.toUpperCase()} test...`; }
  try {
    const to = inputId ? ($(inputId)?.value.trim() || (channel === "email" ? (state.user?.email || "") : "")) : "";
    const r = await api("/api/v1/notifications/test", { method: "POST", body: { channel, to } });
    if (msgEl) {
      msgEl.className = "ok-text";
      msgEl.textContent = `${channel.toUpperCase()} test sent${r.to ? ` to ${r.to}` : ""}${r.mode === "log" ? " (dry-run log mode)" : ""}.`;
    }
    showToast(`${channel.toUpperCase()} test sent`, "ok");
  } catch (err) {
    if (msgEl) { msgEl.className = "error-text"; msgEl.textContent = err.message; }
    showToast(err.message, "error");
  }
}

$("sendTestEmailBtn")?.addEventListener("click", () => sendChannelTest("email", "smtpTestToInput", "smtpTestMsg"));
$("sendTestSmsBtn")?.addEventListener("click", () => sendChannelTest("sms", "smsTestToInput", "smsTestMsg"));
$("sendTestWaBtn")?.addEventListener("click", () => sendChannelTest("whatsapp", "waTestToInput", "waTestMsg"));
$("sendTestTgBtn")?.addEventListener("click", () => sendChannelTest("telegram", "tgTestChatInput", "tgTestMsg"));
$("sendTestWhBtn")?.addEventListener("click", () => sendChannelTest("webhook", null, "whTestMsg"));

$("runMonitorChecksBtn")?.addEventListener("click", async () => {
  const msgEl = $("monitorCheckMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Running expiry reminder & NVR health alert sweep...";
  try {
    const r = await api("/api/v1/notifications/run-checks", { method: "POST", body: {} });
    msgEl.className = "ok-text";
    msgEl.textContent = `Check finished — Expiry reminders sent: ${r.expiry?.sent || 0} (checked ${r.expiry?.checked || 0}), Health alerts sent: ${r.health?.sent || 0} (checked ${r.health?.checked || 0}).`;
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("startMfaSetupBtn")?.addEventListener("click", async () => {
  const msgEl = $("mfaMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Generating authenticator key...";
  try {
    const res = await api("/api/v1/auth/mfa/setup", { method: "POST", body: {} });
    $("mfaSecretText").value = res.secret || "";
    $("mfaUriText").value = res.otpauthUri || "";
    $("mfaSetupDetails")?.classList.remove("hidden");
    msgEl.textContent = "Add this key to your authenticator app, then enter a 6-digit code below.";
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});
wireCopyUrlButton("copyMfaSecretBtn", "mfaSecretText");

$("enableMfaForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("mfaMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Verifying 6-digit authenticator code...";
  try {
    await api("/api/v1/auth/mfa/enable", {
      method: "POST",
      body: { totpCode: $("mfaCodeInput").value.trim() },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = "Two-factor authentication (TOTP) is now enabled for your account.";
    $("mfaSetupDetails")?.classList.add("hidden");
    $("mfaCodeInput").value = "";
    const me = await api("/api/v1/auth/me");
    await enterPortal(me);
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("createLinkageRuleForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("linkageRuleMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Creating linkage rule...";
  try {
    const raw = Object.fromEntries(new FormData(e.target));
    const eventMatch = {};
    if (raw.eventCategory) eventMatch.event_category = raw.eventCategory;
    if (raw.outcome) eventMatch.outcome = raw.outcome;
    const action = { type: raw.actionType || "ptz_preset" };
    if (raw.targetDeviceId) action.device_id = raw.targetDeviceId;
    if (raw.preset) action.preset = raw.preset;
    const res = await api("/api/v1/acs/linkage-rules", {
      method: "POST",
      body: {
        ruleName: raw.ruleName,
        sourceDeviceId: raw.sourceDeviceId || null,
        eventMatch,
        actions: [action],
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = `Linkage rule created: ${res.rule?.rule_name || raw.ruleName}`;
    e.target.reset();
    showToast(`Linkage rule added`, "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

async function pushSelectedOtaToDevices(deviceUids = [], { allOnline = false, pinRelease = true, immediate = true } = {}) {
  const msgEl = $("otaPushMsg");
  const relId = $("otaReleaseSelect")?.value || "";
  if (!relId) {
    if (msgEl) {
      msgEl.className = "error-text";
      msgEl.textContent = "Please upload or select an OTA package first.";
    }
    return;
  }
  if (msgEl) {
    msgEl.className = "small muted";
    msgEl.textContent = immediate ? "Dispatching OTA rollout..." : "Pinning release to selected NVRs...";
  }
  try {
    if (immediate) {
      const r = await api("/api/v1/ota/push", {
        method: "POST",
        body: { releaseId: relId, deviceUids, allOnline, pinRelease },
      });
      if (msgEl) {
        msgEl.className = "ok-text";
        msgEl.textContent = `OTA ${r.version} queued for ${r.queuedCount} NVR(s): ${r.targets.map((t) => t.deviceUid).join(", ")}`;
      }
    } else {
      const r = await api("/api/v1/ota/pin", {
        method: "POST",
        body: { releaseId: relId, deviceUids },
      });
      if (msgEl) {
        msgEl.className = "ok-text";
        msgEl.textContent = `Pinned ${r.release?.version || relId} to ${r.devicesUpdated?.length || 0} NVR(s) for next update check-in.`;
      }
    }
    await refreshAll();
  } catch (err) {
    if (msgEl) {
      msgEl.className = "error-text";
      msgEl.textContent = err.message;
    }
  }
}

function getCheckedOtaDeviceUids() {
  return Array.from(document.querySelectorAll(".ota-dev-chk:checked")).map((c) => c.dataset.uid).filter(Boolean);
}

$("pushCheckedOtaBtn")?.addEventListener("click", () => {
  const uids = getCheckedOtaDeviceUids();
  if (!uids.length) {
    $("otaPushMsg").className = "error-text";
    $("otaPushMsg").textContent = "Check at least one NVR in the table below first.";
    return;
  }
  pushSelectedOtaToDevices(uids);
});

$("pinCheckedOtaBtn")?.addEventListener("click", () => {
  const uids = getCheckedOtaDeviceUids();
  if (!uids.length) {
    $("otaPushMsg").className = "error-text";
    $("otaPushMsg").textContent = "Check at least one NVR in the table below first.";
    return;
  }
  pushSelectedOtaToDevices(uids, { immediate: false });
});

$("pushOnlineOtaBtn")?.addEventListener("click", () => {
  pushSelectedOtaToDevices([], { allOnline: true });
});

$("uploadOtaBundleForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("uploadOtaMsg");
  const file = $("otaBundleFileInput")?.files?.[0];
  if (!file) return;
  const scope = $("otaUploadScope")?.value || "fleet";
  const checkedUids = scope === "selected" ? getCheckedOtaDeviceUids() : [];
  if (scope === "selected" && !checkedUids.length) {
    msgEl.className = "error-text";
    msgEl.textContent = "Check at least one target NVR in the table below before uploading a targeted package.";
    return;
  }
  msgEl.className = "small muted";
  msgEl.textContent = `Uploading ${file.name} (${Math.round(file.size / 1024)} KB)...`;
  try {
    const q = new URLSearchParams({
      channel: $("otaUploadChannel")?.value || "linux",
      version: $("otaUploadVersion")?.value.trim() || "",
      commit: $("otaUploadCommit")?.value.trim() || "",
      branch: $("otaUploadBranch")?.value.trim() || "main",
      message: $("otaUploadNotes")?.value.trim() || "",
    });
    if (checkedUids.length) q.set("target_device_uids", checkedUids.join(","));
    const res = await fetch(`/api/v1/ota/upload?${q.toString()}`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/gzip" },
      body: file,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    msgEl.className = "ok-text";
    msgEl.textContent = `Uploaded ${data.release?.component}:${data.release?.version} (${Math.round((data.sizeBytes || 0) / 1024)} KB, SHA ${String(data.release?.sha256 || "").slice(0, 12)}...).`;
    showToast(`Uploaded ${data.release?.channel || data.channel} OTA bundle (${data.release?.commit || data.commit})`, "ok");
    e.target.reset();
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("publishOtaForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("publishOtaMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Signing & publishing OTA release...";
  try {
    const raw = Object.fromEntries(new FormData(e.target));
    const res = await api("/api/v1/ota/releases", { method: "POST", body: raw });
    msgEl.className = "ok-text";
    msgEl.textContent = `Published ${res.release?.component}:${res.release?.version} with Ed25519 signature.`;
    e.target.reset();
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("createOrgForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("createOrgMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Creating organization...";
  try {
    const raw = Object.fromEntries(new FormData(e.target));
    const res = await api("/api/v1/orgs", { method: "POST", body: raw });
    msgEl.className = "ok-text";
    msgEl.textContent = `Organization created: ${res.org?.name} (${res.org?.org_type})`;
    e.target.reset();
    showToast(`Organization created: ${res.org?.name}`, "ok");
    closeModal();
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("partnerGrantForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("partnerGrantMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Issuing temporary partner grant...";
  try {
    const raw = Object.fromEntries(new FormData(e.target));
    const res = await api("/api/v1/partner-grants", {
      method: "POST",
      body: { partnerOrgId: raw.partnerOrgId, scope: raw.scope, hours: Number(raw.hours || 4) },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = `Partner access approved until ${String(res.grant?.expires_at || "").slice(0, 19)}`;
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("landingSignInBtn")?.addEventListener("click", () => {
  $("landingLoginCard")?.scrollIntoView({ behavior: "smooth", block: "center" });
  $("loginEmail")?.focus();
});

$("billingToggleMonthly")?.addEventListener("click", () => {
  state.billingCycle = "monthly";
  $("billingToggleMonthly")?.classList.add("active");
  $("billingToggleYearly")?.classList.remove("active");
  renderLandingProfile(state.publicProfile);
});

$("billingToggleYearly")?.addEventListener("click", () => {
  state.billingCycle = "yearly";
  $("billingToggleYearly")?.classList.add("active");
  $("billingToggleMonthly")?.classList.remove("active");
  renderLandingProfile(state.publicProfile);
});

$("companyProfileForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd);
    const r = await api("/api/v1/company-profile", { method: "PUT", body });
    if (r?.profile) {
      renderLandingProfile(r.profile);
      populateCompanyProfileForm(r.profile);
    }
    if ($("companyProfileStatus")) $("companyProfileStatus").textContent = "Public company info saved & updated live.";
    showToast("Company landing profile updated", "ok");
  } catch (err) {
    if ($("companyProfileStatus")) $("companyProfileStatus").textContent = err.message;
    showToast(err.message, "error");
  }
});

const LANDING_ECOSYSTEM_TABS = {
  p2p: {
    kicker: "Media & Remote Viewing Plane",
    title: "Direct NVR-to-Mobile P2P Streaming (Untouched)",
    summary: "Live RTSP, MediaMTX, WebRTC, and HLS video relays plus mobile QR pairing stay directly between the NVR and mobile client without proxy bottlenecks.",
    bullets: [
      "Zero disruption to existing mobile app QR pairing and P2P streams",
      "Real-time fleet heartbeat, CPU, RAM, storage, and temperature telemetry",
      "Unified multi-site device tree across NVRs, IP cameras, and edge nodes",
    ],
    specLabel: "Media Plane Architecture",
    metric: "Direct Edge-to-App Relay",
    tags: ["MediaMTX / RTSP", "WebRTC & HLS", "Mobile QR Pairing", "Zero-VPN P2P"],
    note: "Portal control and licensing sync operate independently of live video transport.",
  },
  licensing: {
    kicker: "iVMS Slabs & Hardware Licensing",
    title: "Dual-Mode Commercial VMS & Hardware NVR Keys",
    summary: "Charge commercial iVMS installations by exact camera channel slabs with GST invoicing, while factory-locking 4–64 CH NVR boxes to motherboard/SoC hardware IDs.",
    bullets: [
      "Graduated, volume-unit, or flat channel pack billing strategies",
      "Pay only incremental channel deltas when customers expand cameras",
      "RS256-signed VGL1. offline keys for air-gapped facilities",
    ],
    specLabel: "Cryptographic Entitlement",
    metric: "RS256 Signed · Auto Sync",
    tags: ["4–256+ Channels", "Graduated Slabs", "GST Breakdown", "Razorpay & Stripe"],
    note: "Server recalculates every quote authoritatively from console-configured slabs.",
  },
  acs: {
    kicker: "Unified Physical Security Hub",
    title: "Access Control, SIP Intercoms & Attendance",
    summary: "Control doors, elevator relays, SIP video door phones, and biometric attendance terminals from the same central organization workspace.",
    bullets: [
      "Site and branch grouping across NVR, ACS, VDP, and attendance adapters",
      "Cross-device event linkage rules connecting triggers and camera recordings",
      "Unified device status indicators and online diagnostic lookups",
    ],
    specLabel: "Device Protocol Adapters",
    metric: "ISUP · ISAPI · ONVIF · SIP",
    tags: ["ACS Doors", "SIP Video Door Phone", "Biometric Terminals", "Event Linkage"],
    note: "Designed as one iVMS command plane modeled for multi-device enterprise sites.",
  },
  ota: {
    kicker: "Fleet Lifecycle & Security",
    title: "Signed OTA Rollouts, 2FA & Audit Hash Chain",
    summary: "Publish verified OTA software bundles per NVR or fleet-wide while enforcing TOTP two-factor authentication, SMTP alerts, and tamper-evident audit logs.",
    bullets: [
      "Selective per-NVR OTA bundle targeting with signed package verification",
      "Automated 30/7/1-day license expiry alerts, storage warnings & password resets",
      "Hash-chained audit ledger across licensing, partner, and device changes",
    ],
    specLabel: "Zero-Trust Control Plane",
    metric: "TOTP 2FA · Signed OTA",
    tags: ["Signed OTA Bundles", "TOTP 2FA", "SMTP Alerts", "Audit Hash Chain"],
    note: "CI/CD GitHub Actions uploads deploy bundles directly to Vigil Portal.",
  },
};

let landingEstimateSeq = 0;
let landingEstimateTimer = null;

function renderLandingEcosystem(activeKey = "p2p") {
  const panel = $("landingEcoPanel");
  const tabsWrap = $("landingEcoTabs");
  if (!panel || !tabsWrap) return;

  const key = LANDING_ECOSYSTEM_TABS[activeKey] ? activeKey : "p2p";
  tabsWrap.querySelectorAll("[data-eco]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.eco === key);
  });

  const item = LANDING_ECOSYSTEM_TABS[key];
  panel.textContent = "";

  const detailCard = document.createElement("div");
  detailCard.className = "eco-detail-card";
  const kicker = document.createElement("span");
  kicker.className = "badge info";
  kicker.textContent = item.kicker;
  const heading = document.createElement("h3");
  heading.textContent = item.title;
  const summary = document.createElement("p");
  summary.textContent = item.summary;
  const list = document.createElement("ul");
  list.className = "eco-list";
  for (const bullet of item.bullets) {
    const li = document.createElement("li");
    li.textContent = bullet;
    list.appendChild(li);
  }
  detailCard.append(kicker, heading, summary, list);

  const specCard = document.createElement("div");
  specCard.className = "eco-spec-card";
  const specTop = document.createElement("div");
  const specLabel = document.createElement("div");
  specLabel.className = "muted small";
  specLabel.textContent = item.specLabel;
  const metric = document.createElement("div");
  metric.className = "eco-spec-metric";
  metric.textContent = item.metric;
  specTop.append(specLabel, metric);

  const tagsWrap = document.createElement("div");
  tagsWrap.className = "eco-tags";
  for (const tagText of item.tags) {
    const tag = document.createElement("span");
    tag.className = "badge";
    tag.textContent = tagText;
    tagsWrap.appendChild(tag);
  }

  const note = document.createElement("div");
  note.className = "muted small";
  note.textContent = item.note;

  specCard.append(specTop, tagsWrap, note);
  panel.append(detailCard, specCard);
}

function formatQuoteBreakdownText(quote) {
  const parts = [];
  if (Number(quote.baseInstallationMinor || 0) > 0) {
    parts.push(`Base ${formatMinorPrice(quote.baseInstallationMinor, quote.currency)}`);
  }
  if (Number(quote.channelChargeMinor || 0) > 0) {
    parts.push(`${quote.effectiveChannels} CH ${formatMinorPrice(quote.channelChargeMinor, quote.currency)}`);
  }
  if (Number(quote.taxMinor || 0) > 0) {
    const taxPrefix = quote.taxInclusive ? "incl." : "+";
    parts.push(`${taxPrefix} ${quote.taxLabel || "GST"} (${quote.taxRatePct}%) ${formatMinorPrice(quote.taxMinor, quote.currency)}`);
  }
  const stratLabel = quote.pricingModel === "channel_slab"
    ? (quote.strategy === "flat_slab_pack" ? "Flat Slab Pack" : quote.strategy === "volume_unit" ? "Volume Slab" : "Graduated Slabs")
    : "Fixed Plan";
  return parts.length ? `${stratLabel} · ${parts.join(" + ")}` : stratLabel;
}

async function fetchAndRenderLandingEstimate(channels) {
  const seq = ++landingEstimateSeq;
  const totalEl = $("landingEstTotal");
  const breakdownEl = $("landingEstBreakdown");
  if (!totalEl || !breakdownEl) return;

  try {
    const res = await fetch(`/api/public/billing/quote?plan_code=ivms_onetime&channels=${encodeURIComponent(String(channels))}`, {
      credentials: "same-origin",
    });
    const data = await res.json().catch(() => null);
    if (seq !== landingEstimateSeq) return;
    if (res.ok && data?.quote) {
      const q = data.quote;
      totalEl.textContent = formatMinorPrice(q.totalMinor, q.currency);
      breakdownEl.textContent = formatQuoteBreakdownText(q);
      return;
    }
  } catch {}

  if (seq !== landingEstimateSeq) return;
  const fallbackRateMinor = channels <= 8 ? 25000 : channels <= 16 ? 22500 : channels <= 32 ? 20000 : 17500;
  const fallbackMinor = 150000 + channels * fallbackRateMinor;
  totalEl.textContent = formatMinorPrice(fallbackMinor, "INR");
  breakdownEl.textContent = `Indicative Slab Schedule · Base ${formatMinorPrice(150000, "INR")} + ${channels} CH`;
}

function updateLandingEstimate(rawChannels, immediate = false) {
  const clean = Math.max(1, Math.min(256, Math.round(Number(rawChannels || 16))));
  if ($("landingChBadge")) $("landingChBadge").textContent = `${clean} Channel${clean === 1 ? "" : "s"}`;
  if ($("landingChSlider")) $("landingChSlider").value = String(clean);
  if ($("landingEstCta")) {
    $("landingEstCta").href = `/register?channels=${clean}`;
    $("landingEstCta").textContent = `Register ${clean} CH →`;
  }
  document.querySelectorAll("#landingChPresets [data-est-ch]").forEach((btn) => {
    btn.classList.toggle("active", Number(btn.dataset.estCh) === clean);
  });

  if (landingEstimateTimer) {
    clearTimeout(landingEstimateTimer);
    landingEstimateTimer = null;
  }
  if (immediate) {
    fetchAndRenderLandingEstimate(clean);
  } else {
    landingEstimateTimer = setTimeout(() => fetchAndRenderLandingEstimate(clean), 120);
  }
}

$("landingEcoTabs")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-eco]");
  if (!btn) return;
  renderLandingEcosystem(btn.dataset.eco);
});

$("landingChPresets")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-est-ch]");
  if (!btn) return;
  updateLandingEstimate(btn.dataset.estCh, true);
});

$("landingChSlider")?.addEventListener("input", (e) => {
  updateLandingEstimate(e.target.value, false);
});

// Load public company profile & auto-resume session if already logged in
renderLandingEcosystem("p2p");
updateLandingEstimate(16, true);
loadPublicLandingProfile();
loadPublicAuthOptions();
api("/api/v1/auth/me").then((me) => {
  if (!me.user?.must_change_password) enterPortal(me);
}).catch(() => {});
