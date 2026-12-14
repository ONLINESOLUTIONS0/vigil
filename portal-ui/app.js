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
  devices: [],
  users: [],
  licenses: [],
  offlineKeys: [],
  nvrOta: null,
  publicProfile: DEFAULT_PUBLIC_PROFILE,
  billingCycle: "yearly",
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

function switchTab(tabId) {
  if (!tabId) return;
  const targetPanel = $(`tab-${tabId}`);
  if (!targetPanel) return;

  state.activeTab = tabId;
  let activeLabel = "";

  document.querySelectorAll(".nav-btn").forEach((b) => {
    const isMatch = b.dataset.tab === tabId;
    b.classList.toggle("active", isMatch);
    if (isMatch) {
      activeLabel = b.querySelector("span")?.textContent?.trim() || b.textContent.trim();
    }
  });

  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  targetPanel.classList.remove("hidden");
  if (activeLabel) $("tabTitle").textContent = activeLabel;

  const bottomBtns = document.querySelectorAll("#mobileBottomNav .bottom-nav-btn");
  let matchedBottom = false;
  bottomBtns.forEach((b) => {
    const isMatch = b.dataset.tab === tabId;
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

function syncDurationInputForPlan(planCode, overrideDays = null) {
  const daysEl = $("licDurationDays");
  if (!daysEl) return;
  const plan = String(planCode || "").toLowerCase();
  if (plan === "lifetime") {
    daysEl.value = "";
    daysEl.disabled = true;
    daysEl.required = false;
    return;
  }
  daysEl.disabled = false;
  daysEl.required = true;
  if (overrideDays !== null && overrideDays !== undefined) {
    daysEl.value = String(overrideDays);
  } else if (PLAN_DEFAULT_DAYS[plan]) {
    daysEl.value = String(PLAN_DEFAULT_DAYS[plan]);
  } else if (!daysEl.value) {
    daysEl.value = "30";
  }
}

function populateGrantFormForDevice(deviceId) {
  const lic = state.licenses.find((l) => l.device_id === deviceId);
  if (!lic) return;
  const planSel = $("licPlanSelect");
  const chEl = $("licVmsChannels");
  const statusSel = $("licStatusSelect");
  const plan = String(lic.plan_code || "1y").toLowerCase();
  if (planSel) {
    const hasOpt = Array.from(planSel.options).some((o) => o.value === plan);
    planSel.value = hasOpt ? plan : "custom";
  }
  if (chEl) chEl.value = String(lic.vms_channels || lic.entitlements_json?.vms_channels || 32);
  if (statusSel) statusSel.value = lic.status || "active";
  if (lic.is_lifetime || plan === "lifetime") {
    syncDurationInputForPlan("lifetime");
  } else {
    syncDurationInputForPlan(planSel?.value || plan, computeRemainingDays(lic.expires_at, plan));
  }
}

function renderLicensingSection() {
  const canManage = ["super_admin", "partner_admin"].includes(state.user?.role);
  const hint = $("grantLicenseHint");
  const grantBtn = $("grantLicenseBtn");
  const offBtn = $("offlineKeyBtn");
  if (grantBtn) grantBtn.disabled = !canManage || !state.devices.length;
  if (offBtn) offBtn.disabled = !canManage;
  if (hint) {
    hint.textContent = canManage
      ? "Assign or update cloud plan, camera channel limit, or suspend/reactivate any NVR. Connected NVRs sync immediately over WSS."
      : "View-only access: Super Admin or Partner Admin role is required to modify licenses.";
  }

  const orderedDevs = [...state.devices].sort((a, b) => {
    const aNvr = a.device_category === "nvr" ? 0 : 1;
    const bNvr = b.device_category === "nvr" ? 0 : 1;
    if (aNvr !== bNvr) return aNvr - bNvr;
    return String(a.device_uid || "").localeCompare(String(b.device_uid || ""));
  });

  const devSel = $("licDeviceSelect");
  if (devSel) {
    const prevVal = devSel.value;
    devSel.textContent = "";
    if (!orderedDevs.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No registered devices in scope";
      devSel.appendChild(opt);
    } else {
      for (const d of orderedDevs) {
        const opt = document.createElement("option");
        opt.value = d.id;
        opt.textContent = `${d.device_uid}${d.site_name ? ` — ${d.site_name}` : ""} (${d.org_name || d.category_label || d.device_category})`;
        devSel.appendChild(opt);
      }
      if (prevVal && orderedDevs.some((d) => d.id === prevVal)) {
        devSel.value = prevVal;
      } else {
        populateGrantFormForDevice(devSel.value);
      }
    }
  }

  const offPick = $("offlineDevicePick");
  if (offPick) {
    const prevPick = offPick.value;
    offPick.textContent = "";
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "-- Optional: pick registered device --";
    offPick.appendChild(blank);
    for (const d of orderedDevs) {
      if (!d.hardware_id) continue;
      const opt = document.createElement("option");
      opt.value = d.id;
      opt.textContent = `${d.device_uid}${d.site_name ? ` — ${d.site_name}` : ""} (${String(d.hardware_id).slice(0, 12)}...)`;
      offPick.appendChild(opt);
    }
    if (prevPick && orderedDevs.some((d) => d.id === prevPick)) offPick.value = prevPick;
  }

  renderTable(
    $("licensesTable"),
    ["Device / Site", "Organization", "Plan", "Channels", "Status", "Expires"],
    state.licenses.map((l) => {
      const statusText = String(l.effective_status || l.status || "active").toUpperCase();
      return {
        raw: l,
        cells: [
          buildTextStack(l.device_uid || l.device_id, l.site_name || l.hardware_id || ""),
          l.org_name || "-",
          formatPlanLabel(l.plan_code),
          `${Number(l.vms_channels || l.entitlements_json?.vms_channels || 32)} CH`,
          statusText,
          formatExpiryDate(l.expires_at, l.is_lifetime),
        ],
      };
    }),
    canManage
      ? (lic) => {
          const wrap = document.createElement("div");
          wrap.className = "action-group";

          const editBtn = document.createElement("button");
          editBtn.type = "button";
          editBtn.className = "btn secondary sm";
          editBtn.textContent = "Edit";
          editBtn.addEventListener("click", () => {
            if ($("licDeviceSelect")) $("licDeviceSelect").value = lic.device_id;
            populateGrantFormForDevice(lic.device_id);
            $("grantLicenseForm")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
          });

          const isBlocked = ["suspended", "revoked"].includes(String(lic.status || "").toLowerCase());
          const nextStatus = isBlocked ? "active" : "suspended";
          const toggleBtn = document.createElement("button");
          toggleBtn.type = "button";
          toggleBtn.className = `btn ${isBlocked ? "primary" : "danger"} sm`;
          toggleBtn.textContent = isBlocked ? "Activate" : "Suspend";
          toggleBtn.addEventListener("click", async () => {
            toggleBtn.disabled = true;
            try {
              const plan = String(lic.plan_code || "1y").toLowerCase();
              const res = await api("/api/v1/licenses/grant", {
                method: "POST",
                body: {
                  deviceId: lic.device_id,
                  planCode: plan,
                  durationDays: lic.is_lifetime || plan === "lifetime" ? undefined : computeRemainingDays(lic.expires_at, plan),
                  vmsChannels: Number(lic.vms_channels || lic.entitlements_json?.vms_channels || 32),
                  status: nextStatus,
                },
              });
              showToast(
                `${lic.device_uid || "Device"} license ${nextStatus}${res.pushed_to_nvr ? " (pushed live via WSS)" : ""}`,
                nextStatus === "active" ? "ok" : "info"
              );
              await refreshAll();
            } catch (err) {
              showToast(err.message, "error");
            } finally {
              toggleBtn.disabled = false;
            }
          });

          wrap.append(editBtn, toggleBtn);
          return wrap;
        }
      : null,
    "No cloud licenses issued in this scope yet."
  );

  renderTable(
    $("offlineKeysTable"),
    ["Key Preview", "Device / HW ID", "Plan", "Channels", "Status", "Expires"],
    state.offlineKeys.map((k) => ({
      raw: k,
      cells: [
        k.key_preview || "-",
        buildTextStack(k.device_uid || "Hardware-Locked", k.hardware_id || ""),
        formatPlanLabel(k.plan_code),
        `${Number(k.vms_channels || k.entitlements_json?.vms_channels || 32)} CH`,
        String(k.status || "active").toUpperCase(),
        formatExpiryDate(k.expires_at, String(k.plan_code || "").toLowerCase() === "lifetime"),
      ],
    })),
    null,
    "No offline license keys issued yet."
  );

  renderNvrOtaStatus();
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
    return buildTextStack("Unclaimed (No User)", "Ready to bind via Claim Form");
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
      switchTab("nvrs");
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
    const hay = `${d.device_uid} ${d.site_name || ""} ${d.org_name || ""} ${d.owner_name || ""} ${d.owner_email || ""} ${d.lan_ip || ""} ${d.vpn_ip || ""} ${userText}`.toLowerCase();
    return hay.includes(q);
  });

  renderTable(
    $("nvrsTable"),
    ["NVR UID", "Site / Name", "Type", "Owner / Connected Users", "Organization", "Connection", "Claim Status", "LAN IP / Cameras"],
    filtered.map((d) => ({
      raw: d,
      cells: [
        d.device_uid,
        d.site_name || d.device_uid,
        d.category_label || "NVR / VMS",
        buildNvrUsersNode(d),
        d.org_name || "-",
        formatConnectionStatus(d),
        d.claim_status === "unclaimed" ? "Unclaimed (Ready)" : "Bound",
        buildTextStack(d.lan_ip || d.vpn_ip || "-", `${d.camera_count || 0} cam (${d.online_cameras || 0} online)`),
      ],
    })),
    (d) => {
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
          form.scrollIntoView({ behavior: "smooth", block: "center" });
          codeInput?.focus();
          showToast(`Entered ${d.device_uid} — provide verification code to bind.`, "info");
        });
        return b;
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
      return b;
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

  renderTable(
    $("usersTable"),
    ["Full Name", "Email", "Role", "Organization", "Connected NVR(s)", "Status", "MFA"],
    filtered.map((u) => ({
      raw: u,
      cells: [
        u.full_name || "-",
        u.email,
        formatRoleLabel(u.role),
        u.org_name || "-",
        buildUserNvrsNode(u),
        u.status === "pending_verification" ? "Pending" : (u.status === "active" ? "Active" : "Suspended"),
        u.mfa_enabled ? "Enabled" : "Off",
      ],
    })),
    null,
    "No users match the current filter."
  );

  const shareNvrSel = $("shareNvrSelect");
  if (shareNvrSel) {
    shareNvrSel.textContent = "";
    const boundNvrs = state.devices.filter((d) => d.device_category === "nvr" && d.claim_status !== "unclaimed");
    if (!boundNvrs.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No bound NVR available yet";
      shareNvrSel.appendChild(opt);
    } else {
      for (const n of boundNvrs) {
        const opt = document.createElement("option");
        opt.value = n.id;
        opt.textContent = `${n.device_uid}${n.site_name ? ` — ${n.site_name}` : ""}`;
        shareNvrSel.appendChild(opt);
      }
    }
  }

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
    const [devs, usrs, doors, att, vdp, lics, offKeys, otaRes, logs, evs] = await Promise.all([
      api("/api/v1/devices"),
      api("/api/v1/users"),
      api("/api/v1/acs/doors"),
      api("/api/v1/attendance/daily"),
      api("/api/v1/vdp/calls"),
      api("/api/v1/licenses"),
      api("/api/v1/licenses/offline-keys"),
      api("/api/v1/ota/releases").catch(() => ({})),
      api("/api/v1/audit-logs"),
      api("/api/v1/events"),
    ]);

    state.devices = devs.devices || [];
    state.users = usrs.users || [];
    state.licenses = lics.licenses || [];
    state.offlineKeys = offKeys.keys || [];
    state.nvrOta = otaRes?.nvrOta || null;

    const nvrs = state.devices.filter((d) => d.device_category === "nvr");
    const otherDevices = state.devices.filter((d) => d.device_category !== "nvr");
    const onlineNvrsCount = nvrs.filter((d) => d.online).length;
    const unclaimedNvrsCount = nvrs.filter((d) => d.claim_status === "unclaimed").length;
    const usersWithNvrCount = state.users.filter((u) => (u.linked_nvrs || []).length > 0).length;
    const activeVdpCalls = (vdp.calls || []).filter((c) => c.status === "ring").length;

    if ($("navCountNvrs")) $("navCountNvrs").textContent = String(nvrs.length);
    if ($("navCountUsers")) $("navCountUsers").textContent = String(state.users.length);
    if ($("navCountOther")) $("navCountOther").textContent = String(otherDevices.length);

    const kpis = [
      { label: "NVRs", val: nvrs.length, sub: `${onlineNvrsCount} online · ${unclaimedNvrsCount} unclaimed`, tab: "nvrs" },
      { label: "Portal Users", val: state.users.length, sub: `${usersWithNvrCount} connected to NVR`, tab: "users" },
      { label: "Other Devices", val: otherDevices.length, sub: "Cameras / ACS / VDP / Att.", tab: "fleet" },
      { label: "Access Doors", val: (doors.doors || []).length, sub: `${activeVdpCalls} active VDP calls`, tab: "acs" },
      { label: "Audit Entries", val: (logs.logs || []).length, sub: `${(att.rows || []).length} attendance rows`, tab: "security" },
    ];
    const kpiWrap = $("overviewKpis");
    kpiWrap.textContent = "";
    for (const kpi of kpis) {
      const box = document.createElement("button");
      box.type = "button";
      box.className = "kpi-box clickable";
      box.addEventListener("click", () => switchTab(kpi.tab));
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

    renderTable(
      $("overviewNvrsTable"),
      ["NVR UID", "Site / Name", "Owner / User", "Connection", "Claim"],
      nvrs.slice(0, 8).map((d) => ({
        raw: d,
        cells: [
          d.device_uid,
          d.site_name || d.device_uid,
          buildNvrUsersNode(d),
          formatConnectionStatus(d),
          d.claim_status === "unclaimed" ? "Unclaimed" : "Bound",
        ],
      })),
      null,
      "No NVRs registered in this scope yet."
    );

    renderTable(
      $("overviewUsersTable"),
      ["User", "Role", "Organization", "Connected NVR(s)"],
      state.users.slice(0, 8).map((u) => ({
        raw: u,
        cells: [
          buildTextStack(u.full_name || u.email, u.email),
          formatRoleLabel(u.role),
          u.org_name || "-",
          buildUserNvrsNode(u),
        ],
      })),
      null,
      "No portal users in this scope yet."
    );

    renderNvrsSection();
    renderUsersSection();
    renderOtherDevicesSection();

    const devSel = $("doorDeviceSelect");
    devSel.textContent = "";
    for (const d of state.devices) {
      const opt = document.createElement("option");
      opt.value = d.id;
      opt.textContent = `${d.device_uid} (${d.category_label || d.device_category})`;
      devSel.appendChild(opt);
    }

    renderTable(
      $("doorsTable"),
      ["Door Name", "Index", "Mode", "Multi-Card", "SIP Ext"],
      doors.doors.map((d) => ({ raw: d, cells: [d.door_name, d.door_index, d.door_mode, d.multi_card_count, d.sip_extension || "-"] })),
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

    renderTable($("attendanceTable"), ["Employee", "Name", "Status", "Worked (min)", "Late (min)"], att.rows.map((r) => ({
      raw: r,
      cells: [r.employeeNo, r.fullName, r.status, r.workedMins, r.lateMins],
    })));

    renderTable($("vdpCallsTable"), ["Call ID", "Caller", "Callee", "Status", "Started"], vdp.calls.map((c) => ({
      raw: c,
      cells: [c.id, c.caller_ext, c.callee_ext, c.status, c.started_at],
    })));

    renderLicensingSection();

    renderTable($("recentEventsTable"), ["Time", "Category", "Outcome", "Mode"], evs.events.map((e) => ({
      raw: e,
      cells: [e.occurred_at, e.event_category, e.outcome, e.verify_mode],
    })));

    renderTable($("auditLogsTable"), ["Seq", "Action", "Outcome", "Target", "Entry Hash"], logs.logs.map((l) => ({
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

  $("createUserForm")?.classList.toggle(
    "hidden",
    !["super_admin", "partner_admin", "org_owner"].includes(state.user.role)
  );
  $("shareNvrForm")?.classList.toggle("hidden", state.user.role === "viewer");
  $("companyProfileForm")?.classList.toggle("hidden", state.user.role !== "super_admin");
  $("otaUploadForm")?.classList.toggle("hidden", state.user.role !== "super_admin");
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
      btn.href = plan.id === "trial" ? "#landingLoginCard" : "#landing-contact";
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

$("mobileMenuBtn")?.addEventListener("click", toggleDrawer);
$("sidebarCloseBtn")?.addEventListener("click", closeDrawer);
$("sidebarBackdrop")?.addEventListener("click", closeDrawer);

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeDrawer();
});

const desktopMq = window.matchMedia("(min-width: 961px)");
desktopMq.addEventListener?.("change", (e) => {
  if (e.matches) closeDrawer();
});

$("navMenu").addEventListener("click", (e) => {
  const btn = e.target.closest(".nav-btn");
  if (!btn) return;
  switchTab(btn.dataset.tab);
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
  try {
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd);
    const res = await api("/api/v1/users", { method: "POST", body });
    e.target.reset();
    if ($("userOrgSelect")) $("userOrgSelect").value = state.actingOrgId || state.user?.org_id || state.orgs[0]?.id || "";
    showToast(`Created user ${res.user?.email || body.email}`, "ok");
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("shareNvrForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const body = {
      deviceId: fd.get("deviceId"),
      recipientEmail: fd.get("recipientEmail"),
      validHours: Number(fd.get("validHours") || 0),
      canLive: true,
      canPlayback: fd.get("canPlayback") === "on",
      canPtz: fd.get("canPtz") === "on",
    };
    if (!body.deviceId) throw new Error("Select a bound NVR first.");
    await api("/api/v1/shares", { method: "POST", body });
    e.target.reset();
    showToast(`Shared NVR access with ${body.recipientEmail}`, "ok");
    await refreshAll();
  } catch (err) {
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
      payload.category === "nvr" ? "NVR registered — view it in the NVRs tab" : "Hardware registered",
      "ok"
    );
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
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("flushSyncBtn").addEventListener("click", async () => {
  try {
    const r = await api("/api/v1/acs/sync-queue/flush", { method: "POST" });
    const msg = `Dispatched ${r.dispatchedCount} queued controller task(s).`;
    $("acsStatusText").textContent = msg;
    showToast(msg, "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("forgiveApbBtn").addEventListener("click", async () => {
  try {
    await api("/api/v1/acs/anti-passback/forgive", { method: "POST", body: {} });
    const msg = "Anti-passback zone states cleared.";
    $("acsStatusText").textContent = msg;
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
    showToast("Person enrolled", "ok");
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("createShiftForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    await api("/api/v1/attendance/shifts", { method: "POST", body: Object.fromEntries(fd) });
    showToast("Shift saved", "ok");
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
  }
});

$("licPlanSelect")?.addEventListener("change", (e) => {
  syncDurationInputForPlan(e.target.value);
});

$("licDeviceSelect")?.addEventListener("change", (e) => {
  populateGrantFormForDevice(e.target.value);
});

$("offlineDevicePick")?.addEventListener("change", (e) => {
  const dev = state.devices.find((d) => d.id === e.target.value);
  if ($("offlineHardwareId")) $("offlineHardwareId").value = dev?.hardware_id || "";
  if ($("offlineDeviceUid")) $("offlineDeviceUid").value = dev?.device_uid || "";
});

$("grantLicenseForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    if (!raw.deviceId) throw new Error("Select a registered device first.");
    const res = await api("/api/v1/licenses/grant", {
      method: "POST",
      body: {
        deviceId: raw.deviceId,
        planCode: raw.planCode,
        durationDays: raw.durationDays ? Number(raw.durationDays) : undefined,
        vmsChannels: Number(raw.vmsChannels || 32),
        status: raw.status || "active",
      },
    });
    const statusMsg = res.pushed_to_nvr
      ? `Applied ${formatPlanLabel(res.license?.plan_code)} (${res.license?.status}) and pushed live via WSS.`
      : `Applied ${formatPlanLabel(res.license?.plan_code)} (${res.license?.status}). NVR will sync on next heartbeat.`;
    if ($("grantLicenseStatus")) $("grantLicenseStatus").textContent = statusMsg;
    showToast(statusMsg, "ok");
    await refreshAll();
  } catch (err) {
    if ($("grantLicenseStatus")) $("grantLicenseStatus").textContent = err.message;
    showToast(err.message, "error");
  }
});

$("offlineKeyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    const r = await api("/api/v1/licenses/offline-keys", {
      method: "POST",
      body: {
        deviceUid: raw.deviceUid || "",
        hardwareId: raw.hardwareId,
        planCode: raw.planCode,
        entitlements: { vms_channels: Number(raw.vmsChannels || 32) },
      },
    });
    $("offlineKeyOut").textContent = r.offlineKey;
    $("offlineKeyOut").classList.remove("hidden");
    showToast("Offline license key generated", "ok");
    await refreshAll();
  } catch (err) {
    showToast(err.message, "error");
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

$("otaUploadForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("otaUploadBtn");
  const stEl = $("otaUploadStatus");
  const file = $("otaBundleFile")?.files?.[0];
  if (!file) {
    showToast("Select a .tar.gz OTA bundle file first.", "error");
    return;
  }
  const channel = $("otaUploadChannel")?.value || "windows";
  const commit = ($("otaUploadCommit")?.value || "").trim();
  const message = ($("otaUploadMessage")?.value || "").trim();
  if (!commit) {
    showToast("Commit / Version tag is required.", "error");
    return;
  }
  if (btn) btn.disabled = true;
  if (stEl) stEl.textContent = `Uploading ${(file.size / (1024 * 1024)).toFixed(2)} MB...`;
  try {
    const qs = new URLSearchParams({ channel, commit, branch: "main", message });
    const res = await fetch(`/api/v1/ota/upload?${qs.toString()}`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/gzip" },
      body: file,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    if (stEl) stEl.textContent = `Published ${data.channel} (${data.commit}) · SHA-256 ${String(data.sha256 || "").slice(0, 14)}...`;
    showToast(`Published ${data.channel} OTA bundle (${data.commit})`, "ok");
    e.target.reset();
    await refreshAll();
  } catch (err) {
    if (stEl) stEl.textContent = err.message;
    showToast(err.message, "error");
  } finally {
    if (btn) btn.disabled = false;
  }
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

// Load public company profile & auto-resume session if already logged in
loadPublicLandingProfile();
api("/api/v1/auth/me").then((me) => {
  if (!me.user?.must_change_password) enterPortal(me);
}).catch(() => {});
