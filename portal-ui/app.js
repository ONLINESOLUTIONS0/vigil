const state = {
  user: null,
  orgs: [],
  actingOrgId: "",
  lastLoginPass: "",
  activeTab: "overview",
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
    labelEl.textContent = org ? `${org.name} (${org.org_type})` : "Platform Root";
  }
}

const BADGE_CLASS_MAP = {
  online: "ok",
  bound: "ok",
  active: "ok",
  allow: "ok",
  present: "ok",
  offline: "danger",
  deny: "danger",
  absent: "danger",
  revoked: "danger",
  expired: "danger",
  ring: "warn",
  alert: "warn",
  late: "warn",
  "unclaimed (ready)": "info",
};

function buildCellNode(rawValue) {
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

function renderTable(container, headers, rows, actionBuilder = null) {
  container.textContent = "";
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No records yet.";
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

async function refreshAll() {
  const refreshBtn = $("refreshAllBtn");
  if (refreshBtn) {
    refreshBtn.disabled = true;
    refreshBtn.textContent = "Refreshing...";
  }
  try {
    const [devs, doors, att, vdp, lics, logs, evs] = await Promise.all([
      api("/api/v1/devices"),
      api("/api/v1/acs/doors"),
      api("/api/v1/attendance/daily"),
      api("/api/v1/vdp/calls"),
      api("/api/v1/licenses"),
      api("/api/v1/audit-logs"),
      api("/api/v1/events"),
    ]);

    const kpis = [
      ["Registered Devices", devs.devices.length],
      ["Access Doors", doors.doors.length],
      ["Active VDP Calls", vdp.calls.filter((c) => c.status === "ring").length],
      ["Daily Attendance Rows", att.rows.length],
      ["Audit Chain Entries", logs.logs.length],
    ];
    const kpiWrap = $("overviewKpis");
    kpiWrap.textContent = "";
    for (const [label, val] of kpis) {
      const box = document.createElement("div");
      box.className = "kpi-box";
      const t = document.createElement("div");
      t.className = "muted small";
      t.textContent = label;
      const v = document.createElement("div");
      v.className = "kpi-val";
      v.textContent = String(val);
      box.append(t, v);
      kpiWrap.appendChild(box);
    }

    renderTable(
      $("devicesTable"),
      ["UID", "Category", "Protocol", "Online", "Claim Status", "Hardware ID"],
      devs.devices.map((d) => ({
        raw: d,
        cells: [
          d.device_uid,
          d.device_category,
          d.protocol,
          d.online ? "Online" : "Offline",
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
      }
    );

    const devSel = $("doorDeviceSelect");
    devSel.textContent = "";
    for (const d of devs.devices) {
      const opt = document.createElement("option");
      opt.value = d.id;
      opt.textContent = `${d.device_uid} (${d.device_category})`;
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

    renderTable($("licensesTable"), ["Device ID", "Plan", "Status", "Expires"], lics.licenses.map((l) => ({
      raw: l,
      cells: [l.device_id, l.plan_code, l.status, l.expires_at],
    })));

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
  $("curUserBadge").textContent = `${state.user.email} (${state.user.role})`;
  const sel = $("orgScopeSelect");
  sel.textContent = "";
  for (const o of state.orgs) {
    const opt = document.createElement("option");
    opt.value = o.id;
    opt.textContent = `${o.name} (${o.org_type})`;
    sel.appendChild(opt);
  }
  state.actingOrgId = state.orgs[0]?.id || state.user.org_id;
  updateOrgLabel(state.actingOrgId);
  await refreshAll();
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

$("registerDeviceForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    await api("/api/v1/devices", { method: "POST", body: Object.fromEntries(fd) });
    e.target.reset();
    showToast("Device registered", "ok");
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

$("offlineKeyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    const r = await api("/api/v1/licenses/offline-keys", {
      method: "POST",
      body: { hardwareId: raw.hardwareId, planCode: raw.planCode, entitlements: { vms_channels: Number(raw.vmsChannels || 32) } },
    });
    $("offlineKeyOut").textContent = r.offlineKey;
    $("offlineKeyOut").classList.remove("hidden");
    showToast("Offline license key generated", "ok");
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

// Auto-resume session if already logged in
api("/api/v1/auth/me").then((me) => {
  if (!me.user?.must_change_password) enterPortal(me);
}).catch(() => {});
