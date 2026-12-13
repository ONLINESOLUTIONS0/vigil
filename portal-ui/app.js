const state = {
  user: null,
  orgs: [],
  actingOrgId: "",
  lastLoginPass: "",
};

const $ = (id) => document.getElementById(id);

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
    for (const cell of row.cells) {
      const td = document.createElement("td");
      td.textContent = String(cell ?? "");
      tr.appendChild(td);
    }
    if (actionBuilder) {
      const td = document.createElement("td");
      const btn = actionBuilder(row.raw);
      if (btn) td.appendChild(btn);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

async function refreshAll() {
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
      b.className = "btn secondary sm";
      b.textContent = "Unbind";
      b.addEventListener("click", async () => {
        await api("/api/v1/devices/unbind", { method: "POST", body: { device_uid: d.device_uid } });
        await refreshAll();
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
      b.className = "btn primary sm";
      b.textContent = "Remote Unlock";
      b.addEventListener("click", async () => {
        await api(`/api/v1/acs/doors/${encodeURIComponent(door.id)}/unlock`, { method: "POST", body: { cmd: "open" } });
        $("acsStatusText").textContent = `Unlocked door: ${door.door_name}`;
        await refreshAll();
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

$("navMenu").addEventListener("click", (e) => {
  const btn = e.target.closest(".nav-btn");
  if (!btn) return;
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
  btn.classList.add("active");
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  $(`tab-${btn.dataset.tab}`).classList.remove("hidden");
  $("tabTitle").textContent = btn.textContent;
});

$("orgScopeSelect").addEventListener("change", async (e) => {
  state.actingOrgId = e.target.value;
  await refreshAll();
});
$("refreshAllBtn").addEventListener("click", refreshAll);
$("logoutBtn").addEventListener("click", async () => {
  await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
  location.reload();
});

$("registerDeviceForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  await api("/api/v1/devices", { method: "POST", body: Object.fromEntries(fd) });
  e.target.reset();
  await refreshAll();
});

$("claimNvrForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = $("claimResult");
  try {
    const fd = new FormData(e.target);
    const res = await api("/api/v1/devices/claim", { method: "POST", body: Object.fromEntries(fd) });
    statusEl.textContent = `Bound ${res.device?.device_uid || "NVR"} successfully!`;
    e.target.reset();
    await refreshAll();
  } catch (err) {
    statusEl.textContent = err.message;
  }
});

$("pairingTokenForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const res = await api("/api/v1/devices/pairing-token", { method: "POST", body: Object.fromEntries(fd) });
  $("pairingResult").textContent = JSON.stringify(res, null, 2);
  $("pairingResult").classList.remove("hidden");
});

$("createDoorForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  await api("/api/v1/acs/doors", { method: "POST", body: Object.fromEntries(fd) });
  e.target.reset();
  await refreshAll();
});

$("flushSyncBtn").addEventListener("click", async () => {
  const r = await api("/api/v1/acs/sync-queue/flush", { method: "POST" });
  $("acsStatusText").textContent = `Dispatched ${r.dispatchedCount} queued controller task(s).`;
});
$("forgiveApbBtn").addEventListener("click", async () => {
  await api("/api/v1/acs/anti-passback/forgive", { method: "POST", body: {} });
  $("acsStatusText").textContent = "Anti-passback zone states cleared.";
});

$("createPersonForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  await api("/api/v1/acs/persons", { method: "POST", body: Object.fromEntries(fd) });
  e.target.reset();
  await refreshAll();
});

$("createShiftForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  await api("/api/v1/attendance/shifts", { method: "POST", body: Object.fromEntries(fd) });
  await refreshAll();
});

$("offlineKeyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const raw = Object.fromEntries(fd);
  const r = await api("/api/v1/licenses/offline-keys", {
    method: "POST",
    body: { hardwareId: raw.hardwareId, planCode: raw.planCode, entitlements: { vms_channels: Number(raw.vmsChannels || 32) } },
  });
  $("offlineKeyOut").textContent = r.offlineKey;
  $("offlineKeyOut").classList.remove("hidden");
});

$("createApiClientForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const r = await api("/api/v1/openapi/clients", { method: "POST", body: Object.fromEntries(fd) });
  $("apiClientOut").textContent = JSON.stringify({ appKey: r.client.app_key, appSecret: r.appSecret }, null, 2);
  $("apiClientOut").classList.remove("hidden");
});

$("verifyAuditBtn").addEventListener("click", async () => {
  const r = await api("/api/v1/audit-logs/verify", { method: "POST" });
  $("auditVerifyResult").textContent = r.valid
    ? `Audit ledger INTACT (${r.totalEntries} entries, head ${String(r.headHash || "").slice(0, 16)}...)`
    : `Audit chain TAMPERED at seq #${r.brokenAtSeq}`;
});

// Auto-resume session if already logged in
api("/api/v1/auth/me").then((me) => {
  if (!me.user?.must_change_password) enterPortal(me);
}).catch(() => {});
