const state = {
  user: null,
  orgs: [],
  actingOrgId: "",
  lastLoginPass: "",
  devices: [],
  sites: [],
  deviceFilter: "all",
  siteFilter: "",
  inspectedDeviceUid: "",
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

async function openDeviceInspector(dev) {
  if (!dev) return;
  state.inspectedDeviceUid = dev.device_uid;
  const card = $("deviceInspectorCard");
  card.classList.remove("hidden");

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

  const meta = $("inspectorMeta");
  meta.textContent = "";
  const items = [
    ["Status", `${dev.online ? "Online" : "Offline"}${dev.relay_connected ? " · Relay" : ""}`],
    ["Health (CPU / RAM / Disk)", `${dev.cpu_pct ?? "-"}% / ${dev.ram_pct ?? "-"}% / ${dev.disk_used_pct ?? "-"}%${dev.cpu_temp_c != null ? ` (${dev.cpu_temp_c}°C)` : ""}`],
    ["LAN / VPN IP", `${dev.lan_ip || "-"} / ${dev.vpn_ip || "-"}`],
    ["License", `${dev.license_status || "-"} (${dev.channel_limit || 32} CH)`],
    ["Expiry", dev.license_expires_at ? dev.license_expires_at.slice(0, 10) : "-"],
    ["Cameras / Firmware", `${dev.online_cameras || 0}/${dev.total_cameras || 0} · v${dev.firmware_version || "-"}`],
  ];
  for (const [k, v] of items) {
    const cell = document.createElement("div");
    cell.className = "inspector-cell";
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
      ...(details?.commands || []).map((c) => ({ raw: c, cells: ["Cmd", c.command_type, c.status, c.result || "-", String(c.created_at || "").slice(0, 16)] })),
      ...(details?.backups || []).map((b) => ({ raw: b, cells: ["Backup", `#${b.id}`, `${b.size_bytes} B`, "Encrypted", String(b.created_at || "").slice(0, 16)] })),
    ];
    renderTable($("inspectorCmdsTable"), ["Type", "Action", "Status", "Detail", "Time"], cmdRows.slice(0, 12));
  }
  if ($("inspectorAlertsTable")) {
    renderTable(
      $("inspectorAlertsTable"),
      ["Category", "Outcome", "Mode", "Time"],
      (details?.alerts || []).slice(0, 10).map((a) => ({
        raw: a,
        cells: [a.event_category || "alert", a.outcome || "-", a.verify_mode || "-", String(a.occurred_at || "").slice(0, 16)],
      }))
    );
  }

  $("inspectorMsg").textContent = "";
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
      ctrlBtn.addEventListener("click", () => openDeviceInspector(d));
      wrap.appendChild(ctrlBtn);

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

async function refreshAll() {
  const [devs, sitesRes, doors, vdp, lics, offKeys, shares, logs, evs, otaRes, rulesRes, orgsRes, usersRes] = await Promise.all([
    api("/api/v1/devices"),
    api("/api/v1/sites").catch(() => ({ sites: [] })),
    api("/api/v1/acs/doors"),
    api("/api/v1/vdp/calls"),
    api("/api/v1/licenses"),
    api("/api/v1/licenses/offline-keys").catch(() => ({ keys: [] })),
    api("/api/v1/shares").catch(() => ({ shares: [] })),
    api("/api/v1/audit-logs"),
    api("/api/v1/events"),
    api("/api/v1/ota/releases").catch(() => ({ releases: [] })),
    api("/api/v1/acs/linkage-rules").catch(() => ({ rules: [] })),
    api("/api/v1/orgs").catch(() => ({ organizations: [] })),
    api("/api/v1/users").catch(() => ({ users: [] })),
  ]);

  state.devices = devs.devices || [];
  state.sites = sitesRes.sites || [];
  if (orgsRes?.organizations?.length) state.orgs = orgsRes.organizations;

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

  const onlineCount = state.devices.filter((d) => d.online || d.relay_connected).length;
  const nvrCount = state.devices.filter((d) => d.device_category === "nvr").length;
  const activeLicCount = (lics.licenses || []).filter((l) => l.status === "active").length;
  const kpis = [
    ["Total Devices", state.devices.length],
    ["Online / Relay", onlineCount],
    ["NVRs & iVMS", nvrCount],
    ["Access Doors", (doors.doors || []).length],
    ["Active VDP Calls", (vdp.calls || []).filter((c) => c.status === "ring").length],
    ["Active Licenses", activeLicCount],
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

  if ($("overviewDeviceSummaryTable")) {
    renderTable(
      $("overviewDeviceSummaryTable"),
      ["Device UID", "Site", "Category", "Status", "Cameras / CH", "License"],
      state.devices.slice(0, 20).map((d) => ({
        raw: d,
        cells: [
          d.device_uid,
          d.site_name || "-",
          d.device_category,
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
          document.querySelector('.nav-btn[data-tab="fleet"]')?.click();
          openDeviceInspector(d);
        });
        return b;
      }
    );
  }

  renderUnifiedFleetTable();
  if (state.inspectedDeviceUid) {
    const updatedDev = state.devices.find((d) => d.device_uid === state.inspectedDeviceUid);
    if (updatedDev) openDeviceInspector(updatedDev);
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
      opt.textContent = `${d.device_uid} · ${d.site_name || d.device_category}`;
      if (d.id === prev) opt.selected = true;
      el.appendChild(opt);
    }
  };
  populateDeviceSelect($("doorDeviceSelect"));
  populateDeviceSelect($("shareDeviceSelect"));
  populateDeviceSelect($("linkageSourceDevice"), "Any Device in Org");
  populateDeviceSelect($("linkageTargetDevice"), "-- Select Target Device --");

  const grantSel = $("grantDeviceSelect");
  const offSel = $("offlineDeviceSelect");
  if (grantSel) {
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
      grantSel.appendChild(opt);
    }
  }
  if (offSel) {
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
      offSel.appendChild(opt);
    }
  }

  renderTable(
    $("doorsTable"),
    ["Door Name", "Index", "Mode", "Multi-Card", "SIP Ext"],
    (doors.doors || []).map((d) => ({ raw: d, cells: [d.door_name, d.door_index, d.door_mode, d.multi_card_count, d.sip_extension || "-"] })),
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
    (lics.licenses || []).map((l) => {
      const dev = devById.get(l.device_id);
      const mode = l.deployment_mode || l.entitlements_json?.deployment_mode || "commercial_vms";
      const modeText = mode === "non_commercial_hardware" ? "Hardware NVR (Locked)" : "Commercial VMS (Floating)";
      return {
        raw: l,
        cells: [
          dev?.device_uid || l.device_id,
          modeText,
          l.plan_code,
          l.entitlements_json?.vms_channels || 32,
          l.status,
          l.expires_at,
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
          await refreshAll();
        });
        wrap.appendChild(stBtn);
      }
      return wrap.childNodes.length ? wrap : null;
    }
  );

  if ($("offlineKeysTable")) {
    renderTable($("offlineKeysTable"), ["Device UID", "Hardware ID", "Plan", "Expires", "Preview"], (offKeys.keys || []).map((k) => ({
      raw: k,
      cells: [k.device_uid || "-", k.hardware_id, k.plan_code, k.expires_at, k.key_preview || "-"],
    })));
  }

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
      for (const o of state.orgs) {
        const opt = document.createElement("option");
        opt.value = o.id;
        opt.textContent = `${o.name} (${o.org_type})`;
        if (o.id === prevScope) opt.selected = true;
        scopeSel.appendChild(opt);
      }
    }
    const userOrgSel = $("userOrgSelect");
    if (userOrgSel) {
      userOrgSel.textContent = "";
      for (const o of state.orgs) {
        const opt = document.createElement("option");
        opt.value = o.id;
        opt.textContent = `${o.name} (${o.org_type})`;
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
  if ($("usersTable")) {
    const orgById = new Map(state.orgs.map((o) => [o.id, o]));
    renderTable($("usersTable"), ["Name", "Email", "Organization", "Role", "Status"], (usersRes?.users || []).map((u) => ({
      raw: u,
      cells: [u.full_name, u.email, orgById.get(u.org_id)?.name || u.org_id, u.role, u.status],
    })));
  }

  if ($("sharesTable")) {
    renderTable(
      $("sharesTable"),
      ["Device", "Grantee", "Permissions", "Expires", "Status"],
      (shares.shares || []).map((s) => {
        const dev = devById.get(s.device_id);
        const perms = [
          s.can_live ? "Live" : "",
          s.can_playback ? "Playback" : "",
          s.can_ptz ? "PTZ" : "",
          s.can_unlock_door ? "Door" : "",
        ].filter(Boolean).join(", ");
        return {
          raw: s,
          cells: [dev?.device_uid || s.device_id, s.grantee_email || s.grantee_user_id, perms || "Live", String(s.expires_at || "").slice(0, 10), s.revoked_at ? "Revoked" : "Active"],
        };
      }),
      (s) => {
        if (s.revoked_at) return null;
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn danger sm";
        b.textContent = "Revoke";
        b.addEventListener("click", async () => {
          await api(`/api/v1/shares/${encodeURIComponent(s.id)}`, { method: "DELETE" });
          await refreshAll();
        });
        return b;
      }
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
}

async function enterPortal(meData) {
  state.user = meData.user;
  state.orgs = meData.organizations || [];
  $("loginView").classList.add("hidden");
  $("appShell").classList.remove("hidden");
  $("curUserBadge").textContent = `${state.user.email} (${state.user.role})`;
  const mfaBadge = $("mfaStatusBadge");
  if (mfaBadge) {
    mfaBadge.textContent = state.user.mfa_enabled ? "2FA Active" : "2FA Not Enabled";
    mfaBadge.className = `pill-badge ${state.user.mfa_enabled ? "ok" : "warn"}`;
  }
  const isPlatformAdmin = ["super_admin", "partner_admin"].includes(state.user.role);
  $("adminBillingConfigGrid")?.classList.toggle("hidden", !isPlatformAdmin);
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

$("openForgotPwBtn")?.addEventListener("click", () => {
  $("authError").classList.add("hidden");
  $("loginForm").classList.add("hidden");
  $("forgotPwBox")?.classList.remove("hidden");
  if ($("loginEmail").value && !$("forgotEmailInput").value) {
    $("forgotEmailInput").value = $("loginEmail").value;
  }
});

$("backToLoginBtn")?.addEventListener("click", () => {
  $("forgotPwBox")?.classList.add("hidden");
  $("loginForm").classList.remove("hidden");
});

$("forgotRequestForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("forgotReqMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Sending OTP to your email...";
  try {
    const res = await api("/api/v1/auth/forgot-password", {
      method: "POST",
      body: { email: $("forgotEmailInput").value.trim() },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = res.message || "If the account exists, a 6-digit OTP has been emailed.";
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("forgotResetForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("forgotResetMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Verifying OTP & resetting password...";
  try {
    await api("/api/v1/auth/reset-password", {
      method: "POST",
      body: {
        email: $("forgotEmailInput").value.trim(),
        otp: $("resetOtpInput").value.trim(),
        newPassword: $("resetNewPwInput").value,
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = "Password updated! Returning to Sign In...";
    $("loginEmail").value = $("forgotEmailInput").value.trim();
    setTimeout(() => {
      $("forgotPwBox")?.classList.add("hidden");
      $("loginForm").classList.remove("hidden");
    }, 900);
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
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
  const fd = new FormData(e.target);
  const res = await api("/api/v1/sites", { method: "POST", body: Object.fromEntries(fd) });
  $("siteMsg").textContent = `Site '${res.site?.name}' added.`;
  e.target.reset();
  await refreshAll();
});

$("inspectorAssignSiteBtn")?.addEventListener("click", async () => {
  if (!state.inspectedDeviceUid) return;
  const siteId = $("inspectorSiteSelect")?.value || "";
  await api("/api/v1/devices/assign-site", {
    method: "POST",
    body: { deviceUid: state.inspectedDeviceUid, siteId },
  });
  await refreshAll();
});

$("inspectorCloseBtn")?.addEventListener("click", () => {
  state.inspectedDeviceUid = "";
  $("deviceInspectorCard")?.classList.add("hidden");
});
$("inspectorSyncBtn")?.addEventListener("click", () => state.inspectedDeviceUid && sendDeviceCmd(state.inspectedDeviceUid, "sync_license"));
$("inspectorBackupBtn")?.addEventListener("click", () => state.inspectedDeviceUid && sendDeviceCmd(state.inspectedDeviceUid, "backup_now"));
$("inspectorPushOtaBtn")?.addEventListener("click", async () => {
  if (!state.inspectedDeviceUid) return;
  const msgEl = $("inspectorMsg");
  if (msgEl) msgEl.textContent = `Queuing OTA update for ${state.inspectedDeviceUid}...`;
  try {
    const relId = $("otaReleaseSelect")?.value || "";
    const r = await api("/api/v1/ota/push", {
      method: "POST",
      body: { releaseId: relId, deviceUids: [state.inspectedDeviceUid] },
    });
    if (msgEl) msgEl.textContent = `OTA ${r.version || ""} queued for ${state.inspectedDeviceUid}.`;
    await refreshAll();
  } catch (err) {
    if (msgEl) msgEl.textContent = `OTA error: ${err.message}`;
  }
});
$("inspectorRebootBtn")?.addEventListener("click", () => {
  if (state.inspectedDeviceUid && confirm(`Reboot ${state.inspectedDeviceUid}?`)) {
    sendDeviceCmd(state.inspectedDeviceUid, "reboot");
  }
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
    statusEl.textContent = `Bound ${res.device?.device_uid || "device"} successfully!`;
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
  $("acsStatusText").textContent = "Access credential provisioned and queued to controller.";
  await refreshAll();
});

$("shareDeviceForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("shareMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Sharing device...";
  try {
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd);
    await api("/api/v1/shares", {
      method: "POST",
      body: {
        deviceId: raw.deviceId,
        recipientEmail: raw.recipientEmail,
        canLive: e.target.querySelector('[name="canLive"]').checked,
        canPlayback: e.target.querySelector('[name="canPlayback"]').checked,
        canPtz: e.target.querySelector('[name="canPtz"]').checked,
        canUnlockDoor: e.target.querySelector('[name="canUnlockDoor"]').checked,
        validHours: Number(raw.validHours || 24),
      },
    });
    msgEl.className = "ok-text";
    msgEl.textContent = `Device shared with ${raw.recipientEmail}.`;
    e.target.reset();
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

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
    if ($("cfgSmtpHost")) $("cfgSmtpHost").value = c.smtpHost || "";
    if ($("cfgSmtpPort")) $("cfgSmtpPort").value = String(c.smtpPort || 587);
    if ($("cfgSmtpSecure")) $("cfgSmtpSecure").value = c.smtpSecure || "starttls";
    if ($("cfgSmtpUser")) $("cfgSmtpUser").value = c.smtpUser || "";
    if ($("smtpPassStatus")) $("smtpPassStatus").textContent = c.hasSmtpPass ? (c.smtpConfigured ? "(Saved · Active)" : "(Saved)") : "(Not set)";
    if ($("cfgSmtpFromName")) $("cfgSmtpFromName").value = c.smtpFromName || "Vigil Portal";
    if ($("cfgSmtpFromEmail")) $("cfgSmtpFromEmail").value = c.smtpFromEmail || "";
    if ($("cfgEnableExpiry")) $("cfgEnableExpiry").checked = c.enableExpiryReminders !== false;
    if ($("cfgEnableHealthAlerts")) $("cfgEnableHealthAlerts").checked = c.enableHealthAlerts !== false;
    if ($("cfgOfflineMinutes")) $("cfgOfflineMinutes").value = String(c.offlineAlertMinutes || 15);
    if ($("cfgAlertEmailTo")) $("cfgAlertEmailTo").value = c.alertEmailTo || "";
    if ($("cfgDiskAlertPct")) $("cfgDiskAlertPct").value = String(c.diskAlertPct || 90);
    if ($("cfgCpuAlertPct")) $("cfgCpuAlertPct").value = String(c.cpuAlertPct || 95);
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
          $("slabFormHeading").textContent = `Edit Slab: ${s.label}`;
          $("slabEditId").value = s.id;
          $("slabLabelInput").value = s.label;
          $("slabMinInput").value = String(s.min_channels);
          $("slabMaxInput").value = String(s.max_channels);
          $("slabPerChInput").value = String(zeroDec ? s.per_channel_minor : s.per_channel_minor / 100);
          $("slabFlatInput").value = String(zeroDec ? s.flat_slab_minor : s.flat_slab_minor / 100);
          $("slabSortInput").value = String(s.sort_order || 10);
          $("slabActiveInput").checked = Boolean(s.active);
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
          $("planFormHeading").textContent = `Edit Plan: ${p.name}`;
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
          const modal = $("invoiceModal");
          $("invTitle").textContent = `Invoice · ${o.order_number}`;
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
          modal.classList.remove("hidden");
        });
        return b;
      }
    );
  }
}

$("invCloseBtn")?.addEventListener("click", () => $("invoiceModal")?.classList.add("hidden"));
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
        smtpHost: $("cfgSmtpHost")?.value.trim() || "",
        smtpPort: Number($("cfgSmtpPort")?.value || 587),
        smtpSecure: $("cfgSmtpSecure")?.value || "starttls",
        smtpUser: $("cfgSmtpUser")?.value.trim() || "",
        smtpPass: $("cfgSmtpPass")?.value.trim() || "",
        smtpFromName: $("cfgSmtpFromName")?.value.trim() || "Vigil Portal",
        smtpFromEmail: $("cfgSmtpFromEmail")?.value.trim() || "",
        enableExpiryReminders: $("cfgEnableExpiry") ? $("cfgEnableExpiry").checked : true,
        enableHealthAlerts: $("cfgEnableHealthAlerts") ? $("cfgEnableHealthAlerts").checked : true,
        offlineAlertMinutes: Number($("cfgOfflineMinutes")?.value || 15),
        alertEmailTo: $("cfgAlertEmailTo")?.value.trim() || "",
        diskAlertPct: Number($("cfgDiskAlertPct")?.value || 90),
        cpuAlertPct: Number($("cfgCpuAlertPct")?.value || 95),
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
    if ($("cfgSmtpPass")) $("cfgSmtpPass").value = "";
    msgEl.className = "ok-text";
    msgEl.textContent = "Gateway, tax, and SMTP configuration saved.";
    await refreshBillingConsole();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("resetPlanFormBtn")?.addEventListener("click", () => {
  $("planFormHeading").textContent = "Add / Edit Customer Plan";
  $("planEditId").value = "";
  $("billingPlanForm")?.reset();
  $("planActiveInput").checked = true;
});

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
    $("planFormHeading").textContent = "Add / Edit Customer Plan";
    await refreshBillingConsole();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("resetSlabFormBtn")?.addEventListener("click", () => {
  $("slabFormHeading").textContent = "Add / Edit Channel Pricing Slab";
  $("slabEditId").value = "";
  $("channelSlabForm")?.reset();
  $("slabActiveInput").checked = true;
});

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
    $("slabFormHeading").textContent = "Add / Edit Channel Pricing Slab";
    await refreshBillingConsole();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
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

$("sendTestEmailBtn")?.addEventListener("click", async () => {
  const msgEl = $("smtpTestMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Sending test email via configured SMTP...";
  try {
    const to = $("smtpTestToInput")?.value.trim() || state.user?.email || "";
    const r = await api("/api/v1/billing/test-email", { method: "POST", body: { to } });
    msgEl.className = "ok-text";
    msgEl.textContent = `Test email sent to ${r.to} (${r.messageId || "OK"}).`;
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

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
    await refreshAll();
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

$("createUserForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = $("createUserMsg");
  msgEl.className = "small muted";
  msgEl.textContent = "Creating portal user...";
  try {
    const raw = Object.fromEntries(new FormData(e.target));
    const res = await api("/api/v1/users", { method: "POST", body: raw });
    msgEl.className = "ok-text";
    msgEl.textContent = `Provisioned ${res.user?.email} (${res.user?.role})`;
    e.target.reset();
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
  } catch (err) {
    msgEl.className = "error-text";
    msgEl.textContent = err.message;
  }
});

// Auto-resume session if already logged in
api("/api/v1/auth/me").then((me) => {
  if (!me.user?.must_change_password) enterPortal(me);
}).catch(() => {});
