const $ = (id) => document.getElementById(id);

const qs = new URLSearchParams(window.location.search);
const state = {
  config: null,
  slabs: [],
  plans: [],
  device: null,
  selectedPlanId: "",
  selectedChannels: 8,
  currentQuote: null,
  registrationId: "",
  returnUrl: "",
  pendingSandbox: null,
  razorpayLoaded: false,
};

function sanitizeReturnUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol === "http:" || u.protocol === "https:") return u.toString();
  } catch {}
  return "";
}

function formatPrice(minor, currency = "INR") {
  const zeroDec = ["JPY", "KRW", "VND"].includes(String(currency || "INR").toUpperCase());
  const amt = zeroDec ? Number(minor || 0) : Number(minor || 0) / 100;
  try {
    return new Intl.NumberFormat("en-IN", {
      style: "currency",
      currency: currency || "INR",
      maximumFractionDigits: zeroDec ? 0 : 2,
    }).format(amt);
  } catch {
    return `${currency} ${amt}`;
  }
}

function applyClientTaxSummary(grossMinor) {
  const cfg = state.config || {};
  const taxRatePct = Math.max(0, Math.min(50, Number(cfg.taxRatePct || 0)));
  const taxLabel = String(cfg.taxLabel || "GST").trim() || "GST";
  const taxInclusive = Boolean(cfg.taxInclusive);
  if (taxRatePct <= 0 || grossMinor <= 0) {
    return { subtotalMinor: grossMinor, taxRatePct: 0, taxLabel, taxInclusive, taxMinor: 0, totalMinor: grossMinor };
  }
  if (taxInclusive) {
    const subtotalMinor = Math.round((grossMinor * 100) / (100 + taxRatePct));
    return { subtotalMinor, taxRatePct, taxLabel, taxInclusive: true, taxMinor: grossMinor - subtotalMinor, totalMinor: grossMinor };
  }
  const taxMinor = Math.round((grossMinor * taxRatePct) / 100);
  return { subtotalMinor: grossMinor, taxRatePct, taxLabel, taxInclusive: false, taxMinor, totalMinor: grossMinor + taxMinor };
}

function computeClientSlabCharge(reqCh, slabs, strategy, scale, currency) {
  const breakdown = [];
  let channelChargeMinor = 0;
  let effectiveChannels = reqCh;

  if (!slabs.length) {
    const per = scale(25000);
    channelChargeMinor = reqCh * per;
    breakdown.push({ label: `${reqCh} Channels`, channels: reqCh, unitMinor: per, subtotalMinor: channelChargeMinor });
  } else if (strategy === "flat_slab_pack") {
    const chosen = slabs.find((s) => reqCh <= s.max_channels) || slabs[slabs.length - 1];
    channelChargeMinor = scale(chosen.flat_slab_minor > 0 ? chosen.flat_slab_minor : chosen.max_channels * chosen.per_channel_minor);
    effectiveChannels = Math.max(reqCh, chosen.max_channels);
    breakdown.push({ label: `${chosen.label} (Up to ${chosen.max_channels} CH)`, channels: reqCh, subtotalMinor: channelChargeMinor });
  } else if (strategy === "volume_unit") {
    let prevMax = 0;
    let chosen = slabs[slabs.length - 1];
    for (const s of slabs) {
      if (reqCh >= s.min_channels && reqCh <= s.max_channels) {
        chosen = s;
        break;
      }
      prevMax = Math.max(prevMax, s.max_channels * scale(s.per_channel_minor));
    }
    const unit = scale(chosen.per_channel_minor);
    channelChargeMinor = Math.max(reqCh * unit, prevMax);
    breakdown.push({ label: `${chosen.label} (${reqCh} × ${formatPrice(unit, currency)})`, channels: reqCh, unitMinor: unit, subtotalMinor: channelChargeMinor });
  } else {
    let covered = 0;
    for (const s of slabs) {
      const start = Math.max(1, s.min_channels);
      const end = Math.min(reqCh, s.max_channels);
      if (end >= start && end > covered) {
        const effStart = Math.max(start, covered + 1);
        const cnt = end - effStart + 1;
        const unit = scale(s.per_channel_minor);
        const sub = cnt * unit;
        channelChargeMinor += sub;
        covered = end;
        breakdown.push({ label: `${s.label} (${effStart}–${end}: ${cnt} × ${formatPrice(unit, currency)})`, channels: cnt, unitMinor: unit, subtotalMinor: sub });
      }
    }
    if (covered < reqCh) {
      const tail = slabs[slabs.length - 1];
      const rem = reqCh - covered;
      const unit = scale(tail.per_channel_minor);
      const sub = rem * unit;
      channelChargeMinor += sub;
      breakdown.push({ label: `${tail.label} (${covered + 1}–${reqCh}: ${rem} × ${formatPrice(unit, currency)})`, channels: rem, unitMinor: unit, subtotalMinor: sub });
    }
  }

  return { channelChargeMinor, effectiveChannels, breakdown };
}

function computeClientQuote(plan, channels) {
  const cfg = state.config || {};
  const minCh = Math.max(1, Number(cfg.minChannels || 1));
  const maxCh = Math.max(minCh, Number(cfg.maxChannels || 256));
  const reqCh = Math.max(minCh, Math.min(maxCh, Math.round(Number(channels || cfg.defaultChannels || 8))));
  const currency = String(plan?.currency || cfg.currency || "INR").toUpperCase();

  if (plan?.pricing_model !== "channel_slab") {
    const fixedMinor = Number(plan?.price_minor || 0);
    const fixedCh = Number(plan?.vms_channels || reqCh);
    const tax = applyClientTaxSummary(fixedMinor);
    return {
      pricingModel: "fixed",
      currency,
      effectiveChannels: fixedCh,
      isUpgrade: false,
      previousChannels: 0,
      upgradedChannels: 0,
      baseInstallationMinor: 0,
      channelChargeMinor: fixedMinor,
      ...tax,
      effectivePerChannelMinor: Math.round(fixedMinor / Math.max(1, fixedCh)),
      breakdown: [{ label: `${plan?.name} (Up to ${fixedCh} CH)`, channels: fixedCh, subtotalMinor: fixedMinor }],
    };
  }

  const multPct = Math.max(1, Number(plan?.rate_multiplier_pct ?? 100));
  const scale = (m) => Math.round((Number(m || 0) * multPct) / 100);
  const baseFee = plan?.include_base_fee !== false ? scale(cfg.baseInstallationMinor || 0) : 0;
  const strategy = cfg.slabPricingStrategy || "graduated";
  const slabs = [...(state.slabs || [])].sort((a, b) => a.min_channels - b.min_channels);

  const existingActive = String(state.device?.license_status || "").toLowerCase() === "active";
  const prevChannels = existingActive ? Math.max(0, Number(state.device?.channel_limit || 0)) : 0;
  const isUpgrade = Boolean(existingActive && prevChannels > 0 && reqCh > prevChannels);

  if (isUpgrade) {
    const targetRes = computeClientSlabCharge(reqCh, slabs, strategy, scale, currency);
    const ownedRes = computeClientSlabCharge(prevChannels, slabs, strategy, scale, currency);
    const deltaMinor = Math.max(0, targetRes.channelChargeMinor - ownedRes.channelChargeMinor);
    const tax = applyClientTaxSummary(deltaMinor);
    const upgCh = Math.max(1, targetRes.effectiveChannels - prevChannels);
    return {
      pricingModel: "channel_slab",
      currency,
      effectiveChannels: targetRes.effectiveChannels,
      isUpgrade: true,
      previousChannels: prevChannels,
      upgradedChannels: upgCh,
      baseInstallationMinor: 0,
      channelChargeMinor: deltaMinor,
      ...tax,
      effectivePerChannelMinor: Math.round(deltaMinor / upgCh),
      breakdown: [
        {
          label: `Channel Expansion Upgrade (${prevChannels} → ${targetRes.effectiveChannels} CH · +${upgCh} CH, no repeat base fee)`,
          channels: upgCh,
          subtotalMinor: deltaMinor,
        },
      ],
    };
  }

  const { channelChargeMinor, effectiveChannels, breakdown } = computeClientSlabCharge(reqCh, slabs, strategy, scale, currency);
  const tax = applyClientTaxSummary(baseFee + channelChargeMinor);

  return {
    pricingModel: "channel_slab",
    currency,
    effectiveChannels,
    isUpgrade: false,
    previousChannels: prevChannels,
    upgradedChannels: 0,
    baseInstallationMinor: baseFee,
    channelChargeMinor,
    ...tax,
    effectivePerChannelMinor: Math.round(channelChargeMinor / Math.max(1, reqCh)),
    breakdown,
  };
}

async function apiJson(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (opts.body && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(url, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (HTTP ${res.status})`);
  return data;
}

function loadRazorpaySdk() {
  if (window.Razorpay || state.razorpayLoaded) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = "https://checkout.razorpay.com/v1/checkout.js";
    s.async = true;
    s.onload = () => { state.razorpayLoaded = true; resolve(); };
    s.onerror = () => reject(new Error("Could not load Razorpay Checkout script."));
    document.head.appendChild(s);
  });
}

function showNotice(text, isErr = false) {
  const el = $("globalNotice");
  if (!text) {
    el.classList.add("hidden");
    return;
  }
  el.textContent = text;
  el.className = `banner${isErr ? " err" : ""}`;
  el.classList.remove("hidden");
}

function renderMachineSummary(dev) {
  const pill = $("machineStatusPill");
  if (!dev) {
    $("machineTitle").textContent = "Enter your NVR / iVMS Device UID";
    pill.textContent = "Registration Ready";
    pill.className = "status-pill";
    $("metaSite").textContent = "—";
    $("metaPlan").textContent = "—";
    $("metaChannels").textContent = "—";
    $("metaExpiry").textContent = "—";
    return;
  }
  $("machineTitle").textContent = `${dev.device_uid}${dev.site_name && dev.site_name !== dev.device_uid ? ` · ${dev.site_name}` : ""}`;
  const st = String(dev.license_status || "unlicensed").toLowerCase();
  pill.textContent = st.toUpperCase();
  pill.className = `status-pill ${st === "active" ? "active" : (st === "expired" || st === "suspended" || st === "revoked" ? "blocked" : "")}`;
  $("metaSite").textContent = dev.site_name || dev.device_uid;
  $("metaPlan").textContent = dev.plan_type ? String(dev.plan_type).toUpperCase() : "None";
  $("metaChannels").textContent = `${dev.channel_limit || 32} CH`;
  $("metaExpiry").textContent = dev.is_lifetime ? "Lifetime" : (dev.license_expires_at ? dev.license_expires_at.slice(0, 10) : "Not activated");
}

function renderSlabSchedule() {
  const wrap = $("slabScheduleList");
  if (!wrap) return;
  wrap.textContent = "";
  const strategy = state.config?.slabPricingStrategy || "graduated";
  $("strategyBadge").textContent =
    strategy === "flat_slab_pack"
      ? "Flat Capacity Slabs"
      : strategy === "volume_unit"
        ? "Volume Bracket Pricing"
        : "Graduated Channel Slabs";

  for (const s of state.slabs) {
    const active = state.selectedChannels >= s.min_channels && state.selectedChannels <= s.max_channels;
    const box = document.createElement("div");
    box.className = `slab-item${active ? " active" : ""}`;
    const t = document.createElement("span");
    t.className = "muted";
    t.textContent = s.label;
    const rate = document.createElement("strong");
    rate.textContent = strategy === "flat_slab_pack"
      ? `${formatPrice(s.flat_slab_minor, s.currency)} / up to ${s.max_channels} CH`
      : `${formatPrice(s.per_channel_minor, s.currency)} / CH`;
    box.append(t, rate);
    wrap.appendChild(box);
  }

  document.querySelectorAll("#quickSlabPills .chip").forEach((btn) => {
    btn.classList.toggle("active", Number(btn.dataset.ch) === Number(state.selectedChannels));
  });
}

function updateSelectedPlanSummary() {
  const plan = state.plans.find((p) => p.id === state.selectedPlanId) || state.plans[0] || null;
  const listEl = $("quoteBreakdownList");
  listEl.textContent = "";
  if (!plan) {
    $("selPlanName").textContent = "No plans available";
    $("selPlanPrice").textContent = "—";
    $("payActivateBtn").disabled = true;
    return;
  }
  state.selectedPlanId = plan.id;
  const quote = computeClientQuote(plan, state.selectedChannels);
  state.currentQuote = quote;

  $("selPlanName").textContent = quote.isUpgrade
    ? `${plan.name} · Upgrade Delta (${quote.previousChannels} → ${quote.effectiveChannels} CH)`
    : `${plan.name} · ${quote.effectiveChannels} Channels · ${plan.is_lifetime ? "One-Time / Lifetime" : `${plan.duration_days} Days`}`;
  if (quote.baseInstallationMinor > 0) {
    const row = document.createElement("div");
    row.className = "quote-line";
    const l = document.createElement("span");
    l.textContent = "One-Time Base Installation Fee";
    const r = document.createElement("span");
    r.textContent = formatPrice(quote.baseInstallationMinor, quote.currency);
    row.append(l, r);
    listEl.appendChild(row);
  }
  for (const b of quote.breakdown) {
    const row = document.createElement("div");
    row.className = "quote-line";
    const l = document.createElement("span");
    l.textContent = b.label;
    const r = document.createElement("span");
    r.textContent = formatPrice(b.subtotalMinor, quote.currency);
    row.append(l, r);
    listEl.appendChild(row);
  }
  if (quote.taxMinor > 0) {
    const subRow = document.createElement("div");
    subRow.className = "quote-line muted";
    const sl = document.createElement("span");
    sl.textContent = quote.taxInclusive ? "Taxable Value (Excl. Tax)" : "Subtotal (Excl. Tax)";
    const sr = document.createElement("span");
    sr.textContent = formatPrice(quote.subtotalMinor, quote.currency);
    subRow.append(sl, sr);
    listEl.appendChild(subRow);

    const taxRow = document.createElement("div");
    taxRow.className = "quote-line";
    const tl = document.createElement("span");
    tl.textContent = `${quote.taxLabel || "GST"} (${quote.taxRatePct}%${quote.taxInclusive ? " included" : ""})`;
    const tr = document.createElement("span");
    tr.textContent = formatPrice(quote.taxMinor, quote.currency);
    taxRow.append(tl, tr);
    listEl.appendChild(taxRow);
  }
  if (quote.pricingModel === "channel_slab") {
    const avgRow = document.createElement("div");
    avgRow.className = "quote-line muted";
    const l = document.createElement("span");
    l.textContent = quote.isUpgrade
      ? `Incremental Rate (+${quote.upgradedChannels} CH avg)`
      : `Effective Rate (${quote.effectiveChannels} CH avg)`;
    const r = document.createElement("span");
    r.textContent = `${formatPrice(quote.effectivePerChannelMinor, quote.currency)} / CH`;
    avgRow.append(l, r);
    listEl.appendChild(avgRow);
  }

  $("selPlanPrice").textContent = formatPrice(quote.totalMinor, quote.currency);
  $("payActivateBtn").disabled = !state.config?.checkoutReady;
  $("payActivateBtn").textContent = `Register & Pay ${formatPrice(quote.totalMinor, quote.currency)}`;
}

function renderPlans() {
  const grid = $("plansGrid");
  grid.textContent = "";
  if (!state.plans.length) {
    const p = document.createElement("div");
    p.className = "muted small";
    p.textContent = "No active plans configured yet. Add plans in Vigil Portal → Plans & Billing Console.";
    grid.appendChild(p);
    updateSelectedPlanSummary();
    return;
  }
  if (!state.selectedPlanId || !state.plans.some((p) => p.id === state.selectedPlanId)) {
    const preferred = state.plans.find((p) => p.plan_code === "ivms_onetime") || state.plans[0];
    state.selectedPlanId = preferred.id;
  }
  for (const plan of state.plans) {
    const quote = computeClientQuote(plan, state.selectedChannels);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `plan-card${plan.id === state.selectedPlanId ? " selected" : ""}`;

    const top = document.createElement("div");
    top.className = "plan-top";
    const nm = document.createElement("span");
    nm.className = "plan-name";
    nm.textContent = plan.name;
    top.appendChild(nm);
    if (plan.badge) {
      const b = document.createElement("span");
      b.className = "plan-badge";
      b.textContent = plan.badge;
      top.appendChild(b);
    }

    const price = document.createElement("div");
    price.className = "plan-price";
    price.textContent = formatPrice(quote.totalMinor, quote.currency);

    const sub = document.createElement("div");
    sub.className = "plan-sub";
    const chDesc = quote.isUpgrade ? `Upgrade ${quote.previousChannels} → ${quote.effectiveChannels} CH` : `${quote.effectiveChannels} Channels`;
    const taxNote = quote.taxRatePct > 0 ? ` · ${quote.taxInclusive ? "Incl." : "+"} ${quote.taxLabel} ${quote.taxRatePct}%` : "";
    sub.textContent = `${plan.is_lifetime ? "One-Time Perpetual" : `${plan.duration_days} Days`} · ${chDesc}${taxNote}`;

    btn.append(top, price, sub);
    if (plan.description) {
      const desc = document.createElement("div");
      desc.className = "small muted";
      desc.textContent = plan.description;
      btn.appendChild(desc);
    }
    if (Array.isArray(plan.features) && plan.features.length) {
      const ul = document.createElement("ul");
      ul.className = "plan-features";
      for (const feat of plan.features) {
        const li = document.createElement("li");
        li.textContent = feat;
        ul.appendChild(li);
      }
      btn.appendChild(ul);
    }
    btn.addEventListener("click", () => {
      state.selectedPlanId = plan.id;
      renderPlans();
    });
    grid.appendChild(btn);
  }
  updateSelectedPlanSummary();
}

function setChannelCount(val) {
  const minCh = Math.max(1, Number(state.config?.minChannels || 1));
  const maxCh = Math.max(minCh, Number(state.config?.maxChannels || 256));
  const clean = Math.max(minCh, Math.min(maxCh, Math.round(Number(val || state.config?.defaultChannels || 8))));
  state.selectedChannels = clean;
  $("channelCountInput").value = String(clean);
  $("channelRangeInput").value = String(Math.min(Number($("channelRangeInput").max || 128), clean));
  renderSlabSchedule();
  renderPlans();
}

function showActivatedResult(res) {
  $("checkoutSuccessCard").classList.remove("hidden");
  $("checkoutMainGrid").classList.add("hidden");
  $("successHeading").textContent = "Payment Verified & License Activated";
  $("succOrderNo").textContent = res.order?.order_number || res.orderId || "—";
  $("succUid").textContent = res.deviceUid || res.order?.device_uid || "—";
  $("succPlan").textContent = res.order?.plan_name
    ? `${res.order.plan_name} (${formatPrice(res.order.amount_minor, res.order.currency)}${res.order.tax_minor > 0 ? `, incl. ${res.order.tax_label || "GST"} ${formatPrice(res.order.tax_minor, res.order.currency)}` : ""})`
    : `${String(res.planCode || "").toUpperCase()} (${res.channelCount || state.selectedChannels} CH)`;
  $("succExpiry").textContent = res.order?.is_lifetime ? "Lifetime (One-Time)" : (res.licenseExpiresAt ? res.licenseExpiresAt.slice(0, 10) : "Active");
  $("successSummary").textContent = "Your registration and payment are complete. Your NVR / iVMS license is active on Vigil Portal and will sync automatically.";

  const retBtn = $("returnNvrBtn");
  if (state.returnUrl) {
    const u = new URL(state.returnUrl);
    u.searchParams.set("activated", "1");
    u.searchParams.set("order", res.order?.order_number || "");
    retBtn.href = u.toString();
    retBtn.classList.remove("hidden");
  } else {
    retBtn.classList.add("hidden");
  }
}

async function bootstrap() {
  const uid = ($("deviceUidInput").value || qs.get("device_uid") || "").trim().toUpperCase();
  const hw = ($("hardwareIdInput").value || qs.get("hardware_id") || "").trim();
  const site = qs.get("site_name") || "";
  if (uid && !$("deviceUidInput").value) $("deviceUidInput").value = uid;
  if (hw && !$("hardwareIdInput").value) $("hardwareIdInput").value = hw;
  if (site && !$("custCompany").value) $("custCompany").value = site;

  const q = new URLSearchParams();
  if (uid) q.set("device_uid", uid);
  if (hw) q.set("hardware_id", hw);
  if (site) q.set("site_name", site);

  const data = await apiJson(`/api/public/billing/bootstrap?${q.toString()}`);
  state.config = data.config;
  state.slabs = data.slabs || [];
  state.plans = data.plans || [];
  state.device = data.device || null;

  const urlCh = Number(qs.get("channels") || 0);
  const initCh = urlCh > 0
    ? urlCh
    : (data.device?.active_cameras > 0 ? data.device.active_cameras : Number(data.config.defaultChannels || 8));
  $("channelCountInput").min = String(data.config.minChannels || 1);
  $("channelCountInput").max = String(data.config.maxChannels || 256);
  $("channelRangeInput").min = String(data.config.minChannels || 1);
  $("channelRangeInput").max = String(Math.min(256, data.config.maxChannels || 128));
  state.selectedChannels = Math.max(data.config.minChannels || 1, Math.min(data.config.maxChannels || 256, initCh));
  $("channelCountInput").value = String(state.selectedChannels);
  $("channelRangeInput").value = String(Math.min(Number($("channelRangeInput").max), state.selectedChannels));

  $("brandName").textContent = data.config.companyName || "Vigil Security Systems";
  $("brandTagline").textContent = data.config.tagline || "Unified Physical Security & Control Plane";
  $("landingTitle").textContent = data.config.landingTitle || "Register & Activate Your Vigil iVMS / NVR License";
  $("landingSubtitle").textContent = data.config.landingSubtitle || "";
  const gwLabel = data.config.gatewayProvider === "razorpay"
    ? "Powered by Razorpay (Cards / UPI)"
    : data.config.gatewayProvider === "stripe"
      ? "Powered by Stripe Card Checkout"
      : "Sandbox Test Mode";
  $("gatewayBadge").textContent = gwLabel;

  const contacts = [data.config.supportEmail, data.config.supportPhone].filter(Boolean);
  $("supportContact").textContent = contacts.length ? `Need help? Contact ${contacts.join(" · ")}` : "";
  if (data.config.termsUrl) {
    $("termsNote").textContent = `By completing payment you agree to terms at ${data.config.termsUrl}`;
  }
  if (!data.config.checkoutReady) {
    showNotice("Online payment gateway credentials are not configured yet in Vigil Portal Console.", true);
  } else if (qs.get("canceled") === "1") {
    showNotice("Payment was canceled. You can adjust your channel count or plan and try again whenever ready.");
  } else {
    showNotice("");
  }

  renderMachineSummary(state.device);
  renderSlabSchedule();
  renderPlans();
}

async function handleStripeReturn() {
  const orderId = qs.get("order_id");
  const sessionId = qs.get("session_id");
  if (!orderId || !sessionId) return;
  showNotice("Verifying your Stripe payment with Vigil Portal...");
  try {
    const res = await apiJson("/api/public/billing/verify", {
      method: "POST",
      body: { orderId, session_id: sessionId },
    });
    showNotice("");
    showActivatedResult(res);
    await bootstrap();
  } catch (err) {
    showNotice(err.message, true);
  }
}

function collectCustomerPayload() {
  return {
    registrationId: state.registrationId || undefined,
    planId: state.selectedPlanId,
    channelCount: state.selectedChannels,
    cameraCount: state.selectedChannels,
    deviceUid: $("deviceUidInput").value.trim().toUpperCase(),
    hardwareId: $("hardwareIdInput").value.trim(),
    siteName: qs.get("site_name") || $("custCompany").value.trim(),
    fullName: $("custName").value.trim(),
    customerName: $("custName").value.trim(),
    companyName: $("custCompany").value.trim(),
    phone: $("custPhone").value.trim(),
    customerPhone: $("custPhone").value.trim(),
    email: $("custEmail").value.trim(),
    customerEmail: $("custEmail").value.trim(),
    city: $("custCity").value.trim(),
    siteAddress: $("custAddress").value.trim(),
    systemType: $("custSystemType").value,
    taxId: $("custTaxId").value.trim(),
    notes: $("custNotes").value.trim(),
    portalPassword: $("custPortalPw")?.value || "",
    verificationCode: $("custVerifyCode")?.value.trim() || "",
  };
}

$("channelCountInput").addEventListener("input", (e) => setChannelCount(e.target.value));
$("channelRangeInput").addEventListener("input", (e) => setChannelCount(e.target.value));
document.querySelectorAll("#quickSlabPills .chip").forEach((btn) => {
  btn.addEventListener("click", () => setChannelCount(btn.dataset.ch));
});

$("lookupDeviceBtn").addEventListener("click", () => {
  bootstrap().catch((err) => showNotice(err.message, true));
});

$("printReceiptBtn")?.addEventListener("click", () => window.print());

$("buyAnotherBtn").addEventListener("click", () => {
  $("checkoutSuccessCard").classList.add("hidden");
  $("checkoutMainGrid").classList.remove("hidden");
  bootstrap().catch(() => {});
});

$("registerOnlyBtn").addEventListener("click", async () => {
  const errEl = $("checkoutError");
  const okEl = $("registerSuccessMsg");
  errEl.classList.add("hidden");
  okEl.classList.add("hidden");
  try {
    const res = await apiJson("/api/public/billing/register", {
      method: "POST",
      body: collectCustomerPayload(),
    });
    state.registrationId = res.registration?.id || "";
    okEl.textContent = `Registration saved (${res.registration.camera_count} CH · ${formatPrice(res.registration.quoted_amount_minor, res.registration.currency)}). Our team can now see your request in Vigil Portal Console, or you can click Register & Pay above anytime.`;
    okEl.classList.remove("hidden");
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

$("sandboxCancelBtn").addEventListener("click", () => {
  state.pendingSandbox = null;
  $("sandboxModal").classList.add("hidden");
});

$("sandboxConfirmBtn").addEventListener("click", async () => {
  if (!state.pendingSandbox) return;
  $("sandboxConfirmBtn").disabled = true;
  try {
    const res = await apiJson("/api/public/billing/verify", {
      method: "POST",
      body: {
        orderId: state.pendingSandbox.orderId,
        sandboxToken: state.pendingSandbox.sandboxToken,
      },
    });
    $("sandboxModal").classList.add("hidden");
    state.pendingSandbox = null;
    showActivatedResult(res);
    await bootstrap();
  } catch (err) {
    $("sandboxModal").classList.add("hidden");
    showNotice(err.message, true);
  } finally {
    $("sandboxConfirmBtn").disabled = false;
  }
});

$("checkoutForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = $("checkoutError");
  const okEl = $("registerSuccessMsg");
  errEl.classList.add("hidden");
  okEl.classList.add("hidden");
  const payload = collectCustomerPayload();
  if (!payload.deviceUid) {
    errEl.textContent = "Please enter your NVR / iVMS Device UID above to pay and activate online (or use Save Registration Only below).";
    errEl.classList.remove("hidden");
    return;
  }
  const btn = $("payActivateBtn");
  btn.disabled = true;
  try {
    if (payload.portalPassword && !state.registrationId) {
      const regRes = await apiJson("/api/public/billing/register", {
        method: "POST",
        body: payload,
      });
      if (regRes.registration?.id) {
        state.registrationId = regRes.registration.id;
        payload.registrationId = regRes.registration.id;
      }
    }
    const ord = await apiJson("/api/public/billing/checkout", {
      method: "POST",
      body: payload,
    });
    if (ord.registrationId) state.registrationId = ord.registrationId;

    if (ord.gateway === "stripe") {
      window.location.href = ord.checkoutUrl;
      return;
    }

    if (ord.gateway === "razorpay") {
      await loadRazorpaySdk();
      const rzp = new window.Razorpay({
        key: ord.keyId,
        amount: ord.amountMinor,
        currency: ord.currency,
        name: ord.companyName || "Vigil Portal",
        description: `${ord.planName} (${payload.deviceUid})`,
        order_id: ord.razorpayOrderId,
        prefill: ord.prefill || {},
        theme: { color: "#0ea5e9" },
        handler: async (response) => {
          try {
            const ver = await apiJson("/api/public/billing/verify", {
              method: "POST",
              body: {
                orderId: ord.orderId,
                razorpay_order_id: response.razorpay_order_id,
                razorpay_payment_id: response.razorpay_payment_id,
                razorpay_signature: response.razorpay_signature,
              },
            });
            showActivatedResult(ver);
            await bootstrap();
          } catch (verErr) {
            errEl.textContent = verErr.message;
            errEl.classList.remove("hidden");
          }
        },
      });
      rzp.open();
      return;
    }

    state.pendingSandbox = ord;
    $("sandboxModalDesc").textContent = `Order ${ord.orderNumber} · ${ord.planName} for ${payload.deviceUid} (${formatPrice(ord.amountMinor, ord.currency)})`;
    $("sandboxModal").classList.remove("hidden");
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
});

state.returnUrl = sanitizeReturnUrl(qs.get("return_url"));
bootstrap()
  .then(() => handleStripeReturn())
  .catch((err) => showNotice(err.message, true));
