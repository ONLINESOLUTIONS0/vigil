import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { timingSafeEqualStr } from "../../security/crypto-vault.js";
import { computeEffectiveLicenseStatus } from "./licensing-service.js";

const VALID_GATEWAYS = new Set(["razorpay", "stripe", "sandbox"]);
const VALID_SLAB_STRATEGIES = new Set(["graduated", "volume_unit", "flat_slab_pack"]);
const VALID_PRICING_MODELS = new Set(["fixed", "channel_slab"]);
const ZERO_DECIMAL_CURRENCIES = new Set(["JPY", "KRW", "VND"]);

function normalizeUid(raw) {
  return String(raw || "").trim().toUpperCase();
}

function normalizeHw(raw) {
  return String(raw || "").trim().toLowerCase().replace(/^abshw-/, "").replace(/[^0-9a-f]/g, "");
}

function toMinorUnits(priceAmount, currency = "INR") {
  const num = Number(priceAmount);
  if (!Number.isFinite(num) || num < 0) return null;
  const mult = ZERO_DECIMAL_CURRENCIES.has(String(currency || "INR").toUpperCase()) ? 1 : 100;
  return Math.round(num * mult);
}

function sanitizePublicSlab(s) {
  return {
    id: s.id,
    label: s.label,
    min_channels: Number(s.min_channels || 1),
    max_channels: Number(s.max_channels || 8),
    per_channel_minor: Number(s.per_channel_minor || 0),
    flat_slab_minor: Number(s.flat_slab_minor || 0),
    currency: String(s.currency || "INR").toUpperCase(),
    sort_order: Number(s.sort_order || 10),
    active: s.active !== false,
  };
}

function sanitizePublicPlan(p) {
  return {
    id: p.id,
    plan_code: p.plan_code,
    name: p.name,
    description: p.description || "",
    duration_days: Number(p.duration_days || 0),
    is_lifetime: Boolean(p.is_lifetime),
    vms_channels: Number(p.vms_channels || 32),
    acs_doors: Number(p.acs_doors || 4),
    vdp_stations: Number(p.vdp_stations || 2),
    attendance_terminals: Number(p.attendance_terminals || 2),
    currency: String(p.currency || "INR").toUpperCase(),
    price_minor: Number(p.price_minor || 0),
    pricing_model: VALID_PRICING_MODELS.has(p.pricing_model) ? p.pricing_model : "fixed",
    include_base_fee: p.include_base_fee !== false,
    rate_multiplier_pct: Number(p.rate_multiplier_pct ?? 100),
    features: Array.isArray(p.features_json) ? p.features_json : [],
    badge: p.badge || "",
    sort_order: Number(p.sort_order || 10),
    active: p.active !== false,
  };
}

function applyTaxSummary(grossMinor, settings = {}) {
  const taxRatePct = Math.max(0, Math.min(50, Number(settings.tax_rate_pct || 0)));
  const taxLabel = String(settings.tax_label || "GST").trim() || "GST";
  const taxInclusive = Boolean(settings.tax_inclusive);
  if (taxRatePct <= 0 || grossMinor <= 0) {
    return { subtotalMinor: grossMinor, taxRatePct: 0, taxLabel, taxInclusive, taxMinor: 0, totalMinor: grossMinor };
  }
  if (taxInclusive) {
    const subtotalMinor = Math.round((grossMinor * 100) / (100 + taxRatePct));
    const taxMinor = grossMinor - subtotalMinor;
    return { subtotalMinor, taxRatePct, taxLabel, taxInclusive: true, taxMinor, totalMinor: grossMinor };
  }
  const taxMinor = Math.round((grossMinor * taxRatePct) / 100);
  return { subtotalMinor: grossMinor, taxRatePct, taxLabel, taxInclusive: false, taxMinor, totalMinor: grossMinor + taxMinor };
}

function computeSlabCharge(reqChannels, slabs, strategy, scale) {
  const breakdown = [];
  let channelChargeMinor = 0;
  let effectiveChannels = reqChannels;

  if (!slabs.length) {
    const fallbackPerCh = scale(25000);
    channelChargeMinor = reqChannels * fallbackPerCh;
    breakdown.push({
      label: `Standard Channel Rate (${reqChannels} CH)`,
      range: `1-${reqChannels}`,
      channels: reqChannels,
      unitMinor: fallbackPerCh,
      subtotalMinor: channelChargeMinor,
    });
    return { channelChargeMinor, effectiveChannels, breakdown };
  }

  if (strategy === "flat_slab_pack") {
    const chosen = slabs.find((s) => reqChannels <= Number(s.max_channels || 0)) || slabs[slabs.length - 1];
    const rawPack = Number(chosen.flat_slab_minor || 0) > 0
      ? Number(chosen.flat_slab_minor)
      : Number(chosen.max_channels || reqChannels) * Number(chosen.per_channel_minor || 0);
    channelChargeMinor = scale(rawPack);
    effectiveChannels = Math.max(reqChannels, Number(chosen.max_channels || reqChannels));
    breakdown.push({
      label: `${chosen.label} (Up to ${chosen.max_channels} CH Pack)`,
      range: `${chosen.min_channels}-${chosen.max_channels}`,
      channels: reqChannels,
      unitMinor: Math.round(channelChargeMinor / Math.max(1, reqChannels)),
      subtotalMinor: channelChargeMinor,
    });
    return { channelChargeMinor, effectiveChannels, breakdown };
  }

  if (strategy === "volume_unit") {
    let prevMaxSubtotal = 0;
    let chosen = slabs[slabs.length - 1];
    for (const s of slabs) {
      const sMax = Number(s.max_channels || 0);
      if (reqChannels >= Number(s.min_channels || 1) && reqChannels <= sMax) {
        chosen = s;
        break;
      }
      prevMaxSubtotal = Math.max(prevMaxSubtotal, sMax * scale(s.per_channel_minor || 0));
    }
    const unitMinor = scale(chosen.per_channel_minor || 0);
    const rawSubtotal = reqChannels * unitMinor;
    channelChargeMinor = Math.max(rawSubtotal, prevMaxSubtotal);
    breakdown.push({
      label: `${chosen.label} (${reqChannels} CH)`,
      range: `${chosen.min_channels}-${chosen.max_channels}`,
      channels: reqChannels,
      unitMinor,
      subtotalMinor: channelChargeMinor,
      floorApplied: channelChargeMinor > rawSubtotal,
    });
    return { channelChargeMinor, effectiveChannels, breakdown };
  }

  let covered = 0;
  for (const s of slabs) {
    const start = Math.max(1, Number(s.min_channels || 1));
    const end = Math.min(reqChannels, Number(s.max_channels || reqChannels));
    if (end >= start && end > covered) {
      const effectiveStart = Math.max(start, covered + 1);
      const cnt = end - effectiveStart + 1;
      const unitMinor = scale(s.per_channel_minor || 0);
      const sub = cnt * unitMinor;
      channelChargeMinor += sub;
      covered = end;
      breakdown.push({
        label: s.label,
        range: `${effectiveStart}-${end}`,
        channels: cnt,
        unitMinor,
        subtotalMinor: sub,
      });
    }
  }
  if (covered < reqChannels) {
    const tail = slabs[slabs.length - 1];
    const rem = reqChannels - covered;
    const unitMinor = scale(tail.per_channel_minor || 0);
    const sub = rem * unitMinor;
    channelChargeMinor += sub;
    breakdown.push({
      label: `${tail.label} (Extended)`,
      range: `${covered + 1}-${reqChannels}`,
      channels: rem,
      unitMinor,
      subtotalMinor: sub,
    });
  }
  return { channelChargeMinor, effectiveChannels, breakdown };
}

export function calculateChannelQuote({ plan, channelCount, slabs = [], settings = {}, existingLicense = null }) {
  const minAllowed = Math.max(1, Number(settings.min_channels || 1));
  const maxAllowed = Math.max(minAllowed, Number(settings.max_channels || 256));
  const reqChannels = Math.max(minAllowed, Math.min(maxAllowed, Math.round(Number(channelCount || settings.default_channels || 8))));
  const currency = String(plan?.currency || settings.currency || "INR").toUpperCase();
  const pricingModel = VALID_PRICING_MODELS.has(plan?.pricing_model) ? plan.pricing_model : "fixed";

  if (pricingModel === "fixed") {
    const fixedMinor = Math.max(0, Number(plan?.price_minor || 0));
    const fixedCh = Math.max(1, Number(plan?.vms_channels || reqChannels));
    const tax = applyTaxSummary(fixedMinor, settings);
    return {
      pricingModel: "fixed",
      strategy: "fixed",
      currency,
      requestedChannels: reqChannels,
      effectiveChannels: fixedCh,
      isUpgrade: false,
      previousChannels: 0,
      upgradedChannels: 0,
      baseInstallationMinor: 0,
      channelChargeMinor: fixedMinor,
      ...tax,
      effectivePerChannelMinor: Math.round(fixedMinor / fixedCh),
      breakdown: [
        {
          label: `${plan?.name || "Fixed Plan"} (Up to ${fixedCh} CH)`,
          range: `1-${fixedCh}`,
          channels: fixedCh,
          unitMinor: Math.round(fixedMinor / fixedCh),
          subtotalMinor: fixedMinor,
        },
      ],
    };
  }

  const strategy = VALID_SLAB_STRATEGIES.has(settings.slab_pricing_strategy) ? settings.slab_pricing_strategy : "graduated";
  const multPct = Math.max(1, Number(plan?.rate_multiplier_pct ?? 100));
  const scale = (minor) => Math.round((Number(minor || 0) * multPct) / 100);
  const activeSlabs = [...slabs]
    .filter((s) => s.active !== false)
    .sort((a, b) => Number(a.min_channels || 1) - Number(b.min_channels || 1));

  const existingActive = existingLicense && computeEffectiveLicenseStatus(existingLicense) === "active";
  const prevChannels = existingActive ? Math.max(0, Number(existingLicense.entitlements_json?.vms_channels || 0)) : 0;
  const isUpgrade = Boolean(existingActive && prevChannels > 0 && reqChannels > prevChannels);

  if (isUpgrade) {
    const targetRes = computeSlabCharge(reqChannels, activeSlabs, strategy, scale);
    const ownedRes = computeSlabCharge(prevChannels, activeSlabs, strategy, scale);
    const deltaMinor = Math.max(0, targetRes.channelChargeMinor - ownedRes.channelChargeMinor);
    const tax = applyTaxSummary(deltaMinor, settings);
    return {
      pricingModel: "channel_slab",
      strategy,
      currency,
      requestedChannels: reqChannels,
      effectiveChannels: targetRes.effectiveChannels,
      isUpgrade: true,
      previousChannels: prevChannels,
      upgradedChannels: Math.max(1, targetRes.effectiveChannels - prevChannels),
      baseInstallationMinor: 0,
      channelChargeMinor: deltaMinor,
      ...tax,
      effectivePerChannelMinor: Math.round(deltaMinor / Math.max(1, targetRes.effectiveChannels - prevChannels)),
      breakdown: [
        {
          label: `Channel Expansion Upgrade (${prevChannels} → ${targetRes.effectiveChannels} CH · +${targetRes.effectiveChannels - prevChannels} CH)`,
          range: `${prevChannels + 1}-${targetRes.effectiveChannels}`,
          channels: targetRes.effectiveChannels - prevChannels,
          unitMinor: Math.round(deltaMinor / Math.max(1, targetRes.effectiveChannels - prevChannels)),
          subtotalMinor: deltaMinor,
        },
      ],
    };
  }

  const baseInstallationMinor = (!existingActive && plan?.include_base_fee !== false) ? scale(settings.base_installation_minor || 0) : 0;
  const { channelChargeMinor, effectiveChannels, breakdown } = computeSlabCharge(reqChannels, activeSlabs, strategy, scale);
  const tax = applyTaxSummary(baseInstallationMinor + channelChargeMinor, settings);
  return {
    pricingModel: "channel_slab",
    strategy,
    currency,
    requestedChannels: reqChannels,
    effectiveChannels,
    isUpgrade: false,
    previousChannels: prevChannels,
    upgradedChannels: 0,
    baseInstallationMinor,
    channelChargeMinor,
    ...tax,
    effectivePerChannelMinor: Math.round(channelChargeMinor / Math.max(1, reqChannels)),
    breakdown,
  };
}

export function createBillingService({
  store,
  licensing,
  deviceFleet,
  iam = null,
  mailer = null,
  pushService = null,
  onDeviceEvent = null,
  fetchImpl = globalThis.fetch,
}) {
  function getPlatformOrg() {
    return store.state.organizations.find((o) => o.org_type === "platform") || store.state.organizations[0];
  }

  function ensureDefaults() {
    if (!store.state.billing_settings || typeof store.state.billing_settings !== "object") {
      store.state.billing_settings = {};
    }
    const bs = store.state.billing_settings;
    if (!bs.slab_pricing_strategy) bs.slab_pricing_strategy = "graduated";
    if (bs.base_installation_minor === undefined) bs.base_installation_minor = 150000;
    if (!bs.min_channels) bs.min_channels = 1;
    if (!bs.max_channels) bs.max_channels = 256;
    if (!bs.default_channels) bs.default_channels = 8;

    const orgId = getPlatformOrg().id;
    const now = new Date().toISOString();

    if (store.state.channel_slabs.length === 0 && !bs.slabs_initialized) {
      const cur = bs.currency || "INR";
      store.state.channel_slabs.push(
        { id: crypto.randomUUID(), org_id: orgId, label: "Starter Tier (1–8 CH)", min_channels: 1, max_channels: 8, per_channel_minor: 25000, flat_slab_minor: 200000, currency: cur, sort_order: 10, active: true, created_at: now, updated_at: now },
        { id: crypto.randomUUID(), org_id: orgId, label: "Standard Tier (9–16 CH)", min_channels: 9, max_channels: 16, per_channel_minor: 20000, flat_slab_minor: 350000, currency: cur, sort_order: 20, active: true, created_at: now, updated_at: now },
        { id: crypto.randomUUID(), org_id: orgId, label: "Pro Tier (17–32 CH)", min_channels: 17, max_channels: 32, per_channel_minor: 16000, flat_slab_minor: 600000, currency: cur, sort_order: 30, active: true, created_at: now, updated_at: now },
        { id: crypto.randomUUID(), org_id: orgId, label: "Enterprise Tier (33–64 CH)", min_channels: 33, max_channels: 64, per_channel_minor: 13000, flat_slab_minor: 980000, currency: cur, sort_order: 40, active: true, created_at: now, updated_at: now },
        { id: crypto.randomUUID(), org_id: orgId, label: "Scale Tier (65–256 CH)", min_channels: 65, max_channels: 256, per_channel_minor: 10000, flat_slab_minor: 1800000, currency: cur, sort_order: 50, active: true, created_at: now, updated_at: now },
      );
      bs.slabs_initialized = true;
      store.markDirty("channel_slabs");
      store.markDirty("billing_settings");
    }

    if (store.state.license_plans.length === 0 && !bs.plans_initialized) {
      const defaults = [
        {
          id: crypto.randomUUID(),
          org_id: orgId,
          plan_code: "ivms_onetime",
          name: "iVMS One-Time Installation",
          description: "Perpetual channel-based iVMS license with one-time setup & direct P2P access",
          duration_days: 0,
          is_lifetime: true,
          vms_channels: 8,
          acs_doors: 4,
          vdp_stations: 2,
          attendance_terminals: 2,
          currency: bs.currency || "INR",
          price_minor: 0,
          pricing_model: "channel_slab",
          include_base_fee: true,
          rate_multiplier_pct: 100,
          features_json: ["Pay Exact Channel Slab Rate", "One-Time Perpetual Activation", "Zero Recurring Camera Fees", "Full iVMS, Mobile & Direct P2P"],
          badge: "One-Time · iVMS",
          sort_order: 5,
          active: true,
          created_at: now,
          updated_at: now,
        },
        {
          id: crypto.randomUUID(),
          org_id: orgId,
          plan_code: "1y",
          name: "Annual Cloud & P2P Plan",
          description: "1-Year per-channel license with priority OTA & cloud configuration backups",
          duration_days: 365,
          is_lifetime: false,
          vms_channels: 32,
          acs_doors: 8,
          vdp_stations: 4,
          attendance_terminals: 4,
          currency: bs.currency || "INR",
          price_minor: 399900,
          pricing_model: "channel_slab",
          include_base_fee: false,
          rate_multiplier_pct: 75,
          features_json: ["25% Discount vs One-Time Setup", "365 Days Cloud & P2P Access", "Multi-User Device Sharing", "Signed OTA Updates & Backups"],
          badge: "Annual",
          sort_order: 20,
          active: true,
          created_at: now,
          updated_at: now,
        },
        {
          id: crypto.randomUUID(),
          org_id: orgId,
          plan_code: "1m",
          name: "Monthly Starter (Up to 32 CH)",
          description: "30-day fixed starter pass for short-term deployments",
          duration_days: 30,
          is_lifetime: false,
          vms_channels: 32,
          acs_doors: 4,
          vdp_stations: 2,
          attendance_terminals: 2,
          currency: bs.currency || "INR",
          price_minor: 49900,
          pricing_model: "fixed",
          include_base_fee: false,
          rate_multiplier_pct: 100,
          features_json: ["Up to 32 IP Camera Channels", "Mobile App & Direct P2P", "30 Days Instant Activation"],
          badge: "",
          sort_order: 30,
          active: true,
          created_at: now,
          updated_at: now,
        },
      ];
      store.state.license_plans.push(...defaults);
      bs.plans_initialized = true;
      store.markDirty("license_plans");
      store.markDirty("billing_settings");
    }
  }

  ensureDefaults();

  function getSafePublicConfig() {
    const bs = store.state.billing_settings || {};
    const cp = store.state.company_profile || {};
    const provider = VALID_GATEWAYS.has(bs.gateway_provider) ? bs.gateway_provider : "sandbox";
    const checkoutReady =
      provider === "razorpay"
        ? Boolean(bs.razorpay_key_id && bs.razorpay_key_secret_enc)
        : provider === "stripe"
          ? Boolean(bs.stripe_publishable_key && bs.stripe_secret_key_enc)
          : bs.allow_self_service_checkout !== false;
    return {
      gatewayProvider: provider,
      currency: String(bs.currency || "INR").toUpperCase(),
      slabPricingStrategy: VALID_SLAB_STRATEGIES.has(bs.slab_pricing_strategy) ? bs.slab_pricing_strategy : "graduated",
      baseInstallationMinor: Number(bs.base_installation_minor || 0),
      minChannels: Number(bs.min_channels || 1),
      maxChannels: Number(bs.max_channels || 256),
      defaultChannels: Number(bs.default_channels || 8),
      taxRatePct: Number(bs.tax_rate_pct || 0),
      taxLabel: String(bs.tax_label || "GST"),
      taxInclusive: Boolean(bs.tax_inclusive),
      razorpayKeyId: provider === "razorpay" ? String(bs.razorpay_key_id || "") : "",
      stripePublishableKey: provider === "stripe" ? String(bs.stripe_publishable_key || "") : "",
      checkoutReady,
      allowSelfServiceCheckout: bs.allow_self_service_checkout !== false,
      autoExtendFromCurrentExpiry: bs.auto_extend_from_current_expiry !== false,
      landingTitle: bs.landing_title || "Register & Activate Your Vigil iVMS / NVR License",
      landingSubtitle: bs.landing_subtitle || "Enter your customer & camera details, select your channel slab plan, and complete secure one-time activation.",
      termsUrl: bs.terms_url || "",
      companyName: cp.name || "Vigil Security Systems",
      supportEmail: cp.supportEmail || "",
      supportPhone: cp.supportPhone || "",
      website: cp.website || "",
      tagline: cp.tagline || "",
    };
  }

  function getPublicAuthOptions() {
    const bs = store.state.billing_settings || {};
    const emailReady = Boolean(mailer?.isConfigured?.());
    const smsReady = Boolean(pushService?.isSmsConfigured?.());
    const whatsappReady = Boolean(pushService?.isWhatsappConfigured?.());
    const telegramReady = Boolean(pushService?.isTelegramOtpConfigured?.());
    const tgHandle = String(bs.telegram_bot_username || "").trim().replace(/^@?/, "");
    const channels = [];
    if (emailReady) {
      channels.push({
        id: "email",
        label: "Email OTP",
        inputLabel: "Account Email",
        inputType: "email",
        placeholder: "user@company.com",
        hint: "Receive a 6-digit reset OTP on your registered email address.",
      });
    }
    if (smsReady) {
      channels.push({
        id: "sms",
        label: "SMS OTP",
        inputLabel: "Registered Mobile Number or Email",
        inputType: "text",
        placeholder: "+91 9876543210 or user@company.com",
        hint: "Receive a 6-digit reset OTP via SMS on your registered mobile number.",
      });
    }
    if (whatsappReady) {
      channels.push({
        id: "whatsapp",
        label: "WhatsApp OTP",
        inputLabel: "Registered WhatsApp Number or Email",
        inputType: "text",
        placeholder: "+91 9876543210 or user@company.com",
        hint: "Receive a 6-digit reset OTP on your registered WhatsApp number.",
      });
    }
    if (telegramReady) {
      channels.push({
        id: "telegram",
        label: "Telegram OTP",
        inputLabel: "Account Email or Telegram Chat ID",
        inputType: "text",
        placeholder: "user@company.com or 123456789",
        hint: tgHandle
          ? `Receive a 6-digit OTP via Telegram bot @${tgHandle}.`
          : "Receive a 6-digit OTP via the configured Telegram bot.",
      });
    }
    return {
      ok: true,
      channels,
      defaultChannel: channels[0]?.id || "email",
      anyEnabled: channels.length > 0,
    };
  }

  function getAdminConfig(actor) {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin role required to inspect billing console settings." };
    }
    const bs = store.state.billing_settings || {};
    const cp = store.state.company_profile || {};
    const chStatuses = pushService?.getChannelStatuses?.() || {};
    return {
      status: 200,
      data: {
        ok: true,
        config: {
          gatewayProvider: bs.gateway_provider || "sandbox",
          currency: bs.currency || "INR",
          slabPricingStrategy: bs.slab_pricing_strategy || "graduated",
          baseInstallationMinor: Number(bs.base_installation_minor || 0),
          minChannels: Number(bs.min_channels || 1),
          maxChannels: Number(bs.max_channels || 256),
          defaultChannels: Number(bs.default_channels || 8),
          taxRatePct: Number(bs.tax_rate_pct || 0),
          taxLabel: bs.tax_label || "GST",
          taxInclusive: Boolean(bs.tax_inclusive),
          emailEnabled: bs.email_enabled !== false,
          smtpHost: bs.smtp_host || "",
          smtpPort: Number(bs.smtp_port || 587),
          smtpSecure: bs.smtp_secure || "starttls",
          smtpUser: bs.smtp_user || "",
          hasSmtpPass: Boolean(bs.smtp_pass_enc),
          smtpFromEmail: bs.smtp_from_email || "",
          smtpFromName: bs.smtp_from_name || "Vigil Portal",
          smtpConfigured: Boolean(mailer?.isConfigured?.()),
          smsEnabled: Boolean(bs.sms_enabled),
          smsProvider: bs.sms_provider || "generic_http",
          smsApiUrl: bs.sms_api_url || "",
          hasSmsApiKey: Boolean(bs.sms_api_key_enc),
          smsSenderId: bs.sms_sender_id || "",
          smsDltTemplateId: bs.sms_dlt_template_id || "",
          smsAlertTo: bs.sms_alert_to || "",
          smsConfigured: Boolean(chStatuses.smsConfigured),
          whatsappEnabled: Boolean(bs.whatsapp_enabled),
          whatsappProvider: bs.whatsapp_provider || "meta_cloud",
          whatsappApiUrl: bs.whatsapp_api_url || "",
          hasWhatsappToken: Boolean(bs.whatsapp_api_token_enc),
          whatsappPhoneId: bs.whatsapp_phone_id || "",
          whatsappTemplateName: bs.whatsapp_template_name || "",
          whatsappAlertTo: bs.whatsapp_alert_to || "",
          whatsappConfigured: Boolean(chStatuses.whatsappConfigured),
          enableExpiryReminders: bs.enable_expiry_reminders !== false,
          enableHealthAlerts: bs.enable_health_alerts !== false,
          offlineAlertMinutes: Number(bs.offline_alert_minutes || 15),
          diskAlertPct: Number(bs.disk_alert_pct || 90),
          cpuAlertPct: Number(bs.cpu_alert_pct || 95),
          telegramEnabled: bs.telegram_enabled !== false && Boolean(bs.telegram_enabled === true || bs.telegram_chat_id || bs.telegram_bot_token_enc),
          telegramOtpEnabled: bs.telegram_otp_enabled !== false,
          telegramBotUsername: bs.telegram_bot_username || "",
          telegramChatId: bs.telegram_chat_id || "",
          hasTelegramToken: Boolean(bs.telegram_bot_token_enc),
          telegramConfigured: Boolean(chStatuses.telegramConfigured),
          telegramOtpConfigured: Boolean(chStatuses.telegramOtpConfigured),
          webhookEnabled: bs.webhook_enabled !== false && Boolean(bs.webhook_enabled === true || bs.webhook_url),
          webhookUrl: bs.webhook_url || "",
          hasWebhookSecret: Boolean(bs.webhook_secret_enc),
          webhookConfigured: Boolean(chStatuses.webhookConfigured),
          fcmEnabled: bs.fcm_enabled !== false,
          hasFcmServerKey: Boolean(bs.fcm_server_key_enc || process.env.FCM_SERVER_KEY),
          fcmConfigured: Boolean(chStatuses.fcmConfigured),
          enableRecoveryAlerts: bs.enable_recovery_alerts !== false,
          alertEmailTo: bs.alert_email_to || "",
          razorpayKeyId: bs.razorpay_key_id || "",
          hasRazorpaySecret: Boolean(bs.razorpay_key_secret_enc),
          hasRazorpayWebhookSecret: Boolean(bs.razorpay_webhook_secret_enc),
          stripePublishableKey: bs.stripe_publishable_key || "",
          hasStripeSecret: Boolean(bs.stripe_secret_key_enc),
          hasStripeWebhookSecret: Boolean(bs.stripe_webhook_secret_enc),
          landingTitle: bs.landing_title || "",
          landingSubtitle: bs.landing_subtitle || "",
          termsUrl: bs.terms_url || "",
          allowSelfServiceCheckout: bs.allow_self_service_checkout !== false,
          autoExtendFromCurrentExpiry: bs.auto_extend_from_current_expiry !== false,
          companyName: cp.name || "",
          supportEmail: cp.supportEmail || "",
          supportPhone: cp.supportPhone || "",
          website: cp.website || "",
          tagline: cp.tagline || "",
        },
      },
    };
  }

  function updateAdminConfig(actor, body, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only super_admin can modify payment gateway & landing page configuration." };
    }
    const bs = store.state.billing_settings;
    const cp = store.state.company_profile;
    if (body.gatewayProvider !== undefined) {
      const gw = String(body.gatewayProvider || "").trim().toLowerCase();
      if (!VALID_GATEWAYS.has(gw)) {
        return { status: 400, error: "Unsupported gatewayProvider. Use 'razorpay', 'stripe', or 'sandbox'." };
      }
      bs.gateway_provider = gw;
    }
    if (body.currency !== undefined) {
      const cur = String(body.currency || "INR").trim().toUpperCase().slice(0, 8);
      if (cur) bs.currency = cur;
    }
    if (body.slabPricingStrategy !== undefined) {
      const st = String(body.slabPricingStrategy || "").trim().toLowerCase();
      if (!VALID_SLAB_STRATEGIES.has(st)) {
        return { status: 400, error: "Invalid slabPricingStrategy. Use 'graduated', 'volume_unit', or 'flat_slab_pack'." };
      }
      bs.slab_pricing_strategy = st;
    }
    if (body.baseInstallationMinor !== undefined) {
      bs.base_installation_minor = Math.max(0, Math.round(Number(body.baseInstallationMinor || 0)));
    } else if (body.baseInstallationAmount !== undefined) {
      const minor = toMinorUnits(body.baseInstallationAmount, bs.currency);
      if (minor === null) return { status: 400, error: "Invalid baseInstallationAmount." };
      bs.base_installation_minor = minor;
    }
    if (body.minChannels !== undefined) bs.min_channels = Math.max(1, Math.round(Number(body.minChannels || 1)));
    if (body.maxChannels !== undefined) bs.max_channels = Math.max(bs.min_channels || 1, Math.round(Number(body.maxChannels || 256)));
    if (body.defaultChannels !== undefined) bs.default_channels = Math.max(bs.min_channels || 1, Math.min(bs.max_channels || 256, Math.round(Number(body.defaultChannels || 8))));
    if (body.taxRatePct !== undefined) bs.tax_rate_pct = Math.max(0, Math.min(50, Number(body.taxRatePct || 0)));
    if (body.taxLabel !== undefined) bs.tax_label = String(body.taxLabel || "GST").trim().slice(0, 32) || "GST";
    if (typeof body.taxInclusive === "boolean") bs.tax_inclusive = body.taxInclusive;
    if (typeof body.emailEnabled === "boolean") bs.email_enabled = body.emailEnabled;
    if (body.smtpHost !== undefined) bs.smtp_host = String(body.smtpHost || "").trim();
    if (body.smtpPort !== undefined) bs.smtp_port = Math.max(1, Math.min(65535, Number(body.smtpPort || 587)));
    if (body.smtpSecure !== undefined) {
      const sec = String(body.smtpSecure || "starttls").trim().toLowerCase();
      if (["tls", "starttls", "none"].includes(sec)) bs.smtp_secure = sec;
    }
    if (body.smtpUser !== undefined) bs.smtp_user = String(body.smtpUser || "").trim();
    if (body.smtpPass) bs.smtp_pass_enc = store.vault.encryptSecret(String(body.smtpPass).trim());
    if (body.smtpFromEmail !== undefined) bs.smtp_from_email = String(body.smtpFromEmail || "").trim();
    if (body.smtpFromName !== undefined) bs.smtp_from_name = String(body.smtpFromName || "Vigil Portal").trim().slice(0, 120);
    if (typeof body.smsEnabled === "boolean") bs.sms_enabled = body.smsEnabled;
    if (body.smsProvider !== undefined) {
      const sp = String(body.smsProvider || "generic_http").trim().toLowerCase();
      if (["generic_http", "msg91", "fast2sms", "log"].includes(sp)) bs.sms_provider = sp;
    }
    if (body.smsApiUrl !== undefined) bs.sms_api_url = String(body.smsApiUrl || "").trim().slice(0, 300);
    if (body.smsApiKey) bs.sms_api_key_enc = store.vault.encryptSecret(String(body.smsApiKey).trim());
    if (body.smsSenderId !== undefined) bs.sms_sender_id = String(body.smsSenderId || "").trim().slice(0, 24);
    if (body.smsDltTemplateId !== undefined) bs.sms_dlt_template_id = String(body.smsDltTemplateId || "").trim().slice(0, 64);
    if (body.smsAlertTo !== undefined) bs.sms_alert_to = String(body.smsAlertTo || "").trim().slice(0, 32);
    if (typeof body.whatsappEnabled === "boolean") bs.whatsapp_enabled = body.whatsappEnabled;
    if (body.whatsappProvider !== undefined) {
      const wp = String(body.whatsappProvider || "meta_cloud").trim().toLowerCase();
      if (["meta_cloud", "generic_http", "log"].includes(wp)) bs.whatsapp_provider = wp;
    }
    if (body.whatsappApiUrl !== undefined) bs.whatsapp_api_url = String(body.whatsappApiUrl || "").trim().slice(0, 300);
    if (body.whatsappApiToken) bs.whatsapp_api_token_enc = store.vault.encryptSecret(String(body.whatsappApiToken).trim());
    if (body.whatsappPhoneId !== undefined) bs.whatsapp_phone_id = String(body.whatsappPhoneId || "").trim().slice(0, 64);
    if (body.whatsappTemplateName !== undefined) bs.whatsapp_template_name = String(body.whatsappTemplateName || "").trim().slice(0, 120);
    if (body.whatsappAlertTo !== undefined) bs.whatsapp_alert_to = String(body.whatsappAlertTo || "").trim().slice(0, 32);
    if (typeof body.enableExpiryReminders === "boolean") bs.enable_expiry_reminders = body.enableExpiryReminders;
    if (typeof body.enableHealthAlerts === "boolean") bs.enable_health_alerts = body.enableHealthAlerts;
    if (body.offlineAlertMinutes !== undefined) bs.offline_alert_minutes = Math.max(1, Math.min(1440, Number(body.offlineAlertMinutes || 15)));
    if (body.diskAlertPct !== undefined) bs.disk_alert_pct = Math.max(50, Math.min(100, Number(body.diskAlertPct || 90)));
    if (body.cpuAlertPct !== undefined) bs.cpu_alert_pct = Math.max(50, Math.min(100, Number(body.cpuAlertPct || 95)));
    if (body.alertEmailTo !== undefined) bs.alert_email_to = String(body.alertEmailTo || "").trim();
    if (typeof body.telegramEnabled === "boolean") bs.telegram_enabled = body.telegramEnabled;
    if (typeof body.telegramOtpEnabled === "boolean") bs.telegram_otp_enabled = body.telegramOtpEnabled;
    if (body.telegramBotUsername !== undefined) bs.telegram_bot_username = String(body.telegramBotUsername || "").trim().slice(0, 64);
    if (body.telegramChatId !== undefined) bs.telegram_chat_id = String(body.telegramChatId || "").trim().slice(0, 64);
    if (body.telegramBotToken) bs.telegram_bot_token_enc = store.vault.encryptSecret(String(body.telegramBotToken).trim());
    if (typeof body.webhookEnabled === "boolean") bs.webhook_enabled = body.webhookEnabled;
    if (body.webhookUrl !== undefined) bs.webhook_url = String(body.webhookUrl || "").trim().slice(0, 300);
    if (body.webhookSecret) bs.webhook_secret_enc = store.vault.encryptSecret(String(body.webhookSecret).trim());
    if (typeof body.fcmEnabled === "boolean") bs.fcm_enabled = body.fcmEnabled;
    if (body.fcmServerKey) bs.fcm_server_key_enc = store.vault.encryptSecret(String(body.fcmServerKey).trim());
    if (typeof body.enableRecoveryAlerts === "boolean") bs.enable_recovery_alerts = body.enableRecoveryAlerts;

    if (body.razorpayKeyId !== undefined) bs.razorpay_key_id = String(body.razorpayKeyId || "").trim();
    if (body.razorpayKeySecret) bs.razorpay_key_secret_enc = store.vault.encryptSecret(String(body.razorpayKeySecret).trim());
    if (body.razorpayWebhookSecret) bs.razorpay_webhook_secret_enc = store.vault.encryptSecret(String(body.razorpayWebhookSecret).trim());
    if (body.stripePublishableKey !== undefined) bs.stripe_publishable_key = String(body.stripePublishableKey || "").trim();
    if (body.stripeSecretKey) bs.stripe_secret_key_enc = store.vault.encryptSecret(String(body.stripeSecretKey).trim());
    if (body.stripeWebhookSecret) bs.stripe_webhook_secret_enc = store.vault.encryptSecret(String(body.stripeWebhookSecret).trim());
    if (body.landingTitle !== undefined) bs.landing_title = String(body.landingTitle || "").trim().slice(0, 180);
    if (body.landingSubtitle !== undefined) bs.landing_subtitle = String(body.landingSubtitle || "").trim().slice(0, 400);
    if (body.termsUrl !== undefined) bs.terms_url = String(body.termsUrl || "").trim().slice(0, 300);
    if (typeof body.allowSelfServiceCheckout === "boolean") bs.allow_self_service_checkout = body.allowSelfServiceCheckout;
    if (typeof body.autoExtendFromCurrentExpiry === "boolean") bs.auto_extend_from_current_expiry = body.autoExtendFromCurrentExpiry;

    if (body.companyName !== undefined) cp.name = String(body.companyName || "").trim().slice(0, 120);
    if (body.supportEmail !== undefined) cp.supportEmail = String(body.supportEmail || "").trim().slice(0, 160);
    if (body.supportPhone !== undefined) cp.supportPhone = String(body.supportPhone || "").trim().slice(0, 48);
    if (body.website !== undefined) cp.website = String(body.website || "").trim().slice(0, 200);
    if (body.tagline !== undefined) cp.tagline = String(body.tagline || "").trim().slice(0, 240);

    store.markDirty("billing_settings");
    store.markDirty("company_profile");
    appendAuditEntry(store, {
      orgId: actor.org_id,
      actorUserId: actor.id,
      actorEmail: actor.email,
      actorIp: ip,
      action: "billing_config_update",
      targetRef: bs.gateway_provider,
      outcome: "success",
      details: { gatewayProvider: bs.gateway_provider, currency: bs.currency, slabStrategy: bs.slab_pricing_strategy },
    });
    return getAdminConfig(actor);
  }

  function listChannelSlabs(actor) {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin role required." };
    }
    const slabs = [...store.state.channel_slabs]
      .sort((a, b) => Number(a.sort_order || 0) - Number(b.sort_order || 0) || Number(a.min_channels || 0) - Number(b.min_channels || 0))
      .map(sanitizePublicSlab);
    return { status: 200, data: { ok: true, slabs } };
  }

  function upsertChannelSlab(actor, body, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only super_admin can configure channel slab pricing." };
    }
    const label = String(body.label || "").trim().slice(0, 120);
    const minChannels = Math.max(1, Math.round(Number(body.minChannels ?? body.min_channels ?? 1)));
    const maxChannels = Math.max(minChannels, Math.round(Number(body.maxChannels ?? body.max_channels ?? minChannels)));
    const currency = String(body.currency || store.state.billing_settings?.currency || "INR").trim().toUpperCase().slice(0, 8);
    const perChannelMinor = body.perChannelMinor !== undefined
      ? Math.max(0, Math.round(Number(body.perChannelMinor)))
      : toMinorUnits(body.perChannelAmount ?? 0, currency);
    const flatSlabMinor = body.flatSlabMinor !== undefined
      ? Math.max(0, Math.round(Number(body.flatSlabMinor)))
      : toMinorUnits(body.flatSlabAmount ?? 0, currency);

    if (!label || perChannelMinor === null || flatSlabMinor === null) {
      return { status: 400, error: "Valid label, min/max channels, and rates are required." };
    }
    const now = new Date().toISOString();
    const existing = body.id ? store.state.channel_slabs.find((s) => s.id === body.id) : null;
    if (!existing) {
      const slab = {
        id: crypto.randomUUID(),
        org_id: getPlatformOrg().id,
        label,
        min_channels: minChannels,
        max_channels: maxChannels,
        per_channel_minor: perChannelMinor,
        flat_slab_minor: flatSlabMinor,
        currency,
        sort_order: Number(body.sortOrder ?? body.sort_order ?? minChannels * 10),
        active: body.active !== false,
        created_at: now,
        updated_at: now,
      };
      store.state.channel_slabs.push(slab);
      store.state.billing_settings.slabs_initialized = true;
      store.markDirty("channel_slabs");
      store.markDirty("billing_settings");
      appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "channel_slab_create", targetRef: `${minChannels}-${maxChannels}`, outcome: "success" });
      return { status: 201, data: { ok: true, slab: sanitizePublicSlab(slab) } };
    }
    existing.label = label;
    existing.min_channels = minChannels;
    existing.max_channels = maxChannels;
    existing.per_channel_minor = perChannelMinor;
    existing.flat_slab_minor = flatSlabMinor;
    existing.currency = currency;
    existing.sort_order = Number(body.sortOrder ?? body.sort_order ?? existing.sort_order ?? 10);
    existing.active = body.active !== undefined ? Boolean(body.active) : existing.active;
    existing.updated_at = now;
    store.markDirty("channel_slabs");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "channel_slab_update", targetRef: `${minChannels}-${maxChannels}`, outcome: "success" });
    return { status: 200, data: { ok: true, slab: sanitizePublicSlab(existing) } };
  }

  function deleteChannelSlab(actor, slabId, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only super_admin can delete channel slabs." };
    }
    const idx = store.state.channel_slabs.findIndex((s) => s.id === slabId);
    if (idx === -1) return { status: 404, error: "Channel slab not found." };
    const [removed] = store.state.channel_slabs.splice(idx, 1);
    store.state.billing_settings.slabs_initialized = true;
    store.markDirty("channel_slabs");
    store.markDirty("billing_settings");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "channel_slab_delete", targetRef: removed.label, outcome: "success" });
    return { status: 200, data: { ok: true } };
  }

  function listAllPlans(actor) {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin role required." };
    }
    const plans = [...store.state.license_plans]
      .sort((a, b) => Number(a.sort_order || 0) - Number(b.sort_order || 0))
      .map(sanitizePublicPlan);
    return { status: 200, data: { ok: true, plans } };
  }

  function upsertPlan(actor, body, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only super_admin can create or modify license plans." };
    }
    const planCode = String(body.planCode || body.plan_code || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
    const name = String(body.name || "").trim().slice(0, 120);
    if (!planCode || !name) {
      return { status: 400, error: "planCode and name are required." };
    }
    const isLifetime = Boolean(body.isLifetime ?? body.is_lifetime ?? planCode === "lifetime");
    const durationDays = isLifetime ? 0 : Math.max(1, Number(body.durationDays ?? body.duration_days ?? 30));
    const currency = String(body.currency || store.state.billing_settings?.currency || "INR").trim().toUpperCase().slice(0, 8);
    const pricingModel = VALID_PRICING_MODELS.has(String(body.pricingModel || body.pricing_model || "fixed"))
      ? String(body.pricingModel || body.pricing_model || "fixed")
      : "fixed";
    const priceMinor = body.priceMinor !== undefined
      ? Math.max(0, Math.round(Number(body.priceMinor)))
      : toMinorUnits(body.priceAmount ?? body.price ?? 0, currency);
    if (priceMinor === null || priceMinor < 0) {
      return { status: 400, error: "Valid non-negative priceAmount is required." };
    }

    const rawFeatures = Array.isArray(body.features)
      ? body.features
      : String(body.features || "").split(/\r?\n|,/).map((s) => s.trim()).filter(Boolean);

    const existing = body.id
      ? store.state.license_plans.find((p) => p.id === body.id)
      : store.state.license_plans.find((p) => p.plan_code === planCode);
    const conflict = store.state.license_plans.find((p) => p.plan_code === planCode && p.id !== existing?.id);
    if (conflict) {
      return { status: 409, error: `Plan code '${planCode}' already exists.` };
    }

    const now = new Date().toISOString();
    if (!existing) {
      const plan = {
        id: crypto.randomUUID(),
        org_id: getPlatformOrg().id,
        plan_code: planCode,
        name,
        description: String(body.description || "").trim().slice(0, 500),
        duration_days: durationDays,
        is_lifetime: isLifetime,
        vms_channels: Math.max(1, Number(body.vmsChannels ?? body.vms_channels ?? 32)),
        acs_doors: Math.max(0, Number(body.acsDoors ?? body.acs_doors ?? 4)),
        vdp_stations: Math.max(0, Number(body.vdpStations ?? body.vdp_stations ?? 2)),
        attendance_terminals: Math.max(0, Number(body.attendanceTerminals ?? body.attendance_terminals ?? 2)),
        currency,
        price_minor: priceMinor,
        pricing_model: pricingModel,
        include_base_fee: body.includeBaseFee ?? body.include_base_fee ?? true,
        rate_multiplier_pct: Math.max(1, Math.min(500, Math.round(Number(body.rateMultiplierPct ?? body.rate_multiplier_pct ?? 100)))),
        features_json: rawFeatures.slice(0, 12),
        badge: String(body.badge || "").trim().slice(0, 48),
        sort_order: Number(body.sortOrder ?? body.sort_order ?? 50),
        active: body.active !== false,
        created_at: now,
        updated_at: now,
      };
      store.state.license_plans.push(plan);
      store.state.billing_settings.plans_initialized = true;
      store.markDirty("license_plans");
      store.markDirty("billing_settings");
      appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "billing_plan_create", targetRef: planCode, outcome: "success" });
      return { status: 201, data: { ok: true, plan: sanitizePublicPlan(plan) } };
    }

    existing.plan_code = planCode;
    existing.name = name;
    existing.description = String(body.description ?? existing.description ?? "").trim().slice(0, 500);
    existing.duration_days = durationDays;
    existing.is_lifetime = isLifetime;
    existing.vms_channels = Math.max(1, Number(body.vmsChannels ?? body.vms_channels ?? existing.vms_channels ?? 32));
    existing.acs_doors = Math.max(0, Number(body.acsDoors ?? body.acs_doors ?? existing.acs_doors ?? 4));
    existing.vdp_stations = Math.max(0, Number(body.vdpStations ?? body.vdp_stations ?? existing.vdp_stations ?? 2));
    existing.attendance_terminals = Math.max(0, Number(body.attendanceTerminals ?? body.attendance_terminals ?? existing.attendance_terminals ?? 2));
    existing.currency = currency;
    existing.price_minor = priceMinor;
    existing.pricing_model = pricingModel;
    existing.include_base_fee = body.includeBaseFee !== undefined ? Boolean(body.includeBaseFee) : (body.include_base_fee !== undefined ? Boolean(body.include_base_fee) : existing.include_base_fee !== false);
    existing.rate_multiplier_pct = Math.max(1, Math.min(500, Math.round(Number(body.rateMultiplierPct ?? body.rate_multiplier_pct ?? existing.rate_multiplier_pct ?? 100))));
    existing.features_json = rawFeatures.slice(0, 12);
    existing.badge = String(body.badge ?? existing.badge ?? "").trim().slice(0, 48);
    existing.sort_order = Number(body.sortOrder ?? body.sort_order ?? existing.sort_order ?? 50);
    existing.active = body.active !== undefined ? Boolean(body.active) : existing.active;
    existing.updated_at = now;
    store.markDirty("license_plans");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "billing_plan_update", targetRef: planCode, outcome: "success" });
    return { status: 200, data: { ok: true, plan: sanitizePublicPlan(existing) } };
  }

  function deletePlan(actor, planId, ip = "") {
    if (actor.role !== "super_admin") {
      return { status: 403, error: "Only super_admin can delete license plans." };
    }
    const idx = store.state.license_plans.findIndex((p) => p.id === planId);
    if (idx === -1) return { status: 404, error: "Plan not found." };
    const [removed] = store.state.license_plans.splice(idx, 1);
    store.state.billing_settings.plans_initialized = true;
    store.markDirty("license_plans");
    store.markDirty("billing_settings");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "billing_plan_delete", targetRef: removed.plan_code, outcome: "success" });
    return { status: 200, data: { ok: true } };
  }

  function listOrders(actor, actingOrgId = "") {
    if (!["super_admin", "partner_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Insufficient role to view billing orders." };
    }
    let rows;
    if (actor.role === "super_admin" && !actingOrgId) {
      rows = store.state.billing_orders;
    } else {
      const scoped = store.filterByScope(store.state.billing_orders, actor, actingOrgId);
      const email = String(actor.email || "").toLowerCase();
      const byEmail = actor.role === "org_owner"
        ? store.state.billing_orders.filter((o) => String(o.customer_email || "").toLowerCase() === email)
        : [];
      const seen = new Set(scoped.map((o) => o.id));
      rows = [...scoped, ...byEmail.filter((o) => !seen.has(o.id))];
    }
    const sorted = [...rows].sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 200);
    return { status: 200, data: { ok: true, orders: sorted } };
  }

  function listCustomerRegistrations(actor, actingOrgId = "") {
    if (!["super_admin", "partner_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Insufficient role to view customer registrations." };
    }
    let rows;
    if (actor.role === "super_admin" && !actingOrgId) {
      rows = store.state.customer_registrations;
    } else {
      const scoped = store.filterByScope(store.state.customer_registrations, actor, actingOrgId);
      const email = String(actor.email || "").toLowerCase();
      const byEmail = actor.role === "org_owner"
        ? store.state.customer_registrations.filter((r) => String(r.email || "").toLowerCase() === email)
        : [];
      const seen = new Set(scoped.map((r) => r.id));
      rows = [...scoped, ...byEmail.filter((r) => !seen.has(r.id))];
    }
    const sorted = [...rows].sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 200);
    return { status: 200, data: { ok: true, registrations: sorted } };
  }

  async function sendRegistrationPaymentLink(actor, regId, { originUrl = "" } = {}, ip = "") {
    if (!["super_admin", "partner_admin"].includes(actor.role)) {
      return { status: 403, error: "Admin or Partner role required to email customer payment links." };
    }
    const reg = store.state.customer_registrations.find((r) => r.id === regId && store.assertRecordScope(r, actor));
    if (!reg) return { status: 404, error: "Customer registration not found." };
    if (!reg.email) return { status: 400, error: "Customer registration has no email address." };

    const cleanOrigin = String(originUrl || "").replace(/\/+$/, "");
    const q = new URLSearchParams();
    q.set("channels", String(reg.camera_count || 8));
    if (reg.device_uid) q.set("device_uid", reg.device_uid);
    if (reg.plan_code) q.set("plan_code", reg.plan_code);
    const checkoutPath = `/register?${q.toString()}`;
    const checkoutUrl = cleanOrigin ? `${cleanOrigin}${checkoutPath}` : checkoutPath;

    const zeroDec = ["JPY", "KRW", "VND"].includes(String(reg.currency || "INR").toUpperCase());
    const amtNum = zeroDec ? Number(reg.quoted_amount_minor || 0) : Number(reg.quoted_amount_minor || 0) / 100;
    const amountText = amtNum > 0 ? `${reg.currency || "INR"} ${zeroDec ? amtNum : amtNum.toFixed(2)}` : "";

    if (!mailer?.isConfigured?.()) {
      return { status: 400, error: "SMTP is not configured. Copy the checkout link manually or configure SMTP first.", data: { error: "SMTP not configured.", checkoutUrl } };
    }

    try {
      const mailRes = await mailer.sendPaymentLinkEmail({
        to: reg.email,
        fullName: reg.full_name,
        companyName: reg.company_name,
        deviceUid: reg.device_uid,
        channelCount: reg.camera_count || 8,
        planName: reg.plan_name || reg.plan_code || "iVMS License",
        amountText,
        checkoutUrl,
      });
      if (!mailRes.sent) {
        return { status: 400, error: mailRes.reason || "Could not send payment link email.", data: { error: mailRes.reason, checkoutUrl } };
      }
      if (reg.status !== "paid") reg.status = "link_sent";
      reg.last_emailed_at = new Date().toISOString();
      reg.updated_at = reg.last_emailed_at;
      store.markDirty("customer_registrations");
      appendAuditEntry(store, {
        orgId: reg.org_id,
        actorUserId: actor.id,
        actorEmail: actor.email,
        actorIp: ip,
        action: "registration_payment_link_sent",
        targetRef: reg.id,
        outcome: "success",
        details: { to: reg.email, checkoutUrl },
      });
      return { status: 200, data: { ok: true, registration: reg, checkoutUrl } };
    } catch (err) {
      return { status: 502, error: `SMTP delivery failed: ${err.message}`, data: { error: err.message, checkoutUrl } };
    }
  }

  function findDeviceForCheckout(deviceUidRaw, hardwareIdRaw = "") {
    const uid = normalizeUid(deviceUidRaw);
    const hwNorm = normalizeHw(hardwareIdRaw);
    let dev = uid ? store.state.devices.find((d) => d.device_uid === uid) : null;
    if (!dev && hwNorm.length >= 16) {
      dev = store.state.devices.find((d) => normalizeHw(d.hardware_id) === hwNorm && d.device_category === "nvr");
    }
    if (dev && dev.hardware_id && hwNorm.length >= 16 && normalizeHw(dev.hardware_id) !== hwNorm) {
      const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
      const mode = String(lic?.deployment_mode || lic?.entitlements_json?.deployment_mode || dev.telemetry_json?.deployment_mode || "commercial_vms").toLowerCase();
      const binding = String(lic?.hardware_binding || lic?.entitlements_json?.hardware_binding || (mode === "non_commercial_hardware" ? "hardware_locked" : "portable")).toLowerCase();
      const canRoam = Boolean(lic) && mode === "commercial_vms" && binding === "portable";
      if (!canRoam) {
        return { errorStatus: 403, error: "Hardware ID mismatch for this Device UID." };
      }
    }
    return { dev, uid, hwClean: String(hardwareIdRaw || "").trim() };
  }

  function getSafeDeviceSummary(dev, fallbackUid = "", fallbackHw = "", fallbackSite = "") {
    if (!dev) {
      return fallbackUid
        ? {
            registered: false,
            device_uid: normalizeUid(fallbackUid),
            site_name: fallbackSite || normalizeUid(fallbackUid),
            hardware_id_hint: fallbackHw ? `${String(fallbackHw).slice(0, 6)}...${String(fallbackHw).slice(-4)}` : "",
            has_hardware_id: String(fallbackHw || "").trim().length >= 16,
            online: false,
            license_status: "unlicensed",
            deployment_mode: "commercial_vms",
            hardware_binding: "portable",
            non_commercial: false,
            plan_type: "",
            license_expires_at: "",
            channel_limit: 32,
          }
        : null;
    }
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    const effStatus = lic ? computeEffectiveLicenseStatus(lic) : "unlicensed";
    const mode = String(lic?.deployment_mode || lic?.entitlements_json?.deployment_mode || dev.telemetry_json?.deployment_mode || "commercial_vms").toLowerCase();
    const nonCommercial = mode === "non_commercial_hardware";
    const hardwareBinding = String(lic?.hardware_binding || lic?.entitlements_json?.hardware_binding || (nonCommercial ? "hardware_locked" : "portable")).toLowerCase();
    const hw = dev.hardware_id || fallbackHw || "";
    return {
      registered: true,
      device_uid: dev.device_uid,
      site_name: dev.telemetry_json?.site_name || fallbackSite || dev.device_uid,
      hardware_id_hint: hw ? `${hw.slice(0, 6)}...${hw.slice(-4)}` : "",
      has_hardware_id: hw.length >= 16,
      online: Boolean(dev.online),
      license_status: effStatus,
      deployment_mode: mode,
      hardware_binding: hardwareBinding,
      non_commercial: nonCommercial,
      plan_type: lic?.plan_code || "",
      is_lifetime: nonCommercial || lic?.plan_code === "lifetime",
      license_expires_at: lic?.expires_at ? String(lic.expires_at).replace("T", " ").slice(0, 19) : "",
      channel_limit: Number(lic?.entitlements_json?.vms_channels || 32),
      active_cameras: Number(dev.telemetry_json?.total_cameras || 0),
    };
  }

  function getPublicBootstrap({ device_uid = "", hardware_id = "", site_name = "", channels = "" } = {}) {
    const lookup = findDeviceForCheckout(device_uid, hardware_id);
    if (lookup.errorStatus) {
      return { status: lookup.errorStatus, error: lookup.error };
    }
    const bs = store.state.billing_settings || {};
    const slabs = [...store.state.channel_slabs]
      .filter((s) => s.active !== false)
      .sort((a, b) => Number(a.sort_order || 0) - Number(b.sort_order || 0) || Number(a.min_channels || 0) - Number(b.min_channels || 0))
      .map(sanitizePublicSlab);
    const reqCh = Number(channels || lookup.dev?.telemetry_json?.total_cameras || bs.default_channels || 8);
    const existingLic = lookup.dev
      ? store.state.licenses.find((l) => l.device_id === lookup.dev.id && l.license_mode === "online_jwt") || null
      : null;
    const plans = [...store.state.license_plans]
      .filter((p) => p.active !== false)
      .sort((a, b) => Number(a.sort_order || 0) - Number(b.sort_order || 0))
      .map((p) => ({
        ...sanitizePublicPlan(p),
        sampleQuote: calculateChannelQuote({ plan: p, channelCount: reqCh, slabs: store.state.channel_slabs, settings: bs, existingLicense: existingLic }),
      }));
    return {
      status: 200,
      data: {
        ok: true,
        config: getSafePublicConfig(),
        slabs,
        plans,
        device: getSafeDeviceSummary(lookup.dev, device_uid, hardware_id, site_name),
      },
    };
  }

  function getPublicQuote({ planId = "", planCode = "", channels = 8, deviceUid = "" } = {}) {
    const cleanId = String(planId || "").trim();
    const cleanCode = String(planCode || "").trim().toLowerCase();
    const plan = store.state.license_plans.find(
      (p) => p.active !== false && ((cleanId && p.id === cleanId) || (cleanCode && p.plan_code === cleanCode))
    ) || store.state.license_plans.find((p) => p.active !== false);
    if (!plan) return { status: 404, error: "No active plan found." };
    const normUid = normalizeUid(deviceUid);
    const dev = normUid ? store.state.devices.find((d) => d.device_uid === normUid) : null;
    const existingLic = dev ? store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null : null;
    const quote = calculateChannelQuote({
      plan,
      channelCount: channels,
      slabs: store.state.channel_slabs,
      settings: store.state.billing_settings || {},
      existingLicense: existingLic,
    });
    return { status: 200, data: { ok: true, plan: sanitizePublicPlan(plan), quote } };
  }

  function upsertRegistrationRecord({
    id = "",
    device = null,
    deviceUid = "",
    hardwareId = "",
    fullName,
    companyName = "",
    email,
    phone = "",
    city = "",
    siteAddress = "",
    taxId = "",
    systemType = "ivms",
    cameraCount = 8,
    plan = null,
    quote = null,
    status = "registered",
    orderId = null,
    notes = "",
  }) {
    const now = new Date().toISOString();
    let reg = id ? store.state.customer_registrations.find((r) => r.id === id) : null;
    if (!reg) {
      reg = {
        id: crypto.randomUUID(),
        org_id: device?.org_id || getPlatformOrg().id,
        device_id: device?.id || null,
        device_uid: normalizeUid(device?.device_uid || deviceUid),
        hardware_id: String(device?.hardware_id || hardwareId || "").trim(),
        full_name: fullName,
        company_name: companyName,
        email,
        phone,
        city,
        site_address: siteAddress,
        tax_id: taxId,
        system_type: systemType,
        camera_count: Number(cameraCount || 8),
        plan_id: plan?.id || null,
        plan_code: plan?.plan_code || "",
        plan_name: plan?.name || "",
        quoted_amount_minor: Number(quote?.totalMinor ?? plan?.price_minor ?? 0),
        currency: String(quote?.currency || plan?.currency || store.state.billing_settings?.currency || "INR").toUpperCase(),
        status,
        order_id: orderId,
        notes,
        created_at: now,
        updated_at: now,
      };
      store.state.customer_registrations.unshift(reg);
    } else {
      reg.device_id = device?.id || reg.device_id;
      if (deviceUid || device?.device_uid) reg.device_uid = normalizeUid(device?.device_uid || deviceUid);
      if (hardwareId || device?.hardware_id) reg.hardware_id = String(device?.hardware_id || hardwareId).trim();
      reg.full_name = fullName;
      reg.company_name = companyName;
      reg.email = email;
      reg.phone = phone;
      reg.city = city;
      reg.site_address = siteAddress;
      reg.tax_id = taxId;
      reg.system_type = systemType;
      reg.camera_count = Number(cameraCount || reg.camera_count || 8);
      if (plan) {
        reg.plan_id = plan.id;
        reg.plan_code = plan.plan_code;
        reg.plan_name = plan.name;
      }
      if (quote) {
        reg.quoted_amount_minor = Number(quote.totalMinor || 0);
        reg.currency = quote.currency;
      }
      reg.status = status || reg.status;
      if (orderId) reg.order_id = orderId;
      if (notes) reg.notes = notes;
      reg.updated_at = now;
    }
    store.markDirty("customer_registrations");

    if (device) {
      device.telemetry_json = {
        ...(device.telemetry_json || {}),
        customer_name: fullName,
        customer_company: companyName,
        customer_email: email,
        customer_phone: phone,
        customer_city: city,
        system_type: systemType,
        requested_channels: Number(cameraCount || 8),
        ...(companyName && (!device.telemetry_json?.site_name || /^(WeiLink|ABSNet|Vigil) NVR/i.test(device.telemetry_json.site_name))
          ? { site_name: companyName.slice(0, 120) }
          : {}),
      };
      store.markDirty("devices");
    }
    return reg;
  }

  function registerCustomer(body, ip = "") {
    const fullName = String(body.fullName || body.full_name || body.customerName || body.customer_name || "").trim().slice(0, 160);
    const email = String(body.email || body.customerEmail || body.customer_email || "").trim().toLowerCase().slice(0, 190);
    const phone = String(body.phone || body.customerPhone || body.customer_phone || "").trim().slice(0, 32);
    const companyName = String(body.companyName || body.company_name || "").trim().slice(0, 160);
    const city = String(body.city || "").trim().slice(0, 120);
    const siteAddress = String(body.siteAddress || body.site_address || "").trim().slice(0, 300);
    const taxId = String(body.taxId || body.tax_id || "").trim().slice(0, 64);
    const systemType = String(body.systemType || body.system_type || "ivms").trim().slice(0, 48);
    const notes = String(body.notes || "").trim().slice(0, 500);
    const rawUid = normalizeUid(body.deviceUid || body.device_uid);
    const rawHw = String(body.hardwareId || body.hardware_id || "").trim();

    if (!fullName) return { status: 400, error: "Customer full name is required." };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return { status: 400, error: "Valid email address is required." };
    if (!phone || phone.length < 6) return { status: 400, error: "Valid mobile / WhatsApp phone number is required." };

    const bs = store.state.billing_settings || {};
    const minCh = Math.max(1, Number(bs.min_channels || 1));
    const maxCh = Math.max(minCh, Number(bs.max_channels || 256));
    const cameraCount = Number(body.cameraCount ?? body.camera_count ?? body.channels ?? bs.default_channels ?? 8);
    if (!Number.isFinite(cameraCount) || cameraCount < minCh || cameraCount > maxCh) {
      return { status: 400, error: `Camera / channel count must be between ${minCh} and ${maxCh}.` };
    }

    const lookup = rawUid || rawHw ? findDeviceForCheckout(rawUid, rawHw) : { dev: null };
    if (lookup.errorStatus) return { status: lookup.errorStatus, error: lookup.error };

    let dev = lookup.dev;
    if (!dev && rawUid && rawHw.length >= 16) {
      const regDev = deviceFleet.autoRegisterNvr({
        device_uid: rawUid,
        hardware_id: rawHw,
        site_name: companyName || rawUid,
      }, ip);
      if (regDev.status === 200) {
        dev = store.state.devices.find((d) => d.device_uid === regDev.data.device_uid) || null;
      }
    }

    const planId = String(body.planId || body.plan_id || "").trim();
    const planCode = String(body.planCode || body.plan_code || "").trim().toLowerCase();
    const plan = store.state.license_plans.find(
      (p) => p.active !== false && ((planId && p.id === planId) || (planCode && p.plan_code === planCode))
    ) || store.state.license_plans.find((p) => p.active !== false) || null;
    const quote = plan
      ? calculateChannelQuote({ plan, channelCount: Math.round(cameraCount), slabs: store.state.channel_slabs, settings: bs })
      : null;

    const reg = upsertRegistrationRecord({
      id: body.registrationId || body.registration_id || "",
      device: dev,
      deviceUid: rawUid,
      hardwareId: rawHw,
      fullName,
      companyName,
      email,
      phone,
      city,
      siteAddress,
      taxId,
      systemType,
      cameraCount: Math.round(cameraCount),
      plan,
      quote,
      status: "registered",
      notes,
    });

    let portalAccount = null;
    const portalPassword = String(body.portalPassword || body.password || "").trim();
    if (portalPassword && iam) {
      const accRes = iam.registerMobileAccount({
        email,
        name: fullName,
        fullName,
        password: portalPassword,
        orgName: companyName || `${fullName}'s Organization`,
      }, ip);
      if (accRes.status >= 400) {
        return { status: accRes.status, error: accRes.error };
      }
      const createdUser = accRes.data?.user || store.state.portal_users.find((u) => u.email === email);
      if (createdUser) {
        reg.org_id = createdUser.org_id;
        store.markDirty("customer_registrations");
        const verifyCode = String(body.verificationCode || body.verify_code || "").trim();
        let claimedDevice = false;
        if (rawUid && verifyCode && createdUser.status === "active") {
          const claimRes = deviceFleet.claimOrPairDeviceForUser(createdUser, {
            device_uid: rawUid,
            verify_code: verifyCode,
            site_name: companyName || rawUid,
          }, ip);
          if (claimRes.status === 200) {
            claimedDevice = true;
          }
        }
        portalAccount = {
          created: true,
          pendingVerification: Boolean(accRes.data?.pendingVerification),
          email,
          orgId: createdUser.org_id,
          claimedDevice,
        };
      }
    }

    appendAuditEntry(store, {
      orgId: reg.org_id,
      actorEmail: email,
      actorIp: ip,
      action: "customer_registration",
      targetRef: reg.device_uid || reg.email,
      outcome: "success",
      details: { cameraCount: reg.camera_count, systemType, companyName, planCode: reg.plan_code, portalAccountCreated: Boolean(portalAccount) },
    });

    return { status: 201, data: { ok: true, registration: reg, quote, ...(portalAccount ? { portalAccount } : {}) } };
  }

  function expectedSandboxToken(order) {
    return store.vault.signStreamTicketPayload(`sbx:${order.id}:${order.device_uid}:${order.amount_minor}`);
  }

  async function createCheckoutOrder(body, { originUrl = "", ip = "" } = {}) {
    const bs = store.state.billing_settings || {};
    if (bs.allow_self_service_checkout === false) {
      return { status: 403, error: "Self-service checkout is currently disabled by administrator." };
    }
    const planId = String(body.planId || body.plan_id || "").trim();
    const planCode = String(body.planCode || body.plan_code || "").trim().toLowerCase();
    const plan = store.state.license_plans.find(
      (p) => p.active !== false && ((planId && p.id === planId) || (planCode && p.plan_code === planCode))
    );
    if (!plan) return { status: 404, error: "Selected license plan is unavailable." };

    const rawUid = normalizeUid(body.deviceUid || body.device_uid);
    const rawHw = String(body.hardwareId || body.hardware_id || "").trim();
    if (!/^[A-Z0-9][A-Z0-9-]{3,40}$/.test(rawUid)) {
      return { status: 400, error: "Valid NVR Device UID is required." };
    }

    const customerName = String(body.customerName || body.customer_name || body.fullName || body.full_name || "").trim().slice(0, 160);
    const customerEmail = String(body.customerEmail || body.customer_email || body.email || "").trim().toLowerCase().slice(0, 190);
    const customerPhone = String(body.customerPhone || body.customer_phone || body.phone || "").trim().slice(0, 32);
    const companyName = String(body.companyName || body.company_name || "").trim().slice(0, 160);
    const city = String(body.city || "").trim().slice(0, 120);
    const siteAddress = String(body.siteAddress || body.site_address || "").trim().slice(0, 300);
    const taxId = String(body.taxId || body.tax_id || "").trim().slice(0, 64);
    const systemType = String(body.systemType || body.system_type || "ivms").trim().slice(0, 48);
    const siteName = String(body.siteName || body.site_name || "").trim().slice(0, 120);
    if (!customerName) return { status: 400, error: "Customer name is required." };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customerEmail)) {
      return { status: 400, error: "Valid email address is required for receipt and activation." };
    }

    const minCh = Math.max(1, Number(bs.min_channels || 1));
    const maxCh = Math.max(minCh, Number(bs.max_channels || 256));
    const reqChRaw = Number(body.channelCount ?? body.channel_count ?? body.cameraCount ?? body.camera_count ?? body.channels ?? plan.vms_channels ?? bs.default_channels ?? 8);
    if (!Number.isFinite(reqChRaw) || reqChRaw < minCh || reqChRaw > maxCh) {
      return { status: 400, error: `Channel count must be between ${minCh} and ${maxCh}.` };
    }

    const lookup = findDeviceForCheckout(rawUid, rawHw);
    if (lookup.errorStatus) return { status: lookup.errorStatus, error: lookup.error };

    let dev = lookup.dev;
    if (!dev) {
      if (rawHw.length < 16) {
        return { status: 404, error: "Device is not registered on Vigil Portal yet. Click Pay Online from your NVR or provide Hardware ID." };
      }
      const reg = deviceFleet.autoRegisterNvr({
        device_uid: rawUid,
        hardware_id: rawHw,
        site_name: siteName || companyName || rawUid,
      }, ip);
      if (reg.status !== 200) return reg;
      dev = store.state.devices.find((d) => d.device_uid === reg.data.device_uid);
    } else if (!dev.hardware_id && rawHw.length >= 16) {
      dev.hardware_id = rawHw;
      store.markDirty("devices");
    }

    // Authoritative server-side channel slab price computation (supports upgrade delta + GST/tax)
    const existingLic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    const quote = calculateChannelQuote({
      plan,
      channelCount: Math.round(reqChRaw),
      slabs: store.state.channel_slabs,
      settings: bs,
      existingLicense: existingLic,
    });

    const regRecord = upsertRegistrationRecord({
      id: body.registrationId || body.registration_id || "",
      device: dev,
      deviceUid: dev.device_uid,
      hardwareId: dev.hardware_id || rawHw,
      fullName: customerName,
      companyName,
      email: customerEmail,
      phone: customerPhone,
      city,
      siteAddress,
      taxId,
      systemType,
      cameraCount: quote.effectiveChannels,
      plan,
      quote,
      status: "pending_payment",
    });

    const provider = VALID_GATEWAYS.has(bs.gateway_provider) ? bs.gateway_provider : "sandbox";
    const orderId = crypto.randomUUID();
    const orderNumber = `VGL-ORD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;
    const entitlements = {
      vms_channels: quote.effectiveChannels,
      acs_doors: Number(plan.acs_doors || 4),
      vdp_stations: Number(plan.vdp_stations || 2),
      attendance_terminals: Number(plan.attendance_terminals || 2),
    };
    const now = new Date().toISOString();
    const order = {
      id: orderId,
      order_number: orderNumber,
      org_id: dev.org_id,
      device_id: dev.id,
      device_uid: dev.device_uid,
      hardware_id: dev.hardware_id || rawHw || "",
      registration_id: regRecord.id,
      plan_id: plan.id,
      plan_code: plan.plan_code,
      plan_name: `${plan.name} (${quote.effectiveChannels} CH)`,
      duration_days: Number(plan.duration_days || 0),
      is_lifetime: Boolean(plan.is_lifetime),
      channel_count: quote.effectiveChannels,
      base_installation_minor: quote.baseInstallationMinor,
      channel_charge_minor: quote.channelChargeMinor,
      subtotal_minor: quote.subtotalMinor,
      tax_rate_pct: quote.taxRatePct,
      tax_label: quote.taxLabel,
      tax_minor: quote.taxMinor,
      slab_breakdown_json: quote.breakdown,
      entitlements_json: entitlements,
      currency: quote.currency,
      amount_minor: quote.totalMinor,
      gateway: provider,
      gateway_order_id: "",
      gateway_payment_id: "",
      gateway_session_id: "",
      customer_name: customerName,
      customer_email: customerEmail,
      customer_phone: customerPhone,
      company_name: companyName,
      tax_id: taxId,
      status: "created",
      license_expires_at: "",
      paid_at: null,
      created_at: now,
      updated_at: now,
    };

    if (provider === "razorpay") {
      if (!bs.razorpay_key_id || !bs.razorpay_key_secret_enc) {
        return { status: 503, error: "Razorpay gateway credentials are not configured yet." };
      }
      const keySecret = store.vault.decryptSecret(bs.razorpay_key_secret_enc);
      const authHdr = `Basic ${Buffer.from(`${bs.razorpay_key_id}:${keySecret}`).toString("base64")}`;
      const rzpRes = await fetchImpl("https://api.razorpay.com/v1/orders", {
        method: "POST",
        headers: {
          Authorization: authHdr,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          amount: order.amount_minor,
          currency: order.currency,
          receipt: order.order_number,
          notes: {
            order_id: order.id,
            device_uid: order.device_uid,
            plan_code: order.plan_code,
            channels: String(order.channel_count),
          },
        }),
      });
      const rzpData = await rzpRes.json().catch(() => ({}));
      if (!rzpRes.ok || !rzpData.id) {
        return { status: 502, error: rzpData.error?.description || "Failed to initialize Razorpay payment order." };
      }
      order.gateway_order_id = rzpData.id;
      regRecord.order_id = order.id;
      store.state.billing_orders.unshift(order);
      store.markDirty("billing_orders");
      store.markDirty("customer_registrations");
      return {
        status: 201,
        data: {
          ok: true,
          gateway: "razorpay",
          orderId: order.id,
          orderNumber: order.order_number,
          registrationId: regRecord.id,
          razorpayOrderId: rzpData.id,
          keyId: bs.razorpay_key_id,
          amountMinor: order.amount_minor,
          currency: order.currency,
          channelCount: order.channel_count,
          planName: order.plan_name,
          quote,
          companyName: store.state.company_profile?.name || "Vigil Portal",
          prefill: { name: customerName, email: customerEmail, contact: customerPhone },
        },
      };
    }

    if (provider === "stripe") {
      if (!bs.stripe_secret_key_enc) {
        return { status: 503, error: "Stripe gateway credentials are not configured yet." };
      }
      const stripeSecret = store.vault.decryptSecret(bs.stripe_secret_key_enc);
      const safeOrigin = /^https?:\/\//i.test(originUrl) ? originUrl.replace(/\/+$/, "") : "https://vigil.absnet.in";
      const successUrl = `${safeOrigin}/activate?device_uid=${encodeURIComponent(order.device_uid)}&order_id=${encodeURIComponent(order.id)}&session_id={CHECKOUT_SESSION_ID}`;
      const cancelUrl = `${safeOrigin}/activate?device_uid=${encodeURIComponent(order.device_uid)}&canceled=1`;
      const form = new URLSearchParams({
        mode: "payment",
        success_url: successUrl,
        cancel_url: cancelUrl,
        customer_email: customerEmail,
        "line_items[0][price_data][currency]": order.currency.toLowerCase(),
        "line_items[0][price_data][product_data][name]": `${order.plan_name} (${order.device_uid})`,
        "line_items[0][price_data][unit_amount]": String(order.amount_minor),
        "line_items[0][quantity]": "1",
        "metadata[order_id]": order.id,
        "metadata[device_uid]": order.device_uid,
        "metadata[plan_code]": order.plan_code,
        "metadata[channels]": String(order.channel_count),
      });
      const stRes = await fetchImpl("https://api.stripe.com/v1/checkout/sessions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${stripeSecret}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: form.toString(),
      });
      const stData = await stRes.json().catch(() => ({}));
      if (!stRes.ok || !stData.id || !stData.url) {
        return { status: 502, error: stData.error?.message || "Failed to initialize Stripe checkout session." };
      }
      order.gateway_session_id = stData.id;
      regRecord.order_id = order.id;
      store.state.billing_orders.unshift(order);
      store.markDirty("billing_orders");
      store.markDirty("customer_registrations");
      return {
        status: 201,
        data: {
          ok: true,
          gateway: "stripe",
          orderId: order.id,
          orderNumber: order.order_number,
          registrationId: regRecord.id,
          sessionId: stData.id,
          checkoutUrl: stData.url,
          channelCount: order.channel_count,
          quote,
        },
      };
    }

    // Sandbox / Demo Instant Checkout Mode
    order.gateway_order_id = `sbx_${crypto.randomBytes(6).toString("hex")}`;
    regRecord.order_id = order.id;
    store.state.billing_orders.unshift(order);
    store.markDirty("billing_orders");
    store.markDirty("customer_registrations");
    return {
      status: 201,
      data: {
        ok: true,
        gateway: "sandbox",
        orderId: order.id,
        orderNumber: order.order_number,
        registrationId: regRecord.id,
        amountMinor: order.amount_minor,
        currency: order.currency,
        channelCount: order.channel_count,
        planName: order.plan_name,
        quote,
        sandboxToken: expectedSandboxToken(order),
      },
    };
  }

  function completePaidOrder(order, ip = "") {
    if (order.status === "paid") {
      const existingDev = store.state.devices.find((d) => d.id === order.device_id || d.device_uid === order.device_uid);
      const existingLic = existingDev
        ? store.state.licenses.find((l) => l.device_id === existingDev.id && l.license_mode === "online_jwt")
        : null;
      return {
        ok: true,
        alreadyPaid: true,
        order,
        license: existingLic,
      };
    }

    const dev = store.state.devices.find((d) => (order.device_id && d.id === order.device_id) || d.device_uid === order.device_uid);
    if (!dev) {
      throw new Error("Target NVR device record not found.");
    }
    if (order.hardware_id && order.hardware_id.length >= 16 && (!dev.hardware_id || dev.telemetry_json?.deployment_mode !== "non_commercial_hardware")) {
      dev.hardware_id = order.hardware_id;
    }
    const existingLic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") || null;
    const preservedMode = existingLic?.deployment_mode || dev.telemetry_json?.deployment_mode || "commercial_vms";
    const preservedBinding = existingLic?.hardware_binding || (preservedMode === "non_commercial_hardware" ? "hardware_locked" : "portable");
    const preservedNonComm = preservedMode === "non_commercial_hardware";
    dev.telemetry_json = {
      ...(dev.telemetry_json || {}),
      deployment_mode: preservedMode,
      non_commercial: preservedNonComm,
      last_paid_order_id: order.id,
      billing_customer_email: order.customer_email,
      paid_channels: Number(order.channel_count || order.entitlements_json?.vms_channels || 32),
      ...(order.company_name && (!dev.telemetry_json?.site_name || /^(WeiLink|ABSNet|Vigil) NVR/i.test(dev.telemetry_json.site_name))
        ? { site_name: order.company_name.slice(0, 120) }
        : {}),
    };
    store.markDirty("devices");

    const bs = store.state.billing_settings || {};
    const { license, license_jwt } = licensing.grantLicenseFromPaidOrder({
      device: dev,
      planCode: order.plan_code,
      durationDays: order.duration_days,
      isLifetime: order.is_lifetime,
      deploymentMode: preservedMode,
      hardwareBinding: preservedBinding,
      entitlements: order.entitlements_json,
      extendFromExisting: bs.auto_extend_from_current_expiry !== false,
      orderNumber: order.order_number,
      customerEmail: order.customer_email,
      ip,
    });

    const now = new Date().toISOString();
    order.status = "paid";
    order.paid_at = now;
    order.updated_at = now;
    order.license_expires_at = license.expires_at ? String(license.expires_at).replace("T", " ").slice(0, 19) : "";
    store.markDirty("billing_orders");

    if (order.registration_id) {
      const reg = store.state.customer_registrations.find((r) => r.id === order.registration_id);
      if (reg) {
        reg.status = "paid";
        reg.order_id = order.id;
        reg.updated_at = now;
        store.markDirty("customer_registrations");
      }
    }

    onDeviceEvent?.(dev.device_uid, {
      type: "sync_license",
      device_uid: dev.device_uid,
      plan_type: license.plan_code,
      channel_limit: Number(license.entitlements_json?.vms_channels || order.channel_count || 32),
      license_status: "active",
      license_expires_at: order.license_expires_at,
      license_jwt,
    });

    if (mailer && order.customer_email) {
      Promise.resolve(mailer.sendOrderInvoiceEmail(order)).catch(() => {});
    }

    return { ok: true, alreadyPaid: false, order, license, license_jwt };
  }

  async function verifyCheckoutPayment(body, ip = "") {
    const orderId = String(body.orderId || body.order_id || "").trim();
    const rzpOrderId = String(body.razorpay_order_id || body.razorpayOrderId || "").trim();
    const stripeSessionId = String(body.session_id || body.sessionId || "").trim();

    const order = store.state.billing_orders.find(
      (o) =>
        (orderId && o.id === orderId) ||
        (rzpOrderId && o.gateway_order_id === rzpOrderId) ||
        (stripeSessionId && o.gateway_session_id === stripeSessionId)
    );
    if (!order) return { status: 404, error: "Checkout order not found." };
    if (order.status === "paid") {
      const done = completePaidOrder(order, ip);
      return {
        status: 200,
        data: {
          ok: true,
          paid: true,
          alreadyPaid: true,
          order: done.order,
          deviceUid: order.device_uid,
          planCode: order.plan_code,
          channelCount: order.channel_count,
          licenseExpiresAt: done.order.license_expires_at,
        },
      };
    }

    const bs = store.state.billing_settings || {};
    if (order.gateway === "razorpay") {
      const paymentId = String(body.razorpay_payment_id || "").trim();
      const signature = String(body.razorpay_signature || "").trim();
      if (!rzpOrderId || !paymentId || !signature || rzpOrderId !== order.gateway_order_id) {
        return { status: 400, error: "Invalid Razorpay payment verification payload." };
      }
      const keySecret = store.vault.decryptSecret(bs.razorpay_key_secret_enc);
      const expected = crypto.createHmac("sha256", keySecret).update(`${rzpOrderId}|${paymentId}`).digest("hex");
      if (!timingSafeEqualStr(expected, signature)) {
        return { status: 403, error: "Razorpay signature verification failed." };
      }
      order.gateway_payment_id = paymentId;
    } else if (order.gateway === "stripe") {
      const sessId = stripeSessionId || order.gateway_session_id;
      if (!sessId || sessId !== order.gateway_session_id) {
        return { status: 400, error: "Invalid Stripe session identifier." };
      }
      const stripeSecret = store.vault.decryptSecret(bs.stripe_secret_key_enc);
      const stRes = await fetchImpl(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessId)}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${stripeSecret}` },
      });
      const stSess = await stRes.json().catch(() => ({}));
      if (!stRes.ok || stSess.payment_status !== "paid" || stSess.metadata?.order_id !== order.id || Number(stSess.amount_total) !== Number(order.amount_minor)) {
        return { status: 402, error: "Stripe checkout session has not been paid yet." };
      }
      order.gateway_payment_id = String(stSess.payment_intent || stSess.id || "");
    } else {
      if (bs.gateway_provider !== "sandbox") {
        return { status: 403, error: "Sandbox payment verification is disabled when a live gateway is active." };
      }
      const tok = String(body.sandboxToken || body.sandbox_token || "").trim();
      if (!timingSafeEqualStr(tok, expectedSandboxToken(order))) {
        return { status: 403, error: "Invalid sandbox checkout confirmation token." };
      }
      order.gateway_payment_id = `sbx_pay_${crypto.randomBytes(5).toString("hex")}`;
    }

    const done = completePaidOrder(order, ip);
    return {
      status: 200,
      data: {
        ok: true,
        paid: true,
        order: done.order,
        deviceUid: order.device_uid,
        planCode: order.plan_code,
        channelCount: order.channel_count,
        licenseExpiresAt: done.order.license_expires_at,
      },
    };
  }

  function handleRazorpayWebhook(rawBody, sigHeader, ip = "") {
    const bs = store.state.billing_settings || {};
    const webhookSecret = bs.razorpay_webhook_secret_enc
      ? store.vault.decryptSecret(bs.razorpay_webhook_secret_enc)
      : (bs.razorpay_key_secret_enc ? store.vault.decryptSecret(bs.razorpay_key_secret_enc) : "");
    if (!webhookSecret) return { status: 503, error: "Razorpay webhook secret not configured." };
    const expected = crypto.createHmac("sha256", webhookSecret).update(rawBody).digest("hex");
    if (!timingSafeEqualStr(expected, String(sigHeader || "").trim())) {
      return { status: 401, error: "Invalid Razorpay webhook signature." };
    }
    const ev = JSON.parse(rawBody || "{}");
    const eventName = String(ev.event || "");
    if (eventName === "refund.processed" || eventName === "payment.refunded") {
      const refPayId = ev.payload?.refund?.entity?.payment_id || ev.payload?.payment?.entity?.id || "";
      const ord = store.state.billing_orders.find((o) => refPayId && o.gateway_payment_id === refPayId);
      if (ord) return handleRefundOrder(ord, `razorpay:${eventName}`, ip);
      return { status: 200, data: { ok: true, ignored: true } };
    }
    if (!["payment.captured", "order.paid"].includes(eventName)) {
      return { status: 200, data: { ok: true, ignored: true } };
    }
    const payEntity = ev.payload?.payment?.entity || {};
    const ordEntity = ev.payload?.order?.entity || {};
    const rzpOrderId = payEntity.order_id || ordEntity.id || "";
    const order = store.state.billing_orders.find((o) => o.gateway_order_id === rzpOrderId);
    if (!order) return { status: 404, error: "Matching billing order not found." };
    if (payEntity.id) order.gateway_payment_id = String(payEntity.id);
    const done = completePaidOrder(order, ip);
    return { status: 200, data: { ok: true, paid: true, orderId: done.order.id } };
  }

  function handleStripeWebhook(rawBody, sigHeader, ip = "") {
    const bs = store.state.billing_settings || {};
    const webhookSecret = bs.stripe_webhook_secret_enc ? store.vault.decryptSecret(bs.stripe_webhook_secret_enc) : "";
    if (!webhookSecret) return { status: 503, error: "Stripe webhook secret not configured." };
    const parts = Object.fromEntries(
      String(sigHeader || "")
        .split(",")
        .map((kv) => kv.split("=").map((x) => x.trim()))
        .filter(([k, v]) => k && v)
    );
    const tNum = Number(parts.t || 0);
    if (!tNum || Math.abs(Math.floor(Date.now() / 1000) - tNum) > 300) {
      return { status: 401, error: "Stripe webhook timestamp out of tolerance." };
    }
    const expected = crypto.createHmac("sha256", webhookSecret).update(`${parts.t}.${rawBody}`).digest("hex");
    if (!timingSafeEqualStr(expected, parts.v1 || "")) {
      return { status: 401, error: "Invalid Stripe webhook signature." };
    }
    const ev = JSON.parse(rawBody || "{}");
    if (ev.type === "charge.refunded" || ev.type === "charge.dispute.created") {
      const pi = String(ev.data?.object?.payment_intent || ev.data?.object?.id || "");
      const ord = store.state.billing_orders.find((o) => pi && o.gateway_payment_id === pi);
      if (ord) return handleRefundOrder(ord, `stripe:${ev.type}`, ip);
      return { status: 200, data: { ok: true, ignored: true } };
    }
    if (ev.type !== "checkout.session.completed") {
      return { status: 200, data: { ok: true, ignored: true } };
    }
    const sess = ev.data?.object || {};
    if (sess.payment_status !== "paid") {
      return { status: 200, data: { ok: true, unpaid: true } };
    }
    const order = store.state.billing_orders.find(
      (o) => (sess.metadata?.order_id && o.id === sess.metadata.order_id) || o.gateway_session_id === sess.id
    );
    if (!order) return { status: 404, error: "Matching billing order not found." };
    order.gateway_payment_id = String(sess.payment_intent || sess.id || "");
    const done = completePaidOrder(order, ip);
    return { status: 200, data: { ok: true, paid: true, orderId: done.order.id } };
  }

  function handleRefundOrder(order, reason, ip = "") {
    const now = new Date().toISOString();
    order.status = "refunded";
    order.updated_at = now;
    store.markDirty("billing_orders");
    const dev = store.state.devices.find((d) => (order.device_id && d.id === order.device_id) || d.device_uid === order.device_uid);
    const lic = dev ? store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt") : null;
    if (lic && lic.plan_code !== "lifetime") {
      lic.status = "suspended";
      lic.updated_at = now;
      store.markDirty("licenses");
      onDeviceEvent?.(dev.device_uid, { type: "sync_license", device_uid: dev.device_uid, license_status: "suspended" });
    }
    appendAuditEntry(store, { orgId: order.org_id, actorEmail: "payment-webhook", actorIp: ip, action: "billing_order_refunded", targetRef: order.order_number, outcome: "success", details: { reason, licenseSuspended: Boolean(lic && lic.plan_code !== "lifetime") } });
    return { status: 200, data: { ok: true, refunded: true, orderId: order.id, licenseSuspended: Boolean(lic && lic.plan_code !== "lifetime") } };
  }

  function getPublicOrderStatus(orderId) {
    const order = store.state.billing_orders.find((o) => o.id === String(orderId || "").trim());
    if (!order) return { status: 404, error: "Order not found." };
    return {
      status: 200,
      data: {
        ok: true,
        order: {
          id: order.id,
          order_number: order.order_number,
          device_uid: order.device_uid,
          plan_code: order.plan_code,
          plan_name: order.plan_name,
          channel_count: order.channel_count,
          currency: order.currency,
          amount_minor: order.amount_minor,
          status: order.status,
          license_expires_at: order.license_expires_at,
          paid_at: order.paid_at,
        },
      },
    };
  }

  return {
    getPublicAuthOptions,
    getAdminConfig,
    updateAdminConfig,
    listChannelSlabs,
    upsertChannelSlab,
    deleteChannelSlab,
    listAllPlans,
    upsertPlan,
    deletePlan,
    listOrders,
    listCustomerRegistrations,
    sendRegistrationPaymentLink,
    getPublicBootstrap,
    getPublicQuote,
    registerCustomer,
    createCheckoutOrder,
    verifyCheckoutPayment,
    handleRazorpayWebhook,
    handleStripeWebhook,
    getPublicOrderStatus,
  };
}
