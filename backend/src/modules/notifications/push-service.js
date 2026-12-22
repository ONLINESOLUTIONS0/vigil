import crypto from "node:crypto";
import { isShareActiveNow, isShareScheduleOpen } from "../devices/device-fleet-service.js";

function isSafeWebhookUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") return false;
    const h = u.hostname.toLowerCase();
    if (h === "localhost" || h === "127.0.0.1" || h === "::1" || h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.")) {
      return process.env.VIGIL_ALLOW_LOCAL_WEBHOOK === "1";
    }
    return true;
  } catch {
    return false;
  }
}

export function createPushService({ store, fetchImpl = globalThis.fetch, fcmSender = null }) {
  function getTokens() {
    if (!Array.isArray(store.state.push_tokens)) store.state.push_tokens = [];
    return store.state.push_tokens;
  }

  function registerToken(actor, { token = "", platform = "android", deviceLabel = "", prefs = null } = {}) {
    const cleanTok = String(token || "").trim();
    if (cleanTok.length < 16 || cleanTok.length > 512) {
      return { status: 400, error: "Valid push token (16-512 chars) is required." };
    }
    const cleanPlat = ["android", "ios", "web"].includes(String(platform).toLowerCase()) ? String(platform).toLowerCase() : "android";
    const list = getTokens();
    const nowIso = new Date().toISOString();
    let rec = list.find((t) => t.token === cleanTok);
    const defaultPrefs = { motion: true, face_match: true, anpr_alert: true, door_forced: true, vdp_ring: true, offline: true, recovery: true, quiet_schedule: null };
    if (!rec) {
      rec = {
        id: crypto.randomUUID(),
        user_id: actor.id,
        org_id: actor.org_id,
        platform: cleanPlat,
        token: cleanTok,
        device_label: String(deviceLabel || "").trim().slice(0, 80),
        prefs_json: prefs && typeof prefs === "object" ? { ...defaultPrefs, ...prefs } : defaultPrefs,
        last_seen_at: nowIso,
        revoked_at: null,
        created_at: nowIso,
      };
      list.push(rec);
    } else {
      rec.user_id = actor.id;
      rec.org_id = actor.org_id;
      rec.platform = cleanPlat;
      rec.device_label = String(deviceLabel || rec.device_label || "").trim().slice(0, 80);
      if (prefs && typeof prefs === "object") rec.prefs_json = { ...defaultPrefs, ...(rec.prefs_json || {}), ...prefs };
      rec.last_seen_at = nowIso;
      rec.revoked_at = null;
    }
    store.markDirty("push_tokens");
    return { status: 200, data: { ok: true, tokenRecord: rec } };
  }

  function revokeToken(actor, token = "") {
    const cleanTok = String(token || "").trim();
    const rec = getTokens().find((t) => t.token === cleanTok && t.user_id === actor.id);
    if (!rec) return { status: 404, error: "Push token not found." };
    rec.revoked_at = new Date().toISOString();
    store.markDirty("push_tokens");
    return { status: 200, data: { ok: true } };
  }

  function updatePrefs(actor, { token = "", prefs = {} } = {}) {
    const list = getTokens().filter((t) => t.user_id === actor.id && !t.revoked_at && (!token || t.token === String(token).trim()));
    if (!list.length) return { status: 404, error: "No active push token found." };
    for (const rec of list) {
      rec.prefs_json = { ...(rec.prefs_json || {}), ...(prefs && typeof prefs === "object" ? prefs : {}) };
    }
    store.markDirty("push_tokens");
    return { status: 200, data: { ok: true, updated: list.length } };
  }

  function resolveRecipientsForDevice(dev, eventType = "motion", nowMs = Date.now()) {
    const userIds = new Set();
    for (const u of store.state.portal_users || []) {
      if (u.status === "active" && u.org_id === dev.org_id) userIds.add(u.id);
    }
    for (const s of store.state.resource_shares || []) {
      if (s.device_id === dev.id && isShareActiveNow(s, nowMs) && (s.can_receive_alerts || eventType === "vdp_ring")) {
        userIds.add(s.grantee_user_id);
      }
    }
    return getTokens().filter((t) => {
      if (t.revoked_at || !userIds.has(t.user_id)) return false;
      const p = t.prefs_json || {};
      if (eventType && p[eventType] === false) return false;
      if (p.quiet_schedule && isShareScheduleOpen(p.quiet_schedule, nowMs)) return false;
      return true;
    });
  }

  function normalizePhoneDigits(raw) {
    return String(raw || "").trim().replace(/[^\d+]/g, "");
  }

  function isSmsConfigured() {
    const bs = store.state.billing_settings || {};
    if (!bs.sms_enabled) return false;
    const provider = String(bs.sms_provider || "generic_http").trim().toLowerCase();
    if (provider === "log") return true;
    if (provider === "msg91") return Boolean(bs.sms_api_key_enc && (bs.sms_api_url || bs.sms_dlt_template_id));
    if (provider === "fast2sms") return Boolean(bs.sms_api_key_enc);
    return Boolean(bs.sms_api_url && isSafeWebhookUrl(bs.sms_api_url));
  }

  function isWhatsappConfigured() {
    const bs = store.state.billing_settings || {};
    if (!bs.whatsapp_enabled) return false;
    const provider = String(bs.whatsapp_provider || "meta_cloud").trim().toLowerCase();
    if (provider === "log") return true;
    if (provider === "meta_cloud") {
      return Boolean(bs.whatsapp_phone_id && bs.whatsapp_api_token_enc);
    }
    return Boolean(bs.whatsapp_api_url && isSafeWebhookUrl(bs.whatsapp_api_url));
  }

  function isTelegramConfigured() {
    const bs = store.state.billing_settings || {};
    if (bs.telegram_enabled === false) return false;
    return Boolean(String(bs.telegram_chat_id || "").trim() && bs.telegram_bot_token_enc);
  }

  function isTelegramOtpConfigured() {
    const bs = store.state.billing_settings || {};
    if (bs.telegram_enabled === false || bs.telegram_otp_enabled === false) return false;
    return Boolean(bs.telegram_bot_token_enc);
  }

  function isWebhookConfigured() {
    const bs = store.state.billing_settings || {};
    if (bs.webhook_enabled === false) return false;
    return Boolean(String(bs.webhook_url || "").trim() && isSafeWebhookUrl(bs.webhook_url));
  }

  function isFcmConfigured() {
    const bs = store.state.billing_settings || {};
    if (bs.fcm_enabled === false) return false;
    return Boolean(fcmSender || bs.fcm_server_key_enc || String(process.env.FCM_SERVER_KEY || "").trim());
  }

  function getEffectiveFcmKey() {
    const bs = store.state.billing_settings || {};
    if (bs.fcm_server_key_enc) return store.vault.decryptSecret(bs.fcm_server_key_enc);
    return String(process.env.FCM_SERVER_KEY || "").trim();
  }

  async function dispatchDeviceAlert(dev, { eventType = "motion", title = "Vigil Alert", body = "", data = {} } = {}) {
    if (!dev) return { sent: 0, skipped: true };
    const bs = store.state.billing_settings || {};
    if (bs.fcm_enabled === false) return { sent: 0, skipped: true, disabled: true };
    const targets = resolveRecipientsForDevice(dev, eventType);
    if (!targets.length) return { sent: 0, skipped: false };
    let sent = 0;
    const fcmServerKey = getEffectiveFcmKey();
    for (const t of targets) {
      try {
        if (fcmSender) {
          await fcmSender({ token: t.token, platform: t.platform, title, body, data: { ...data, device_uid: dev.device_uid, event_type: eventType } });
          sent += 1;
        } else if (fcmServerKey) {
          const r = await fetchImpl("https://fcm.googleapis.com/fcm/send", {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `key=${fcmServerKey}` },
            body: JSON.stringify({ to: t.token, notification: { title, body }, data: { ...data, device_uid: dev.device_uid, event_type: eventType } }),
            signal: AbortSignal.timeout(8000),
          });
          if (r.ok) sent += 1;
        }
      } catch {}
    }
    return { sent, targets: targets.length, configured: Boolean(fcmSender || fcmServerKey) };
  }

  async function dispatchSmsMessage({ to = "", text = "", otpCode = "", purpose = "alert" } = {}) {
    const bs = store.state.billing_settings || {};
    if (!bs.sms_enabled) return { sent: false, skipped: true, reason: "SMS channel is disabled in Notifications & Channels." };
    const target = normalizePhoneDigits(to || bs.sms_alert_to || "");
    if (!target || target.replace(/\D/g, "").length < 8) {
      return { sent: false, skipped: true, reason: "Valid mobile number is required for SMS." };
    }
    const provider = String(bs.sms_provider || "generic_http").trim().toLowerCase();
    const apiKey = bs.sms_api_key_enc ? store.vault.decryptSecret(bs.sms_api_key_enc) : "";
    const senderId = String(bs.sms_sender_id || "VIGILN").trim();
    const templateId = String(bs.sms_dlt_template_id || "").trim();
    const message = String(text || (otpCode ? `Your Vigil Portal OTP is ${otpCode}. Valid for 10 minutes.` : "")).slice(0, 600);
    if (provider === "log") {
      return { sent: true, mode: "log", to: target, status: 200 };
    }
    let url = String(bs.sms_api_url || "").trim();
    let headers = { "Content-Type": "application/json" };
    let payload = {};
    if (provider === "msg91") {
      url = url || "https://control.msg91.com/api/v5/flow/";
      if (apiKey) headers.authkey = apiKey;
      payload = {
        template_id: templateId,
        sender: senderId,
        short_url: "0",
        recipients: [{ mobiles: target.replace(/^\+/, ""), otp: otpCode || "", message, var1: otpCode || message }],
      };
    } else if (provider === "fast2sms") {
      url = url || "https://www.fast2sms.com/dev/bulkV2";
      if (apiKey) headers.authorization = apiKey;
      payload = otpCode
        ? { route: "otp", variables_values: String(otpCode), numbers: target.replace(/^\+?91/, "").replace(/\D/g, "") }
        : { route: "q", message, language: "english", numbers: target.replace(/^\+?91/, "").replace(/\D/g, "") };
    } else {
      if (apiKey) {
        headers.Authorization = `Bearer ${apiKey}`;
        headers["X-API-Key"] = apiKey;
      }
      payload = { to: target, phone: target, message, text: message, sender_id: senderId, template_id: templateId, otp: otpCode || undefined, purpose };
    }
    if (!url || !isSafeWebhookUrl(url)) {
      return { sent: false, skipped: true, reason: "SMS API endpoint URL is not configured or blocked by SSRF guard." };
    }
    try {
      const r = await fetchImpl(url, { method: "POST", headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(8000) });
      return { sent: Boolean(r?.ok), status: r?.status || 0, to: target };
    } catch (err) {
      return { sent: false, error: err.message, to: target };
    }
  }

  async function dispatchWhatsappMessage({ to = "", text = "", otpCode = "", purpose = "alert" } = {}) {
    const bs = store.state.billing_settings || {};
    if (!bs.whatsapp_enabled) return { sent: false, skipped: true, reason: "WhatsApp channel is disabled in Notifications & Channels." };
    const target = normalizePhoneDigits(to || bs.whatsapp_alert_to || "").replace(/^\+/, "");
    if (!target || target.replace(/\D/g, "").length < 8) {
      return { sent: false, skipped: true, reason: "Valid WhatsApp number (with country code) is required." };
    }
    const provider = String(bs.whatsapp_provider || "meta_cloud").trim().toLowerCase();
    const token = bs.whatsapp_api_token_enc ? store.vault.decryptSecret(bs.whatsapp_api_token_enc) : "";
    const phoneId = String(bs.whatsapp_phone_id || "").trim();
    const templateName = String(bs.whatsapp_template_name || "").trim();
    const message = String(text || (otpCode ? `Your Vigil Portal OTP is ${otpCode}. Valid for 10 minutes.` : "")).slice(0, 1500);
    if (provider === "log") {
      return { sent: true, mode: "log", to: target, status: 200 };
    }
    let url = String(bs.whatsapp_api_url || "").trim();
    const headers = { "Content-Type": "application/json" };
    let payload = {};
    if (provider === "meta_cloud") {
      if (!phoneId || !token) {
        return { sent: false, skipped: true, reason: "Meta WhatsApp Phone Number ID and Access Token are required." };
      }
      url = url || `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneId)}/messages`;
      headers.Authorization = `Bearer ${token}`;
      payload = templateName && otpCode
        ? {
            messaging_product: "whatsapp",
            to: target,
            type: "template",
            template: {
              name: templateName,
              language: { code: "en_US" },
              components: [{ type: "body", parameters: [{ type: "text", text: String(otpCode) }] }],
            },
          }
        : {
            messaging_product: "whatsapp",
            to: target,
            type: "text",
            text: { body: message },
          };
    } else {
      if (token) headers.Authorization = `Bearer ${token}`;
      payload = { to: target, phone: target, message, text: message, template: templateName || undefined, otp: otpCode || undefined, purpose };
    }
    if (!url || !isSafeWebhookUrl(url)) {
      return { sent: false, skipped: true, reason: "WhatsApp API endpoint URL is not configured or blocked by SSRF guard." };
    }
    try {
      const r = await fetchImpl(url, { method: "POST", headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(8000) });
      return { sent: Boolean(r?.ok), status: r?.status || 0, to: target };
    } catch (err) {
      return { sent: false, error: err.message, to: target };
    }
  }

  async function dispatchTelegramAlert(text, { chatIdOverride = "" } = {}) {
    const bs = store.state.billing_settings || {};
    if (bs.telegram_enabled === false) return { sent: false, skipped: true, reason: "Telegram channel is disabled in Notifications & Channels." };
    const chatId = String(chatIdOverride || bs.telegram_chat_id || "").trim();
    const botToken = bs.telegram_bot_token_enc ? store.vault.decryptSecret(bs.telegram_bot_token_enc) : "";
    if (!chatId || !botToken) return { sent: false, skipped: true, reason: "Telegram Bot Token and Chat ID are required." };
    try {
      const r = await fetchImpl(`https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text: String(text || "").slice(0, 3500) }),
        signal: AbortSignal.timeout(8000),
      });
      return { sent: Boolean(r?.ok), status: r?.status || 0, chatId };
    } catch (err) {
      return { sent: false, error: err.message };
    }
  }

  async function dispatchSignedWebhook(payload = {}) {
    const bs = store.state.billing_settings || {};
    if (bs.webhook_enabled === false) return { sent: false, skipped: true, reason: "Webhook channel is disabled in Notifications & Channels." };
    const url = String(bs.webhook_url || "").trim();
    if (!url || !isSafeWebhookUrl(url)) return { sent: false, skipped: true, reason: "Valid Webhook URL is required." };
    const secret = bs.webhook_secret_enc ? store.vault.decryptSecret(bs.webhook_secret_enc) : "";
    const raw = JSON.stringify({ ...payload, timestamp: new Date().toISOString() });
    const headers = { "Content-Type": "application/json", "User-Agent": "vigil-portal-webhook/1.0" };
    if (secret) {
      headers["X-Vigil-Signature"] = crypto.createHmac("sha256", secret).update(raw).digest("hex");
    }
    try {
      const r = await fetchImpl(url, { method: "POST", headers, body: raw, signal: AbortSignal.timeout(8000) });
      return { sent: Boolean(r?.ok), status: r?.status || 0 };
    } catch (err) {
      return { sent: false, error: err.message };
    }
  }

  async function sendOtp({ channel = "sms", recipient = "", otpCode = "", purpose = "reset" } = {}) {
    const label = purpose === "reset" ? "Password Reset" : "Verification";
    const msg = `Your Vigil Portal ${label} OTP is: ${otpCode}. This code expires in 10 minutes.`;
    if (channel === "sms") return dispatchSmsMessage({ to: recipient, text: msg, otpCode, purpose });
    if (channel === "whatsapp") return dispatchWhatsappMessage({ to: recipient, text: msg, otpCode, purpose });
    if (channel === "telegram") return dispatchTelegramAlert(`🔐 Vigil Portal ${label} OTP\nCode: ${otpCode}\nExpires in 10 minutes.`, { chatIdOverride: recipient });
    return { sent: false, skipped: true, reason: `Unsupported channel '${channel}'.` };
  }

  function getChannelStatuses() {
    return {
      smsConfigured: isSmsConfigured(),
      whatsappConfigured: isWhatsappConfigured(),
      telegramConfigured: isTelegramConfigured(),
      telegramOtpConfigured: isTelegramOtpConfigured(),
      webhookConfigured: isWebhookConfigured(),
      fcmConfigured: isFcmConfigured(),
    };
  }

  return {
    registerToken,
    revokeToken,
    updatePrefs,
    resolveRecipientsForDevice,
    dispatchDeviceAlert,
    dispatchSmsMessage,
    dispatchWhatsappMessage,
    dispatchTelegramAlert,
    dispatchSignedWebhook,
    sendOtp,
    isSmsConfigured,
    isWhatsappConfigured,
    isTelegramConfigured,
    isTelegramOtpConfigured,
    isWebhookConfigured,
    isFcmConfigured,
    getChannelStatuses,
  };
}
