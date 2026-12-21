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

  async function dispatchDeviceAlert(dev, { eventType = "motion", title = "Vigil Alert", body = "", data = {} } = {}) {
    if (!dev) return { sent: 0, skipped: true };
    const targets = resolveRecipientsForDevice(dev, eventType);
    if (!targets.length) return { sent: 0, skipped: false };
    let sent = 0;
    const fcmServerKey = String(process.env.FCM_SERVER_KEY || "").trim();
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

  async function dispatchTelegramAlert(text) {
    const bs = store.state.billing_settings || {};
    const chatId = String(bs.telegram_chat_id || "").trim();
    const botToken = bs.telegram_bot_token_enc ? store.vault.decryptSecret(bs.telegram_bot_token_enc) : "";
    if (!chatId || !botToken) return { sent: false, skipped: true };
    try {
      const r = await fetchImpl(`https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text: String(text || "").slice(0, 3500) }),
        signal: AbortSignal.timeout(8000),
      });
      return { sent: Boolean(r?.ok), status: r?.status || 0 };
    } catch (err) {
      return { sent: false, error: err.message };
    }
  }

  async function dispatchSignedWebhook(payload = {}) {
    const bs = store.state.billing_settings || {};
    const url = String(bs.webhook_url || "").trim();
    if (!url || !isSafeWebhookUrl(url)) return { sent: false, skipped: true };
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

  return {
    registerToken,
    revokeToken,
    updatePrefs,
    resolveRecipientsForDevice,
    dispatchDeviceAlert,
    dispatchTelegramAlert,
    dispatchSignedWebhook,
  };
}
