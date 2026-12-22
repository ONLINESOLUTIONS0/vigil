import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";

async function reqJson(url, { method = "GET", headers = {}, body = null } = {}) {
  const res = await fetch(url, {
    method,
    headers: {
      ...(body !== null ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, text, json };
}

test("Multi-channel notifications config, sorted sidebar UI, dynamic auth-options, multi-channel OTP reset, and live tests", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-notif-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;

  const sentEmails = [];
  const fetchHits = [];
  const app = await createVigilPortalApp({
    dataDir: dir,
    host: "127.0.0.1",
    httpPort: 0,
    httpsPort: 0,
    isupCmsPort: 0,
    isupAmsPort: 0,
    stunPort: 0,
    sipPort: 0,
    enableGateways: false,
    mailerTransportHook: async (msg) => {
      sentEmails.push(msg);
      return { ok: true, messageId: `<notif-${sentEmails.length}@vigil.local>` };
    },
    pushFetchImpl: async (url, opts) => {
      fetchHits.push({ url: String(url), headers: opts?.headers || {}, body: String(opts?.body || "") });
      return { ok: true, status: 200 };
    },
  });

  try {
    const ports = await app.start();
    const base = `http://127.0.0.1:${ports.httpPort}`;
    const H = (tok) => ({ Authorization: `Bearer ${tok}` });

    // 1. Verify sorted sidebar & dedicated Notifications section in HTML
    const uiRes = await reqJson(`${base}/`);
    assert.equal(uiRes.status, 200);
    assert.match(uiRes.text, /id="tab-notifications"/);
    assert.match(uiRes.text, /id="sidebarSearchInput"/);
    assert.match(uiRes.text, /data-tab="notifications" data-subtab="email"/);
    assert.match(uiRes.text, /data-tab="notifications" data-subtab="messaging"/);
    assert.match(uiRes.text, /data-tab="notifications" data-subtab="bots"/);
    assert.match(uiRes.text, /data-tab="notifications" data-subtab="alerts"/);
    assert.match(uiRes.text, /id="cfgSmsEnabled"/);
    assert.match(uiRes.text, /id="cfgWhatsappEnabled"/);
    assert.match(uiRes.text, /id="forgotChannelBar"/);
    assert.match(uiRes.text, /id="modalUserContacts"/);

    // 2. Initially zero OTP channels enabled on public & mobile endpoints
    const pubEmpty = await reqJson(`${base}/api/public/auth-options`);
    assert.equal(pubEmpty.status, 200);
    assert.equal(pubEmpty.json.anyEnabled, false);
    assert.deepEqual(pubEmpty.json.channels, []);

    const mobEmpty = await reqJson(`${base}/api/nvr/mobile/auth-options`);
    assert.equal(mobEmpty.status, 200);
    assert.equal(mobEmpty.json.anyEnabled, false);

    // Auth setup
    const initPw = fs.readFileSync(path.join(dir, ".initial-superadmin-password"), "utf8").trim();
    const login0 = await reqJson(`${base}/api/v1/auth/login`, { method: "POST", body: { email: "admin@vigil-portal.local", password: initPw } });
    await reqJson(`${base}/api/v1/auth/change-password`, {
      method: "POST",
      headers: H(login0.json.accessToken),
      body: { currentPassword: initPw, newPassword: "Admin!Notif#2026" },
    });
    const adminTok = (await reqJson(`${base}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: "Admin!Notif#2026" },
    })).json.accessToken;

    // 3. Configure Email, SMS, WhatsApp, Telegram, Webhook, FCM
    const saveCfg = await reqJson(`${base}/api/v1/notifications/config`, {
      method: "PUT",
      headers: H(adminTok),
      body: {
        emailEnabled: true,
        smtpHost: "smtp.example.org",
        smtpPort: 587,
        smtpSecure: "starttls",
        smtpUser: "mailer@example.org",
        smtpPass: "smtp-secret-123",
        smtpFromEmail: "noreply@example.org",
        smsEnabled: true,
        smsProvider: "generic_http",
        smsApiUrl: "https://sms.example.org/send",
        smsApiKey: "sms-key-xyz",
        smsSenderId: "VIGILN",
        smsAlertTo: "+919999000011",
        whatsappEnabled: true,
        whatsappProvider: "meta_cloud",
        whatsappPhoneId: "1234567890",
        whatsappApiToken: "wa-meta-token",
        whatsappAlertTo: "+919999000022",
        telegramEnabled: true,
        telegramOtpEnabled: true,
        telegramBotToken: "555:BOTSECRET",
        telegramBotUsername: "@VigilTestBot",
        telegramChatId: "-100999888",
        webhookEnabled: true,
        webhookUrl: "https://hooks.example.org/vigil",
        webhookSecret: "wh-hmac-secret",
        fcmEnabled: true,
        fcmServerKey: "fcm-srv-key",
      },
    });
    assert.equal(saveCfg.status, 200);
    assert.equal(saveCfg.json.config.smtpConfigured, true);
    assert.equal(saveCfg.json.config.smsConfigured, true);
    assert.equal(saveCfg.json.config.whatsappConfigured, true);
    assert.equal(saveCfg.json.config.telegramConfigured, true);
    assert.equal(saveCfg.json.config.telegramOtpConfigured, true);
    assert.equal(saveCfg.json.config.webhookConfigured, true);
    assert.equal(saveCfg.json.config.fcmConfigured, true);

    // Re-save blank secrets -> preserves saved encrypted secrets
    const resave = await reqJson(`${base}/api/v1/notifications/config`, {
      method: "PUT",
      headers: H(adminTok),
      body: { smtpPass: "", smsApiKey: "", whatsappApiToken: "", telegramBotToken: "", webhookSecret: "", fcmServerKey: "" },
    });
    assert.equal(resave.status, 200);
    assert.equal(resave.json.config.hasSmtpPass, true);
    assert.equal(resave.json.config.hasSmsApiKey, true);
    assert.equal(resave.json.config.hasWhatsappToken, true);
    assert.equal(resave.json.config.hasTelegramToken, true);
    assert.equal(resave.json.config.hasWebhookSecret, true);
    assert.equal(resave.json.config.hasFcmServerKey, true);

    // Saving billing-only fields does NOT wipe notification settings
    const billingOnly = await reqJson(`${base}/api/v1/billing/config`, {
      method: "PUT",
      headers: H(adminTok),
      body: { currency: "INR", taxRatePct: 18 },
    });
    assert.equal(billingOnly.status, 200);
    assert.equal(billingOnly.json.config.smsConfigured, true);
    assert.equal(billingOnly.json.config.whatsappConfigured, true);
    assert.equal(billingOnly.json.config.smtpConfigured, true);

    // 4. Dynamic public auth-options returns all 4 enabled channels
    const pubAll = await reqJson(`${base}/api/public/auth-options`);
    assert.equal(pubAll.status, 200);
    assert.equal(pubAll.json.anyEnabled, true);
    assert.deepEqual(pubAll.json.channels.map((c) => c.id), ["email", "sms", "whatsapp", "telegram"]);

    // 5. Non-admin blocked from notifications config/test
    const userCreate = await reqJson(`${base}/api/v1/users`, {
      method: "POST",
      headers: H(adminTok),
      body: {
        fullName: "Ravi Kumar",
        email: "ravi@example.org",
        password: "Ravi!Password#1",
        role: "viewer",
        phone: "+919876543210",
        telegramChatId: "777666555",
      },
    });
    assert.equal(userCreate.status, 201);
    const raviId = userCreate.json.user.id;
    assert.equal(userCreate.json.user.phone, "+919876543210");
    assert.equal(userCreate.json.user.telegram_chat_id, "777666555");

    const raviLogin = await reqJson(`${base}/api/v1/auth/login`, { method: "POST", body: { email: "ravi@example.org", password: "Ravi!Password#1" } });
    assert.equal(raviLogin.status, 200);
    const viewerCfg = await reqJson(`${base}/api/v1/notifications/config`, { headers: H(raviLogin.json.accessToken) });
    assert.equal(viewerCfg.status, 403);
    const viewerTest = await reqJson(`${base}/api/v1/notifications/test`, { method: "POST", headers: H(raviLogin.json.accessToken), body: { channel: "sms", to: "+919876543210" } });
    assert.equal(viewerTest.status, 403);

    // Admin updates user contacts via dedicated endpoint
    const updContacts = await reqJson(`${base}/api/v1/users/${raviId}/contacts`, {
      method: "PUT",
      headers: H(adminTok),
      body: { phone: "+919811223344", telegramChatId: "888777666" },
    });
    assert.equal(updContacts.status, 200);
    assert.equal(updContacts.json.user.phone, "+919811223344");
    assert.equal(updContacts.json.user.telegram_chat_id, "888777666");

    // 6. Test live multi-channel test endpoint for all 5 channels
    for (const [channel, to] of [["email", "ops@example.org"], ["sms", "+919811223344"], ["whatsapp", "+919811223344"], ["telegram", "888777666"], ["webhook", ""]]) {
      const tr = await reqJson(`${base}/api/v1/notifications/test`, {
        method: "POST",
        headers: H(adminTok),
        body: { channel, to },
      });
      assert.equal(tr.status, 200, `Expected 200 for test ${channel}, got ${tr.status}: ${tr.text}`);
      assert.equal(tr.json.ok, true);
    }
    assert.equal(sentEmails.length, 1);
    const whTest = fetchHits.find((h) => h.url === "https://hooks.example.org/vigil");
    assert.ok(whTest);
    assert.equal(whTest.headers["X-Vigil-Signature"], crypto.createHmac("sha256", "wh-hmac-secret").update(whTest.body).digest("hex"));

    // 7. Disabling SMS removes it from auth-options and blocks SMS OTP with 503
    await reqJson(`${base}/api/v1/notifications/config`, { method: "PUT", headers: H(adminTok), body: { smsEnabled: false } });
    const pubNoSms = await reqJson(`${base}/api/public/auth-options`);
    assert.deepEqual(pubNoSms.json.channels.map((c) => c.id), ["email", "whatsapp", "telegram"]);
    const smsBlocked = await reqJson(`${base}/api/v1/auth/forgot-password`, { method: "POST", body: { channel: "sms", identifier: "+919811223344" } });
    assert.equal(smsBlocked.status, 503);
    await reqJson(`${base}/api/v1/notifications/config`, { method: "PUT", headers: H(adminTok), body: { smsEnabled: true } });

    // 8. Multi-channel OTP reset tests (SMS, WhatsApp, Telegram, Email)
    // 8a. SMS OTP reset using phone
    fetchHits.length = 0;
    const smsReq = await reqJson(`${base}/api/nvr/mobile/forgot-password`, {
      method: "POST",
      body: { channel: "sms", identifier: "9811223344" },
    });
    assert.equal(smsReq.status, 200);
    await new Promise((r) => setTimeout(r, 30));
    const smsHit = fetchHits.find((h) => h.url === "https://sms.example.org/send");
    assert.ok(smsHit, "Expected SMS gateway hit");
    assert.equal(smsHit.headers.Authorization, "Bearer sms-key-xyz");
    const smsOtp = JSON.parse(smsHit.body).otp;
    assert.match(smsOtp, /^\d{6}$/);
    const smsReset = await reqJson(`${base}/api/nvr/mobile/reset-password`, {
      method: "POST",
      body: { channel: "sms", identifier: "9811223344", otp: smsOtp, new_password: "Ravi!SmsReset#2026" },
    });
    assert.equal(smsReset.status, 200);

    // 8b. WhatsApp OTP reset using Meta Cloud API
    fetchHits.length = 0;
    const waReq = await reqJson(`${base}/api/v1/auth/forgot-password`, {
      method: "POST",
      body: { channel: "whatsapp", identifier: "+919811223344" },
    });
    assert.equal(waReq.status, 200);
    await new Promise((r) => setTimeout(r, 30));
    const waHit = fetchHits.find((h) => h.url.includes("graph.facebook.com/v21.0/1234567890/messages"));
    assert.ok(waHit, "Expected Meta WhatsApp Cloud API hit");
    const waOtp = JSON.parse(waHit.body).text.body.match(/(\d{6})/)[1];
    const waReset = await reqJson(`${base}/api/v1/auth/reset-password`, {
      method: "POST",
      body: { channel: "whatsapp", identifier: "+919811223344", otp: waOtp, newPassword: "Ravi!WaReset#2026" },
    });
    assert.equal(waReset.status, 200);

    // 8c. Telegram OTP reset using Chat ID
    fetchHits.length = 0;
    const tgReq = await reqJson(`${base}/api/v1/auth/forgot-password`, {
      method: "POST",
      body: { channel: "telegram", identifier: "888777666" },
    });
    assert.equal(tgReq.status, 200);
    await new Promise((r) => setTimeout(r, 30));
    const tgHit = fetchHits.find((h) => h.url.includes("api.telegram.org/bot555%3ABOTSECRET/sendMessage"));
    assert.ok(tgHit, "Expected Telegram Bot sendMessage hit");
    const tgBody = JSON.parse(tgHit.body);
    assert.equal(tgBody.chat_id, "888777666");
    const tgOtp = tgBody.text.match(/(\d{6})/)[1];
    const tgReset = await reqJson(`${base}/api/v1/auth/reset-password`, {
      method: "POST",
      body: { channel: "telegram", identifier: "888777666", otp: tgOtp, newPassword: "Ravi!TgReset#2026" },
    });
    assert.equal(tgReset.status, 200);

    // 8d. Login with final reset password works
    const finalLogin = await reqJson(`${base}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "ravi@example.org", password: "Ravi!TgReset#2026" },
    });
    assert.equal(finalLogin.status, 200);

    // 9. Email disable suppresses mailer.isConfigured()
    await reqJson(`${base}/api/v1/notifications/config`, { method: "PUT", headers: H(adminTok), body: { emailEnabled: false } });
    const emailBlocked = await reqJson(`${base}/api/v1/auth/forgot-password`, { method: "POST", body: { channel: "email", email: "ravi@example.org" } });
    assert.equal(emailBlocked.status, 503);

    // 10. Health alert sweep delivers to SMS & WhatsApp ops alert numbers
    fetchHits.length = 0;
    const hwId = "abcdef1234567890abcdef1234567890";
    await reqJson(`${base}/api/nvr/auto-register`, { method: "POST", body: { device_uid: "VGL-NOTIF01", hardware_id: hwId, verification_code: "NCODE1", site_name: "Notif Site" } });
    const dev = app.services.store.state.devices.find((d) => d.device_uid === "VGL-NOTIF01");
    dev.last_heartbeat_at = new Date(Date.now() - 45 * 60_000).toISOString();
    const sweep = await app.services.monitor.runHealthAlertSweep();
    assert.equal(sweep.sent, 1);
    assert.ok(fetchHits.some((h) => h.url === "https://sms.example.org/send"));
    assert.ok(fetchHits.some((h) => h.url.includes("graph.facebook.com/v21.0/1234567890/messages")));
  } finally {
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
