import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";

async function reqRaw(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    body: opts.body !== undefined ? (typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body)) : undefined,
  });
  const text = await res.text();
  let json = {};
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, text, json };
}

test("Phase 3 & 4: Push tokens + alert prefs + shared alerts, Telegram/Webhook + Back-Online recovery, CSV export neutralization, and HMAC device auth", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-p34-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevLocalWh = process.env.VIGIL_ALLOW_LOCAL_WEBHOOK;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  process.env.VIGIL_ALLOW_LOCAL_WEBHOOK = "1";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;

  const pushedMsgs = [];
  const externalHits = [];
  const app = await createVigilPortalApp({
    dataDir: dir,
    httpPort: 0,
    httpsPort: 0,
    host: "127.0.0.1",
    enableGateways: false,
    pushFcmSender: async (msg) => { pushedMsgs.push(msg); },
    pushFetchImpl: async (url, opts) => {
      externalHits.push({ url: String(url), headers: opts?.headers || {}, body: opts?.body || "" });
      return { ok: true, status: 200 };
    },
  });
  const ports = await app.start();
  const base = `http://127.0.0.1:${ports.httpPort}`;
  try {
    const H = (tok) => ({ Authorization: `Bearer ${tok}` });
    const initPw = fs.readFileSync(path.join(dir, ".initial-superadmin-password"), "utf8").trim();
    const login = await reqRaw(`${base}/api/v1/auth/login`, { method: "POST", body: { email: "admin@vigil-portal.local", password: initPw } });
    await reqRaw(`${base}/api/v1/auth/change-password`, { method: "POST", headers: H(login.json.accessToken), body: { currentPassword: initPw, newPassword: "SuperAdmin#2026!Phase34" } });
    const adminTok = (await reqRaw(`${base}/api/v1/auth/login`, { method: "POST", body: { email: "admin@vigil-portal.local", password: "SuperAdmin#2026!Phase34" } })).json.accessToken;

    // Configure Telegram + Signed Webhook
    await reqRaw(`${base}/api/v1/billing/config`, {
      method: "PUT", headers: H(adminTok),
      body: { telegramBotToken: "123:TGSECRET", telegramChatId: "999888", webhookUrl: "https://hooks.example.com/vigil", webhookSecret: "whsec_ops", enableRecoveryAlerts: true },
    });

    // Register owner + NVR with formula-injection site name for CSV export test
    const owner = (await reqRaw(`${base}/api/nvr/mobile/register`, { method: "POST", body: { email: "o@p34.in", name: "O", password: "Owner#2026!Strong", orgName: "P34 Org" } })).json;
    const hwId = "abcdef0123456789abcdef0123456789";
    await reqRaw(`${base}/api/nvr/auto-register`, { method: "POST", body: { device_uid: "VGL-P34", hardware_id: hwId, verification_code: "P34CODE", site_name: "=SUM(A1:A2)" } });
    await reqRaw(`${base}/api/nvr/mobile/pair`, { method: "POST", headers: H(owner.token), body: { device_uid: "VGL-P34", verify_code: "P34CODE" } });

    // Register push token & test alert delivery + prefs suppression
    const pTok = "fcm_token_example_1234567890_abcdef";
    const regPush = await reqRaw(`${base}/api/nvr/mobile/push-token`, { method: "POST", headers: H(owner.token), body: { token: pTok, platform: "android", deviceLabel: "Pixel" } });
    assert.equal(regPush.status, 200);
    await reqRaw(`${base}/api/nvr/alerts/push`, { method: "POST", body: { device_uid: "VGL-P34", hardware_id: hwId, banner: { type: "ANPR Plate Match", camera: "Gate" } } });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(pushedMsgs.length, 1);
    assert.equal(pushedMsgs[0].data.event_type, "anpr_alert");

    // Disable anpr_alert -> suppressed!
    await reqRaw(`${base}/api/nvr/mobile/alert-prefs`, { method: "PUT", headers: H(owner.token), body: { token: pTok, prefs: { anpr_alert: false } } });
    await reqRaw(`${base}/api/nvr/alerts/push`, { method: "POST", body: { device_uid: "VGL-P34", hardware_id: hwId, banner: { type: "ANPR Plate Match", camera: "Gate" } } });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(pushedMsgs.length, 1);

    // Health offline -> Telegram + Signed Webhook; then online -> Back-Online Recovery alert!
    const dev = app.services.store.state.devices.find((d) => d.device_uid === "VGL-P34");
    dev.last_heartbeat_at = new Date(Date.now() - 30 * 60_000).toISOString();
    const offSweep = await app.services.monitor.runHealthAlertSweep();
    assert.equal(offSweep.sent, 1);
    assert.equal(dev.telemetry_json.offline_alert_sent, true);
    assert.ok(externalHits.some((h) => h.url.includes("api.telegram.org")));
    const whHit = externalHits.find((h) => h.url === "https://hooks.example.com/vigil");
    assert.ok(whHit);
    assert.equal(whHit.headers["X-Vigil-Signature"], crypto.createHmac("sha256", "whsec_ops").update(whHit.body).digest("hex"));

    dev.online = true;
    dev.last_heartbeat_at = new Date().toISOString();
    const recSweep = await app.services.monitor.runHealthAlertSweep();
    assert.equal(recSweep.sent, 1);
    assert.equal(dev.telemetry_json.offline_alert_sent, false);
    assert.ok(pushedMsgs.some((m) => m.data.event_type === "recovery"));

    // CSV export neutralizes formula injection
    const csvRes = await reqRaw(`${base}/api/v1/devices/export.csv`, { headers: H(adminTok) });
    assert.equal(csvRes.status, 200);
    assert.ok(csvRes.text.includes("'=SUM(A1:A2)"));

    // Dual-mode HMAC device auth blocks unsigned heartbeat once rotated secret is set
    const hmacSecret = "super_device_hmac_secret_xyz";
    dev.telemetry_json.device_hmac_secret_enc = app.services.vault.encryptSecret(hmacSecret);
    const unsigned = await reqRaw(`${base}/api/nvr/heartbeat`, { method: "POST", body: { device_uid: "VGL-P34", hardware_id: hwId } });
    assert.equal(unsigned.status, 401);
    const ts = String(Math.floor(Date.now() / 1000));
    const hbBody = JSON.stringify({ device_uid: "VGL-P34", hardware_id: hwId, online_cameras: 2, total_cameras: 2 });
    const sig = crypto.createHmac("sha256", hmacSecret).update(`${ts}.${hbBody}`).digest("hex");
    const signed = await reqRaw(`${base}/api/nvr/heartbeat`, {
      method: "POST",
      headers: { "X-Vigil-Timestamp": ts, "X-Vigil-Device-Sig": sig },
      body: hbBody,
    });
    assert.equal(signed.status, 200);
  } finally {
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevLocalWh === undefined) delete process.env.VIGIL_ALLOW_LOCAL_WEBHOOK; else process.env.VIGIL_ALLOW_LOCAL_WEBHOOK = prevLocalWh;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
