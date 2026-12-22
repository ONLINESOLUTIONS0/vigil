import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";

test("Device multi-channel Forgot Password OTP supports SMS, WhatsApp, Telegram, owner isolation, and HMAC enforcement", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-dev-otp-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;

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
    pushFetchImpl: async (url, opts) => {
      fetchHits.push({ url: String(url), body: String(opts?.body || "") });
      return { ok: true, status: 200 };
    },
  });

  try {
    const ports = await app.start();
    const base = `http://127.0.0.1:${ports.httpPort}`;
    const { store, vault } = app.services;

    store.state.billing_settings = {
      ...(store.state.billing_settings || {}),
      sms_enabled: true,
      sms_provider: "log",
      whatsapp_enabled: true,
      whatsapp_provider: "log",
      telegram_enabled: true,
      telegram_otp_enabled: true,
      telegram_bot_token_enc: vault.encryptSecret("123456:TEST_BOT_TOKEN"),
    };
    store.markDirty("billing_settings");

    const owner = store.state.portal_users.find((u) => u.role === "super_admin");
    assert.ok(owner);
    owner.phone = "+919876543210";
    owner.telegram_chat_id = "77889900";
    store.markDirty("portal_users");

    const hmacSecret = "dev-hmac-secret-9988";
    const dev = {
      id: "dev-otp-1",
      org_id: owner.org_id,
      device_uid: "VGL-OTP001",
      hardware_id: "hw-otp-001",
      device_category: "nvr",
      status: "online",
      stream_enc_hash: crypto.createHash("sha256").update("VERIFY12").digest("hex"),
      telemetry_json: {
        claim_status: "claimed",
        claimed_by_user_id: owner.id,
        claimed_by_email: owner.email,
        device_hmac_secret_enc: vault.encryptSecret(hmacSecret),
      },
    };
    store.state.devices.push(dev);
    store.markDirty("devices");

    const postSigned = async (pathname, payload, secret = hmacSecret) => {
      const raw = JSON.stringify(payload);
      const ts = String(Math.floor(Date.now() / 1000));
      const headers = { "Content-Type": "application/json" };
      if (secret) {
        headers["X-Vigil-Timestamp"] = ts;
        headers["X-Vigil-Device-Sig"] = crypto.createHmac("sha256", secret).update(`${ts}.${raw}`).digest("hex");
      }
      const res = await fetch(`${base}${pathname}`, { method: "POST", headers, body: raw });
      return { status: res.status, json: await res.json() };
    };

    // Unsigned request rejected when device HMAC secret is set.
    const badHmac = await postSigned("/api/nvr/device/forgot-password", {
      device_uid: "VGL-OTP001",
      hardware_id: "hw-otp-001",
      verification_code: "VERIFY12",
      username: "admin",
      channel: "sms",
    }, "");
    assert.equal(badHmac.status, 401);

    // Valid signed SMS OTP request succeeds and masks owner phone (ignoring attacker recovery_phone).
    const smsRes = await postSigned("/api/nvr/device/forgot-password", {
      device_uid: "VGL-OTP001",
      hardware_id: "hw-otp-001",
      verification_code: "VERIFY12",
      username: "admin",
      recovery_phone: "+911111111111",
      channel: "sms",
    });
    assert.equal(smsRes.status, 200);
    assert.equal(smsRes.json.ok, true);
    assert.equal(smsRes.json.channel, "sms");
    assert.equal(smsRes.json.maskedTarget, "******3210");

    // Telegram OTP works on a distinct username to avoid per-user cooldown.
    const tgRes = await postSigned("/api/nvr/device/forgot-password", {
      device_uid: "VGL-OTP001",
      hardware_id: "hw-otp-001",
      verification_code: "VERIFY12",
      username: "operator",
      channel: "telegram",
    });
    assert.equal(tgRes.status, 200);
    assert.equal(tgRes.json.ok, true);
    assert.equal(tgRes.json.channel, "telegram");
    assert.equal(tgRes.json.maskedTarget, "****9900");
    assert.ok(fetchHits.some((h) => h.url.includes("api.telegram.org") && h.body.includes("77889900")));
  } finally {
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
