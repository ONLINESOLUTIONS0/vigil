import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";

function reqJson(urlStr, { method = "GET", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const payload = body === null ? null : Buffer.from(JSON.stringify(body), "utf8");
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method,
        headers: {
          ...headers,
          ...(payload ? { "Content-Type": "application/json", "Content-Length": payload.length } : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function cookiePair(setCookie, name = "vigil_access") {
  const arr = Array.isArray(setCookie) ? setCookie : [setCookie || ""];
  for (const raw of arr) {
    const first = String(raw).split(";")[0];
    if (first.startsWith(`${name}=`)) return first;
  }
  return "";
}

test("Device Settings sync, Licensing update, and Device OTP password-reset contract", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-setreset-"));
  const origBootstrap = process.env.VIGIL_AUTO_BOOTSTRAP;
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  const sentEmails = [];

  const app = await createVigilPortalApp({
    dataDir,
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
      return { ok: true, messageId: `<test-${sentEmails.length}@vigil.local>`, response: "250 OK" };
    },
  });

  try {
    const ports = await app.start();
    const base = `http://127.0.0.1:${ports.httpPort}`;

    // Verify updated inspector UI markup is served
    const uiRes = await reqJson(`${base}/`);
    assert.equal(uiRes.status, 200);
    assert.match(uiRes.text, /data-inspector-tab="settings"/);
    assert.match(uiRes.text, /data-inspector-tab="licensing"/);
    assert.match(uiRes.text, /id="rsMailHost"/);
    assert.match(uiRes.text, /id="inspLicSaveBtn"/);

    // Rotate initial super-admin password
    const initPw = fs.readFileSync(path.join(dataDir, ".initial-superadmin-password"), "utf8").trim();
    const initLogin = await reqJson(`${base}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: initPw },
    });
    assert.equal(initLogin.status, 200);
    const initCookie = cookiePair(initLogin.headers["set-cookie"]);
    const strongPw = "Vgl!SetReset#2026";
    const rot = await reqJson(`${base}/api/v1/auth/change-password`, {
      method: "POST",
      headers: { Cookie: initCookie, Origin: base },
      body: { currentPassword: initPw, newPassword: strongPw },
    });
    assert.equal(rot.status, 200);

    const login = await reqJson(`${base}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: strongPw },
    });
    assert.equal(login.status, 200);
    const authHdrs = { Cookie: cookiePair(login.headers["set-cookie"]), Origin: base };

    // Pair and activate NVR device
    const pair = await reqJson(`${base}/api/v1/devices/pairing-token`, {
      method: "POST",
      headers: authHdrs,
      body: { category: "nvr" },
    });
    assert.equal(pair.status, 201);
    const hwId = "0123456789abcdef0123456789abcdef";
    const verifyCode = "SEC9988Z";
    const act = await reqJson(`${base}/api/nvr/activate`, {
      method: "POST",
      body: {
        pairing_code: pair.json.pairingCode,
        claim_token: pair.json.claimToken,
        device_uid: "VGL-SET-01",
        hardware_id: hwId,
        verification_code: verifyCode,
        site_name: "Test NVR Site",
      },
    });
    assert.equal(act.status, 200);
    const devUid = act.json.device_uid;

    // 1. Heartbeat with settings containing secrets -> scrubbed in telemetry & GET /settings
    const hb1 = await reqJson(`${base}/api/nvr/heartbeat`, {
      method: "POST",
      body: {
        device_uid: devUid,
        hardware_id: hwId,
        online_cameras: 2,
        total_cameras: 2,
        settings: {
          system: { deviceName: "Site Alpha NVR", timezone: "(UTC+05:30) Chennai, Kolkata, Mumbai, New Delhi" },
          network: {
            httpsPort: 3443,
            email: {
              enabled: true,
              smtpServer: "smtp.example.com",
              smtpPort: 587,
              encryption: "TLS",
              sender: "noreply@example.com",
              password: "SuperSecretAppPassword",
              receiver1: "owner@example.com",
            },
            telegram: {
              enabled: true,
              botToken: "123456:SECRET_TG_TOKEN",
              chatIds: "-100112233",
            },
          },
          recording: { enabled: false, retentionDays: 15 },
        },
      },
    });
    assert.equal(hb1.status, 200);

    const getSet1 = await reqJson(`${base}/api/v1/devices/${devUid}/settings`, { headers: authHdrs });
    assert.equal(getSet1.status, 200);
    assert.equal(getSet1.json.settings.system.deviceName, "Site Alpha NVR");
    assert.equal(getSet1.json.settings.network.email.password, "********");
    assert.equal(getSet1.json.settings.network.telegram.botToken, "********");
    assert.equal(getSet1.json.pending_settings_update, false);
    assert.ok(getSet1.json.settings_updated_at);

    // 2. PUT /settings queues update_settings and delivers on next heartbeat
    const putSet = await reqJson(`${base}/api/v1/devices/${devUid}/settings`, {
      method: "PUT",
      headers: authHdrs,
      body: { settings: { recording: { enabled: true, retentionDays: 30 }, inboundDialIn: { matrixPort: 8151 } } },
    });
    assert.equal(putSet.status, 200);
    assert.equal(putSet.json.pending_settings_update, true);

    const getSetPending = await reqJson(`${base}/api/v1/devices/${devUid}/settings`, { headers: authHdrs });
    assert.equal(getSetPending.json.pending_settings_update, true);

    const hb2 = await reqJson(`${base}/api/nvr/heartbeat`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, online_cameras: 2, total_cameras: 2 },
    });
    assert.equal(hb2.status, 200);
    const updCmd = (hb2.json.commands || []).find((c) => c.command_type === "update_settings");
    assert.ok(updCmd, "update_settings command should be delivered on heartbeat");
    assert.equal(updCmd.payload.settings.recording.enabled, true);
    assert.equal(updCmd.payload.settings.recording.retentionDays, 30);

    // 3. reset_admin_password enforces >= 12 chars
    const badPwdCmd = await reqJson(`${base}/api/v1/devices/command`, {
      method: "POST",
      headers: authHdrs,
      body: { deviceUid: devUid, commandType: "reset_admin_password", payload: { username: "admin", newPassword: "short" } },
    });
    assert.equal(badPwdCmd.status, 400);

    const okPwdCmd = await reqJson(`${base}/api/v1/devices/command`, {
      method: "POST",
      headers: authHdrs,
      body: { deviceUid: devUid, commandType: "reset_admin_password", payload: { username: "admin", newPassword: "NewStrongAdmin#2026" } },
    });
    assert.equal(okPwdCmd.status, 201);

    // 4. Device OTP forgot-password / verify-reset-code contract
    // Auth checks
    const badHw = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: "wrong-hw", verification_code: verifyCode, username: "admin" },
    });
    assert.equal(badHw.status, 403);

    const badVc = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: "BADCODE1", username: "admin" },
    });
    assert.equal(badVc.status, 403);

    // 503 when SMTP is not configured
    const noSmtp = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "admin" },
    });
    assert.equal(noSmtp.status, 503);

    // Configure portal SMTP via billing_settings store
    app.services.store.state.billing_settings = {
      ...(app.services.store.state.billing_settings || {}),
      smtp_host: "smtp.gmail.com",
      smtp_port: 587,
      smtp_secure: "tls",
      smtp_user: "noreply@absnet.in",
      smtp_from_email: "noreply@absnet.in",
    };

    // Arbitrary external recovery_email must NOT hijack OTP delivery (goes to owner email!)
    const fp1 = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: {
        device_uid: devUid,
        hardware_id: hwId,
        verification_code: verifyCode,
        username: "admin",
        recovery_email: "attacker@evil.example",
      },
    });
    assert.equal(fp1.status, 200);
    assert.equal(fp1.json.ok, true);
    assert.equal(fp1.json.expiresInMin, 10);
    assert.equal(fp1.json.cooldownSec, 60);
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, "admin@vigil-portal.local");
    assert.equal(sentEmails[0].secure, "tls");

    const codeMatch = sentEmails[0].text.match(/(\d{6})/);
    assert.ok(codeMatch, "OTP email should contain 6-digit code");
    const otp1 = codeMatch[1];

    // Cooldown rejects immediate repeat request
    const fpCooldown = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "admin" },
    });
    assert.equal(fpCooldown.status, 429);

    // Invalid OTP rejected
    const vrBad = await reqJson(`${base}/api/nvr/device/verify-reset-code`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "admin", code: otp1 === "000000" ? "111111" : "000000" },
    });
    assert.equal(vrBad.status, 400);
    assert.equal(vrBad.json.verified, false);
    assert.equal(vrBad.json.reason, "invalid");

    // Valid OTP accepted & consumed once
    const vrOk = await reqJson(`${base}/api/nvr/device/verify-reset-code`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "admin", code: otp1 },
    });
    assert.equal(vrOk.status, 200);
    assert.equal(vrOk.json.ok, true);
    assert.equal(vrOk.json.verified, true);

    const vrReplay = await reqJson(`${base}/api/nvr/device/verify-reset-code`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "admin", code: otp1 },
    });
    assert.equal(vrReplay.status, 400);
    assert.equal(vrReplay.json.verified, false);

    // 5 wrong attempts locks & deletes challenge
    const fp2 = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "operator1" },
    });
    assert.equal(fp2.status, 200);
    let lastReason = "";
    for (let i = 0; i < 5; i++) {
      const r = await reqJson(`${base}/api/nvr/device/verify-reset-code`, {
        method: "POST",
        body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "operator1", code: "000001" },
      });
      assert.equal(r.status, 400);
      lastReason = r.json.reason;
    }
    assert.equal(lastReason, "locked");

    // Expired challenge rejected with reason=expired
    const fp3 = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "operator2" },
    });
    assert.equal(fp3.status, 200);
    const ch3 = app.services.store.state.otp_challenges.find(
      (c) => c.purpose === "nvr_device_reset" && c.username === "operator2"
    );
    assert.ok(ch3);
    ch3.expires_at = new Date(Date.now() - 1000).toISOString();
    const vrExp = await reqJson(`${base}/api/nvr/device/verify-reset-code`, {
      method: "POST",
      body: { device_uid: devUid, hardware_id: hwId, verification_code: verifyCode, username: "operator2", code: "123456" },
    });
    assert.equal(vrExp.status, 400);
    assert.equal(vrExp.json.reason, "expired");
  } finally {
    await app.stop?.();
    if (origBootstrap === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP;
    else process.env.VIGIL_AUTO_BOOTSTRAP = origBootstrap;
    try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch {}
  }
});
