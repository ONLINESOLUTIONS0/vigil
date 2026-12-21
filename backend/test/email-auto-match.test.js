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
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("Email-matched NVR appears in mobile pending_devices without leaking private fields, supports OTP reset, and binds on verify code", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-email-match-"));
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

    // Register customer mobile account, then enable mock SMTP for device OTP endpoint
    const custEmail = "owner@shop.in";
    const custPass = "Shop!Owner#2026";
    const regMob = await reqJson(`${base}/api/nvr/mobile/register`, {
      method: "POST",
      body: { email: custEmail, password: custPass, name: "Shop Owner", company_name: "Shop Co" },
    });
    assert.ok([200, 201].includes(regMob.status), `Expected 200/201, got ${regMob.status}: ${regMob.text}`);
    const mobToken = regMob.json.access_token || regMob.json.token;
    assert.ok(mobToken, `Expected token from mobile/register, got ${regMob.text}`);
    const mobAuth = { Authorization: `Bearer ${mobToken}` };

    app.services.store.state.billing_settings = {
      ...(app.services.store.state.billing_settings || {}),
      smtp_host: "smtp.example.local",
      smtp_port: 587,
      smtp_secure: "tls",
      smtp_user: "noreply@vigil.local",
      smtp_from_email: "noreply@vigil.local",
    };

    // NVR auto-registers with owner_email + owner_phone + registered_emails
    const hwId = "abcdef0123456789abcdef0123456789";
    const autoReg = await reqJson(`${base}/api/nvr/auto-register`, {
      method: "POST",
      body: {
        device_uid: "VGL-EMAIL01",
        hardware_id: hwId,
        verification_code: "VERIFY99",
        site_name: "Shop Gate NVR",
        lan_ip: "192.168.1.50",
        owner_email: "Owner@Shop.in",
        owner_phone: "+91 9876543210",
        registered_emails: ["Owner@Shop.in", "manager@shop.in"],
        cameras: [{ id: "cam-1", name: "Main Gate", online: true }],
      },
    });
    assert.equal(autoReg.status, 200);
    assert.equal(autoReg.json.claimed, false);

    // 1. Mobile /devices shows it in pending_devices (NOT silently in devices, NO private LAN IP / cameras leaked)
    const list1 = await reqJson(`${base}/api/nvr/mobile/devices`, { headers: mobAuth });
    assert.equal(list1.status, 200);
    assert.equal(list1.json.devices.length, 0);
    assert.equal(list1.json.pending_devices.length, 1);
    const pend = list1.json.pending_devices[0];
    assert.equal(pend.device_uid, "VGL-EMAIL01");
    assert.equal(pend.claim_status, "pending_email_match");
    assert.equal(pend.pending_bind, true);
    assert.equal(pend.requires_verification_code, true);
    assert.equal(pend.matched_by_email, true);
    assert.equal("lan_ip" in pend, false);
    assert.equal("cached_cameras" in pend, false);

    // 2. Unclaimed NVR device OTP password reset routes to reported nvr_owner_email
    const otpReq = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: { device_uid: "VGL-EMAIL01", hardware_id: hwId, verification_code: "VERIFY99", username: "admin" },
    });
    assert.equal(otpReq.status, 200, `Expected OTP 200, got ${otpReq.status}: ${otpReq.text}`);
    assert.ok(sentEmails.some((m) => String(m.to || "").toLowerCase().includes("owner@shop.in")));

    // 3. Wrong verify_code cannot claim
    const badPair = await reqJson(`${base}/api/nvr/mobile/pair`, {
      method: "POST",
      headers: mobAuth,
      body: { device_uid: "VGL-EMAIL01", verify_code: "WRONG123" },
    });
    assert.equal(badPair.status, 403);

    // 4. Valid verify_code binds permanently and moves from pending_devices -> devices
    const okPair = await reqJson(`${base}/api/nvr/mobile/pair`, {
      method: "POST",
      headers: mobAuth,
      body: { device_uid: "VGL-EMAIL01", verify_code: "VERIFY99" },
    });
    assert.equal(okPair.status, 200);
    assert.equal(okPair.json.claimed, true);

    const list2 = await reqJson(`${base}/api/nvr/mobile/devices`, { headers: mobAuth });
    assert.equal(list2.status, 200);
    assert.equal(list2.json.devices.length, 1);
    assert.equal(list2.json.devices[0].device_uid, "VGL-EMAIL01");
    assert.equal(list2.json.pending_devices.length, 0);

    // 5. Security invariant: once claimed, reported nvr_owner_email CANNOT hijack OTP delivery
    const hbSpoof = await reqJson(`${base}/api/nvr/heartbeat`, {
      method: "POST",
      body: {
        device_uid: "VGL-EMAIL01",
        hardware_id: hwId,
        nvr_commit: "e04473f",
        nvr_channel: "windows",
        owner_email: "attacker@evil.test",
        registered_emails: ["attacker@evil.test"],
      },
    });
    assert.equal(hbSpoof.status, 200);
    const sanAfter = app.services.deviceFleet.sanitizeDevice(
      app.services.store.state.devices.find((d) => d.device_uid === "VGL-EMAIL01"),
    );
    assert.equal(sanAfter.nvr_commit, "e04473f");
    assert.equal(sanAfter.nvr_channel, "windows");
    assert.equal(sanAfter.reported_owner_email, "attacker@evil.test");

    // Wait-free check: call OTP with spoofed recovery_email -> must still go ONLY to verified owner@shop.in
    const beforeCount = sentEmails.length;
    // Clear cooldown map entry by using distinct username
    const fpClaimed = await reqJson(`${base}/api/nvr/device/forgot-password`, {
      method: "POST",
      body: {
        device_uid: "VGL-EMAIL01",
        hardware_id: hwId,
        verification_code: "VERIFY99",
        username: "operator1",
        recovery_email: "attacker@evil.test",
      },
    });
    assert.equal(fpClaimed.status, 200);
    assert.equal(sentEmails.length, beforeCount + 1);
    assert.equal(sentEmails[sentEmails.length - 1].to, "owner@shop.in");

    // 6. Presence-based contact clearing: omitting preserves, explicit empty string/array clears!
    await reqJson(`${base}/api/nvr/heartbeat`, { method: "POST", body: { device_uid: "VGL-EMAIL01", hardware_id: hwId } });
    assert.equal(
      app.services.store.state.devices.find((d) => d.device_uid === "VGL-EMAIL01").telemetry_json.nvr_owner_email,
      "attacker@evil.test",
    );
    await reqJson(`${base}/api/nvr/heartbeat`, {
      method: "POST",
      body: { device_uid: "VGL-EMAIL01", hardware_id: hwId, owner_email: "", owner_phone: "", registered_emails: [] },
    });
    const clearedTel = app.services.store.state.devices.find((d) => d.device_uid === "VGL-EMAIL01").telemetry_json;
    assert.equal("nvr_owner_email" in clearedTel, false);
    assert.equal("nvr_owner_phone" in clearedTel, false);
    assert.equal("nvr_registered_emails" in clearedTel, false);
  } finally {
    await app.stop();
    if (origBootstrap === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP;
    else process.env.VIGIL_AUTO_BOOTSTRAP = origBootstrap;
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
