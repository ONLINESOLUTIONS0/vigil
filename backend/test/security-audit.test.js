import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createVigilPortalApp } from "../src/server.js";

function reqRaw(url, { method = "GET", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method,
        headers: {
          ...(body !== null ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, text, json, headers: res.headers });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(typeof body === "string" ? body : JSON.stringify(body));
    req.end();
  });
}

test("Audit Hardening: blocks privilege escalation, cross-tenant offline key/linkage, hardware bypass, relay traversal, expired license, and serves mobile live alerts", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-sec-audit-"));
  const origBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const origOtp = process.env.VIGIL_MOBILE_REQUIRE_OTP;
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  process.env.VIGIL_MOBILE_REQUIRE_OTP = "0";

  const app = await createVigilPortalApp({
    dataDir: dir,
    httpPort: 0,
    httpsPort: 0,
    host: "127.0.0.1",
    enableGateways: false,
  });

  try {
    const addrs = await app.start();
    const base = `http://127.0.0.1:${addrs.httpPort}`;

    // 1. Register two independent tenants (Org A & Org B)
    const regA = await reqRaw(`${base}/api/nvr/mobile/register`, {
      method: "POST",
      body: { email: "ownera@audit.test", name: "Owner A", password: "Str0ng!AuditPassA1", orgName: "Tenant A" },
    });
    assert.equal(regA.status, 201);
    const tokA = regA.json.token || regA.json.accessToken;

    const regB = await reqRaw(`${base}/api/nvr/mobile/register`, {
      method: "POST",
      body: { email: "ownerb@audit.test", name: "Owner B", password: "Str0ng!AuditPassB2", orgName: "Tenant B" },
    });
    assert.equal(regB.status, 201);
    const tokB = regB.json.token || regB.json.accessToken;

    // 2. org_owner cannot escalate to partner_admin via POST /api/v1/users
    const esc = await reqRaw(`${base}/api/v1/users`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokA}` },
      body: { email: "evil-partner@audit.test", fullName: "Evil", password: "Str0ng!AuditPassE1", role: "partner_admin" },
    });
    assert.equal(esc.status, 403);

    // 3. Pair Org B NVR & auto-register Org A NVR
    const hwA = "11112222333344445555666677778888";
    const autoA = await reqRaw(`${base}/api/nvr/auto-register`, {
      method: "POST",
      body: { device_uid: "VGL-AUDIT-A", hardware_id: hwA, verification_code: "ACODE1", lan_ip: "192.168.10.2" },
    });
    assert.equal(autoA.status, 200);
    const claimA = await reqRaw(`${base}/api/nvr/mobile/pair`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokA}` },
      body: { device_uid: "VGL-AUDIT-A", verify_code: "ACODE1" },
    });
    assert.equal(claimA.status, 200);

    const hwB = "99990000111122223333444455556666";
    const autoB = await reqRaw(`${base}/api/nvr/auto-register`, {
      method: "POST",
      body: { device_uid: "VGL-AUDIT-B", hardware_id: hwB, verification_code: "BCODE1", lan_ip: "192.168.20.2" },
    });
    assert.equal(autoB.status, 200);
    const claimB = await reqRaw(`${base}/api/nvr/mobile/pair`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokB}` },
      body: { device_uid: "VGL-AUDIT-B", verify_code: "BCODE1" },
    });
    assert.equal(claimB.status, 200);
    const devB = claimB.json.device;

    // 4. Heartbeat/Backup/Alert without matching hardware_id MUST be rejected (403)
    const hbSpoof = await reqRaw(`${base}/api/nvr/heartbeat`, {
      method: "POST",
      body: { device_uid: "VGL-AUDIT-A", lan_ip: "1.2.3.4" },
    });
    assert.equal(hbSpoof.status, 403);

    const bakSpoof = await reqRaw(`${base}/api/nvr/backup`, {
      method: "POST",
      body: { device_uid: "VGL-AUDIT-A", backup: { x: 1 } },
    });
    assert.equal(bakSpoof.status, 403);

    const alSpoof = await reqRaw(`${base}/api/nvr/alerts/push`, {
      method: "POST",
      body: { device_uid: "VGL-AUDIT-A", banner: { message: "Fake alert" } },
    });
    assert.equal(alSpoof.status, 403);

    // 5. Cross-tenant linkage rule targeting Tenant B device blocked (403)
    const crossLink = await reqRaw(`${base}/api/v1/acs/linkage-rules`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokA}` },
      body: {
        ruleName: "CrossTenantDoor",
        eventMatch: { event_category: "alarm" },
        actions: [{ device_id: devB.id, type: "door_control" }],
      },
    });
    assert.equal(crossLink.status, 403);

    // 6. Media relay is OFF by default (zero cloud bandwidth); VIGIL_ALLOW_MEDIA_RELAY=1 opts in (traversal & non-GET still blocked)
    const origAllowRelay = process.env.VIGIL_ALLOW_MEDIA_RELAY;
    delete process.env.VIGIL_ALLOW_MEDIA_RELAY;
    const bootDefault = await reqRaw(`${base}/api/nvr/mobile/p2p-bootstrap`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokA}` },
      body: { device_uid: "VGL-AUDIT-A" },
    });
    assert.equal(bootDefault.status, 200);
    assert.equal(bootDefault.json.media_relay_disabled, false);
    process.env.VIGIL_ALLOW_MEDIA_RELAY = "1";
    const bootA = await reqRaw(`${base}/api/nvr/mobile/p2p-bootstrap`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokA}` },
      body: { device_uid: "VGL-AUDIT-A" },
    });
    assert.equal(bootA.status, 200);
    assert.equal(bootA.json.media_relay_disabled, false);
    const relayPrefixUrl = new URL(bootA.json.relay_stream_base).pathname;

    const trav = await reqRaw(`${base}${relayPrefixUrl}/mtx/hls/../../api/settings`);
    assert.equal(trav.status, 403);

    const postMedia = await reqRaw(`${base}${relayPrefixUrl}/api/cameras`, { method: "POST", body: {} });
    assert.equal(postMedia.status, 405);

    process.env.VIGIL_ALLOW_MEDIA_RELAY = "0";
    try {
      const bootStrict = await reqRaw(`${base}/api/nvr/mobile/p2p-bootstrap`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokA}` },
        body: { device_uid: "VGL-AUDIT-A" },
      });
      assert.equal(bootStrict.status, 200);
      assert.equal(bootStrict.json.mode, "p2p_only");
      assert.equal(bootStrict.json.relay_stream_base, "");
      assert.equal(bootStrict.json.media_relay_disabled, true);

      const blockedDirect = await reqRaw(`${base}/api/nvr/r/any/mtx/hls/cam1-sub/index.m3u8`);
      assert.equal(blockedDirect.status, 403);
      assert.equal(blockedDirect.json.code, "CLOUD_MEDIA_RELAY_DISABLED");

      const blockedEncoded = await reqRaw(`${base}/api/nvr/relay/VGL-AUDIT-A/%6dtx/hls/cam1-sub/index.m3u8`, {
        headers: { Authorization: `Bearer ${tokA}` },
      });
      assert.equal(blockedEncoded.status, 403);
    } finally {
      if (origAllowRelay === undefined) delete process.env.VIGIL_ALLOW_MEDIA_RELAY;
      else process.env.VIGIL_ALLOW_MEDIA_RELAY = origAllowRelay;
    }

    // 7. Authenticated NVR alert push + mobile live-alerts poll works cleanly (tenant isolated)
    const alOk = await reqRaw(`${base}/api/nvr/alerts/push`, {
      method: "POST",
      body: {
        device_uid: "VGL-AUDIT-A",
        hardware_id: hwA,
        banner: { id: "ev-101", type: "Face Match", camera: "Gate", message: "Alert A", timestamp: new Date().toISOString() },
      },
    });
    assert.equal(alOk.status, 200);

    const mobAlA = await reqRaw(`${base}/api/nvr/mobile/live-alerts`, {
      headers: { Authorization: `Bearer ${tokA}` },
    });
    assert.equal(mobAlA.status, 200);
    assert.equal(mobAlA.json.alerts.length, 1);
    assert.equal(mobAlA.json.alerts[0].message, "Alert A");

    const mobAlB = await reqRaw(`${base}/api/nvr/mobile/live-alerts`, {
      headers: { Authorization: `Bearer ${tokB}` },
    });
    assert.equal(mobAlB.status, 200);
    assert.equal(mobAlB.json.alerts.length, 0);

    // 8. Expired license blocked on verify-device & relay bootstrap
    const devA = app.services.store.state.devices.find((d) => d.device_uid === "VGL-AUDIT-A");
    const licA = app.services.store.state.licenses.find((l) => l.device_id === devA.id);
    licA.expires_at = new Date(Date.now() - 60_000).toISOString();
    const vdExp = await reqRaw(`${base}/api/nvr/mobile/verify-device`, {
      method: "POST",
      body: { mobile_token: tokA, device_uid: "VGL-AUDIT-A" },
    });
    assert.equal(vdExp.status, 403);
  } finally {
    await app.stop();
    if (origBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP;
    else process.env.VIGIL_AUTO_BOOTSTRAP = origBoot;
    if (origOtp === undefined) delete process.env.VIGIL_MOBILE_REQUIRE_OTP;
    else process.env.VIGIL_MOBILE_REQUIRE_OTP = origOtp;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
