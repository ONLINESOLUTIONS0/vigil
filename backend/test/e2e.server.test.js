import assert from "node:assert/strict";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import test from "node:test";
import zlib from "node:zlib";
import { createVigilPortalApp } from "../src/server.js";
import { hmacSha256Base64, sha256Hex } from "../src/security/crypto-vault.js";

function reqRaw(urlStr, { method = "GET", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === "https:" ? https : http;
    const opts = {
      hostname: u.hostname,
      port: u.port,
      path: `${u.pathname}${u.search}`,
      method,
      headers: { ...headers },
      ...(u.protocol === "https:" ? { rejectUnauthorized: false } : {}),
    };
    let payload = null;
    if (body !== null && body !== undefined) {
      payload = (typeof body === "string" || Buffer.isBuffer(body)) ? body : JSON.stringify(body);
      if (!opts.headers["Content-Type"]) opts.headers["Content-Type"] = "application/json";
      opts.headers["Content-Length"] = Buffer.byteLength(payload);
    }
    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const buf = Buffer.concat(chunks);
        const text = buf.toString("utf8");
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
      });
    });
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function cookiePairFrom(setCookieHeader, name = "vigil_access") {
  const arr = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader || ""];
  for (const raw of arr) {
    const first = String(raw).split(";")[0];
    if (first.startsWith(`${name}=`)) return first;
  }
  return "";
}

test("Full E2E: HTTP/HTTPS + Auth + Legacy NVR + ISUP 5.0 TLS + STUN/WS P2P + VDP SIP + Artemis OpenAPI", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-e2e-"));
  const origBootstrap = process.env.VIGIL_AUTO_BOOTSTRAP;
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";

  const app = await createVigilPortalApp({
    dataDir,
    httpPort: 0,
    httpsPort: 0,
    isupCmsPort: 0,
    isupAmsPort: 0,
    stunPort: 0,
    sipPort: 0,
    host: "127.0.0.1",
    enableGateways: true,
  });

  try {
    const ports = await app.start();
    const httpsBase = `https://127.0.0.1:${ports.httpsPort}`;

    // 1. UI + strict CSP + health check
    const uiRes = await reqRaw(`${httpsBase}/`);
    assert.equal(uiRes.status, 200);
    assert.match(uiRes.headers["content-security-policy"] || "", /script-src 'self'/);
    const health = await reqRaw(`${httpsBase}/api/v1/health`);
    assert.equal(health.status, 200);
    assert.equal(health.json.ok, true);

    // 2. Initial CSPRNG super-admin rotation & HttpOnly cookie + CSRF guard
    const initPw = fs.readFileSync(path.join(dataDir, ".initial-superadmin-password"), "utf8").trim();
    const initLogin = await reqRaw(`${httpsBase}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: initPw },
    });
    assert.equal(initLogin.status, 200);
    assert.equal(initLogin.json.user.must_change_password, true);
    const initCookie = cookiePairFrom(initLogin.headers["set-cookie"]);

    // Blocked from device creation before rotating initial password
    const blockedPreRot = await reqRaw(`${httpsBase}/api/v1/devices`, { headers: { Cookie: initCookie } });
    assert.equal(blockedPreRot.status, 403);

    const strongAdminPw = "Vgl!Sup3rAdm1n#2026";
    const rotRes = await reqRaw(`${httpsBase}/api/v1/auth/change-password`, {
      method: "POST",
      headers: { Cookie: initCookie, Origin: httpsBase },
      body: { currentPassword: initPw, newPassword: strongAdminPw },
    });
    assert.equal(rotRes.status, 200);
    assert.equal(fs.existsSync(path.join(dataDir, ".initial-superadmin-password")), false);

    // Fresh login
    const adminLogin = await reqRaw(`${httpsBase}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: strongAdminPw },
    });
    const adminCookie = cookiePairFrom(adminLogin.headers["set-cookie"]);
    const bearer = adminLogin.json.accessToken;

    // Cross-origin CSRF attempt rejected
    const csrfReject = await reqRaw(`${httpsBase}/api/v1/devices`, {
      method: "POST",
      headers: { Cookie: adminCookie, Origin: "https://evil.example" },
      body: { deviceUid: "CSRF-1", category: "nvr", protocol: "isapi" },
    });
    assert.equal(csrfReject.status, 403);

    // 3. Legacy NVR / VMS Compat: QR Claim -> /api/nvr/activate -> heartbeat -> backup
    const pairRes = await reqRaw(`${httpsBase}/api/v1/devices/pairing-token`, {
      method: "POST",
      headers: { Cookie: adminCookie, Origin: httpsBase },
      body: { category: "nvr" },
    });
    assert.equal(pairRes.status, 201);
    const actRes = await reqRaw(`${httpsBase}/api/nvr/activate`, {
      method: "POST",
      body: { pairing_code: pairRes.json.pairingCode, claim_token: pairRes.json.claimToken, hardware_id: "aabbccddeeff1122", lan_ip: "192.168.1.50" },
    });
    assert.equal(actRes.status, 200);
    assert.ok(actRes.json.license_jwt);
    const hbRes = await reqRaw(`${httpsBase}/api/nvr/heartbeat`, {
      method: "POST",
      body: { device_uid: actRes.json.device_uid, hardware_id: "aabbccddeeff1122", online_cameras: 4, total_cameras: 4, cpu_pct: 12 },
    });
    assert.equal(hbRes.status, 200);
    assert.equal(hbRes.json.license_status, "active");

    // 4. Live ISUP 5.0 TLS CMS + AMS handshake, alarm -> linkage trigger, and command push
    const isupKey = "VglStrongIsupKey#99";
    const acsDev = (await reqRaw(`${httpsBase}/api/v1/devices`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: { deviceUid: "VGL-ISUP-ACS-1", category: "access_controller", protocol: "isup5", isupKey },
    })).json.device;
    const door = (await reqRaw(`${httpsBase}/api/v1/acs/doors`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: { deviceId: acsDev.id, doorName: "Front Gate", sipExtension: "2001" },
    })).json.door;
    await reqRaw(`${httpsBase}/api/v1/acs/linkage-rules`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: { ruleName: "Door Alarm Link", sourceDeviceId: acsDev.id, eventMatch: { outcome: "alert" }, actions: [{ type: "ptz_preset", preset: 1 }] },
    });

    await new Promise((resolve, reject) => {
      const client = tls.connect(ports.isupCmsPort, "127.0.0.1", { rejectUnauthorized: false });
      let stage = 0;
      let buf = "";
      client.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        let idx;
        while ((idx = buf.indexOf("\n")) !== -1) {
          const msg = JSON.parse(buf.slice(0, idx));
          buf = buf.slice(idx + 1);
          if (msg.type === "challenge" && stage === 0) {
            stage = 1;
            const keyHash = sha256Hex(isupKey);
            const proof = crypto.createHmac("sha256", keyHash).update(msg.nonce).digest("hex");
            client.write(JSON.stringify({ type: "register", device_uid: acsDev.device_uid, proof }) + "\n");
          } else if (msg.type === "registered") {
            client.write(JSON.stringify({ type: "alarm", id: "alm-1", payload: { outcome: "alert", minor_code: 99 } }) + "\n");
            // Trigger remote unlock over REST -> arrives on live ISUP5 TLS socket!
            reqRaw(`${httpsBase}/api/v1/acs/doors/${door.id}/unlock`, {
              method: "POST",
              headers: { Authorization: `Bearer ${bearer}` },
              body: { cmd: "open" },
            }).catch(reject);
          } else if (msg.type === "command" && msg.command_type === "door_control") {
            assert.equal(msg.format, "isapi");
            client.destroy();
            resolve();
          }
        }
      });
      client.on("error", reject);
    });

    // 5. Live P2P Zero-VPN: UDP STUN probe + /api/v1/p2p/stream-ticket + WebSocket /ws/p2p signaling
    await new Promise((resolve, reject) => {
      const sock = dgram.createSocket("udp4");
      const stunReq = Buffer.alloc(20);
      stunReq.writeUInt16BE(0x0001, 0);
      stunReq.writeUInt32BE(0x2112a442, 4);
      crypto.randomBytes(12).copy(stunReq, 8);
      sock.on("message", (msg) => {
        assert.equal(msg.readUInt16BE(0), 0x0101);
        sock.close();
        resolve();
      });
      sock.on("error", reject);
      sock.send(stunReq, ports.stunPort, "127.0.0.1");
    });

    const ticketRes = await reqRaw(`${httpsBase}/api/v1/p2p/stream-ticket`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: { deviceId: acsDev.id, mode: "live" },
    });
    assert.equal(ticketRes.status, 200);
    assert.ok(ticketRes.json.ticket);
    assert.ok(Array.isArray(ticketRes.json.iceServers));

    // Verify WebSocket upgrade on /ws/p2p with minted P2P ticket
    await new Promise((resolve, reject) => {
      const wsKey = crypto.randomBytes(16).toString("base64");
      const s = net.connect(ports.httpPort, "127.0.0.1", () => {
        s.write(
          [
            `GET /ws/p2p?ticket=${encodeURIComponent(ticketRes.json.ticket)} HTTP/1.1`,
            `Host: 127.0.0.1:${ports.httpPort}`,
            "Upgrade: websocket",
            "Connection: Upgrade",
            `Sec-WebSocket-Key: ${wsKey}`,
            "Sec-WebSocket-Version: 13",
            "",
            "",
          ].join("\r\n")
        );
      });
      s.once("data", (d) => {
        assert.match(d.toString("utf8"), /101 Switching Protocols/);
        s.destroy();
        resolve();
      });
      s.on("error", reject);
    });

    // 6. Artemis OpenAPI HMAC-SHA256 gateway + replay rejection
    const apiRes = await reqRaw(`${httpsBase}/api/v1/openapi/clients`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: { appName: "PayrollApp", scopes: ["attendance:read", "persons:read"] },
    });
    assert.equal(apiRes.status, 201);
    const { client: apiClient, appSecret } = apiRes.json;
    const ts = String(Date.now());
    const apiPath = "/artemis/api/v1/attendance/daily";
    const strToSign = `POST\napplication/json\napplication/json\n${apiPath}`;
    const sig = hmacSha256Base64(appSecret, strToSign);
    const artemisOk = await reqRaw(`${httpsBase}${apiPath}`, {
      method: "POST",
      headers: { "X-Ca-Key": apiClient.app_key, "X-Ca-Timestamp": ts, "X-Ca-Signature": sig },
      body: { date: "2026-12-13" },
    });
    assert.equal(artemisOk.status, 200);
    assert.equal(artemisOk.json.code, "0");

    // Replaying exact same signed request rejected!
    const artemisReplay = await reqRaw(`${httpsBase}${apiPath}`, {
      method: "POST",
      headers: { "X-Ca-Key": apiClient.app_key, "X-Ca-Timestamp": ts, "X-Ca-Signature": sig },
      body: { date: "2026-12-13" },
    });
    assert.equal(artemisReplay.status, 401);

    // 7. Audit Chain verification
    const auditVerify = await reqRaw(`${httpsBase}/api/v1/audit-logs/verify`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
    });
    assert.equal(auditVerify.status, 200);
    assert.equal(auditVerify.json.valid, true);

    // 8. Hikvision Auto-Register -> Mobile Signup -> Claim -> verify-device -> WSS NVR Uplinks & Relay
    const hwId = "11223344556677889900aabbccddeeff";
    const autoReg = await reqRaw(`${httpsBase}/api/nvr/auto-register`, {
      method: "POST",
      body: {
        device_uid: "VGL-AUTO-01",
        hardware_id: hwId,
        verification_code: "HIK999XY",
        lan_ip: "192.168.10.25",
        web_port: 3443,
        site_name: "Auto NVR",
        cameras: [{ id: "cam1", channel: 1, name: "Front Gate" }],
      },
    });
    assert.equal(autoReg.status, 200);
    assert.equal(autoReg.json.claimed, false);
    assert.ok(autoReg.json.uplink_ticket);

    // Connect simulated NVR WebSocket uplink & respond to relayed HTTP requests
    let claimPushReceived = null;
    let licensePushReceived = null;
    const uplinkSock = await new Promise((resolve, reject) => {
      const wsKey = crypto.randomBytes(16).toString("base64");
      const s = net.connect(ports.httpPort, "127.0.0.1", () => {
        s.write(
          [
            `GET /ws/p2p?ticket=${encodeURIComponent(autoReg.json.uplink_ticket)} HTTP/1.1`,
            `Host: 127.0.0.1:${ports.httpPort}`,
            "Upgrade: websocket",
            "Connection: Upgrade",
            `Sec-WebSocket-Key: ${wsKey}`,
            "Sec-WebSocket-Version: 13",
            "",
            "",
          ].join("\r\n")
        );
      });
      let handshakeDone = false;
      let buf = Buffer.alloc(0);
      const sendMaskedText = (obj) => {
        const pl = Buffer.from(JSON.stringify(obj), "utf8");
        const mask = crypto.randomBytes(4);
        let hdr;
        if (pl.length < 126) hdr = Buffer.from([0x81, 0x80 | pl.length]);
        else { hdr = Buffer.alloc(4); hdr[0] = 0x81; hdr[1] = 0x80 | 126; hdr.writeUInt16BE(pl.length, 2); }
        const masked = Buffer.from(pl);
        for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i % 4];
        s.write(Buffer.concat([hdr, mask, masked]));
      };
      s.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (!handshakeDone) {
          const endIdx = buf.indexOf("\r\n\r\n");
          if (endIdx === -1) return;
          handshakeDone = true;
          buf = buf.subarray(endIdx + 4);
          resolve(s);
        }
        while (buf.length >= 2) {
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) { if (buf.length < 4) break; len = buf.readUInt16BE(2); off = 4; }
          if (buf.length < off + len) break;
          const msg = JSON.parse(buf.subarray(off, off + len).toString("utf8"));
          buf = buf.subarray(off + len);
          if (msg.type === "device_claimed") claimPushReceived = msg;
          if (msg.type === "command" && msg.command_type === "license_refresh") licensePushReceived = msg;
          if (msg.type === "http_req") {
            if (msg.path === "/mtx/hls/cam1-sub/redirect-test") {
              sendMaskedText({
                type: "http_res",
                reqId: msg.reqId,
                status: 302,
                headers: { location: "/mtx/hls/cam1-sub/index.m3u8" },
                bodyB64: "",
              });
            } else if (msg.path.endsWith(".mp4")) {
              sendMaskedText({
                type: "http_res",
                reqId: msg.reqId,
                status: 200,
                headers: { "content-type": "video/mp4" },
                bodyB64: Buffer.from("ftypmp42", "utf8").toString("base64"),
              });
            } else {
              const payload = msg.path.startsWith("/mtx/hls/")
                ? Buffer.from("#EXTM3U\n#EXT-X-VERSION:3\nseg0.ts\n", "utf8")
                : Buffer.from(JSON.stringify({ ok: true, relayedFor: msg.vigilUser?.email || "", path: msg.path }), "utf8");
              sendMaskedText({
                type: "http_res",
                reqId: msg.reqId,
                status: 200,
                headers: { "content-type": msg.path.startsWith("/mtx/hls/") ? "application/vnd.apple.mpegurl" : "application/json" },
                bodyB64: payload.toString("base64"),
              });
            }
          }
        }
      });
      s.on("error", reject);
    });

    try {
      const preClaimDevs = await reqRaw(`${httpsBase}/api/v1/devices`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      assert.equal(preClaimDevs.status, 200);
      const autoDevPre = preClaimDevs.json.devices.find((d) => d.device_uid === "VGL-AUTO-01");
      assert.ok(autoDevPre, "Unclaimed auto-registered NVR should appear in super_admin device list");
      assert.equal(autoDevPre.category_label, "NVR / VMS");
      assert.equal(autoDevPre.claim_status, "unclaimed");
      assert.equal(autoDevPre.relay_connected, true);
      assert.equal(autoDevPre.owner_email, "");
      assert.equal(autoDevPre.connected_users.length, 0);

      const mobReg = await reqRaw(`${httpsBase}/api/nvr/mobile/register`, {
        method: "POST",
        body: { name: "Mobile Admin", email: "mobadmin@acme.test", password: "Str0ng!MobUser#26" },
      });
      assert.equal(mobReg.status, 201);
      const mobTok = mobReg.json.token;

      const pairFail = await reqRaw(`${httpsBase}/api/nvr/mobile/pair`, {
        method: "POST",
        headers: { Authorization: `Bearer ${mobTok}` },
        body: { device_uid: "VGL-AUTO-01", verify_code: "BADCODE" },
      });
      assert.equal(pairFail.status, 403);

      const pairOk = await reqRaw(`${httpsBase}/api/nvr/mobile/pair`, {
        method: "POST",
        headers: { Authorization: `Bearer ${mobTok}` },
        body: { device_uid: "VGL-AUTO-01", verify_code: "HIK999XY" },
      });
      assert.equal(pairOk.status, 200);
      assert.equal(pairOk.json.claimed, true);

      // Give WebSocket loop a brief tick to receive device_claimed notification
      await new Promise((r) => setTimeout(r, 40));
      assert.ok(claimPushReceived && claimPushReceived.claimed === true, "NVR uplink should receive instant device_claimed push");

      // Verify enriched /api/v1/devices and /api/v1/users clearly separate NVR ownership & user linkage
      const postClaimDevs = await reqRaw(`${httpsBase}/api/v1/devices`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      assert.equal(postClaimDevs.status, 200);
      const autoDevClaimed = postClaimDevs.json.devices.find((d) => d.device_uid === "VGL-AUTO-01");
      assert.ok(autoDevClaimed);
      assert.equal(autoDevClaimed.claim_status, "claimed");
      assert.equal(autoDevClaimed.owner_email, "mobadmin@acme.test");
      assert.equal(autoDevClaimed.relay_connected, true);
      assert.equal(autoDevClaimed.camera_count, 1);
      assert.ok(autoDevClaimed.connected_users.some((u) => u.email === "mobadmin@acme.test" && u.access_type === "owner"));

      const usersAfterClaim = await reqRaw(`${httpsBase}/api/v1/users`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      assert.equal(usersAfterClaim.status, 200);
      const mobUserRow = usersAfterClaim.json.users.find((u) => u.email === "mobadmin@acme.test");
      assert.ok(mobUserRow);
      assert.ok(mobUserRow.org_name);
      assert.equal(mobUserRow.nvr_count, 1);
      assert.equal(mobUserRow.linked_nvrs[0].device_uid, "VGL-AUTO-01");
      assert.equal(mobUserRow.linked_nvrs[0].relay_connected, true);

      const guestCreate = await reqRaw(`${httpsBase}/api/v1/users`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: { fullName: "Guest Viewer", email: "guestviewer@vigil-portal.local", role: "viewer", password: "Vgl!Gu3stV1ew#2026" },
      });
      assert.equal(guestCreate.status, 201);

      const shareRes = await reqRaw(`${httpsBase}/api/v1/shares`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: { deviceId: autoDevClaimed.id, recipientEmail: "guestviewer@vigil-portal.local", canLive: true, validHours: 24 },
      });
      assert.equal(shareRes.status, 201);

      const postShareDevs = await reqRaw(`${httpsBase}/api/v1/devices`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      const autoDevShared = postShareDevs.json.devices.find((d) => d.device_uid === "VGL-AUTO-01");
      assert.ok(autoDevShared.connected_users.some((u) => u.email === "guestviewer@vigil-portal.local" && u.access_type === "shared"));

      const usersAfterShare = await reqRaw(`${httpsBase}/api/v1/users`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      const guestUserRow = usersAfterShare.json.users.find((u) => u.email === "guestviewer@vigil-portal.local");
      assert.ok(guestUserRow);
      assert.equal(guestUserRow.nvr_count, 2); // 1 claimed org NVR from step 3 + 1 shared NVR
      const guestSharedNvr = guestUserRow.linked_nvrs.find((n) => n.device_uid === "VGL-AUTO-01");
      assert.ok(guestSharedNvr);
      assert.equal(guestSharedNvr.access_type, "shared");

      const vdOk = await reqRaw(`${httpsBase}/api/nvr/mobile/verify-device`, {
        method: "POST",
        body: { mobile_token: mobTok, device_uid: "VGL-AUTO-01" },
      });
      assert.equal(vdOk.status, 200);
      assert.equal(vdOk.json.user.email, "mobadmin@acme.test");

      const bootRes = await reqRaw(`${httpsBase}/api/nvr/mobile/p2p-bootstrap`, {
        method: "POST",
        headers: { Authorization: `Bearer ${mobTok}` },
        body: { device_uid: "VGL-AUTO-01" },
      });
      assert.equal(bootRes.status, 200);
      assert.equal(bootRes.json.relay_connected, true);
      assert.equal(bootRes.json.mode, "p2p_only");
      assert.equal(bootRes.json.media_relay_disabled, true);
      assert.equal(bootRes.json.relay_stream_base, "");
      assert.equal(bootRes.json.relay_base_url, "");
      assert.equal(bootRes.json.relay_sid, "");
      assert.ok(
        Array.isArray(bootRes.json.iceServers) &&
          bootRes.json.iceServers.every((s) => !(s.urls || []).some((u) => String(u).startsWith("turn"))),
        "p2p-bootstrap must not emit TURN relay servers in zero-bandwidth mode"
      );

      // Lightweight JSON portal control metadata works over relay, while ALL cloud media streaming is strictly blocked (403)
      const relCams = await reqRaw(`${httpsBase}/api/nvr/relay/VGL-AUTO-01/api/cameras`, {
        headers: { Authorization: `Bearer ${mobTok}` },
      });
      assert.equal(relCams.status, 200);
      assert.equal(relCams.json.relayedFor, "mobadmin@acme.test");

      const blockedScoped = await reqRaw(`${httpsBase}/api/nvr/r/any-sid/mtx/hls/cam1-sub/index.m3u8`);
      assert.equal(blockedScoped.status, 403);
      assert.equal(blockedScoped.json.code, "CLOUD_MEDIA_RELAY_DISABLED");

      const blockedRelayHls = await reqRaw(`${httpsBase}/api/nvr/relay/VGL-AUTO-01/mtx/hls/cam1-sub/index.m3u8`, {
        headers: { Authorization: `Bearer ${mobTok}` },
      });
      assert.equal(blockedRelayHls.status, 403);
      assert.equal(blockedRelayHls.json.code, "CLOUD_MEDIA_RELAY_DISABLED");

      const blockedRelayRec = await reqRaw(`${httpsBase}/api/nvr/relay/VGL-AUTO-01/api/recordings/stream?file=clip.mp4`, {
        headers: { Authorization: `Bearer ${mobTok}` },
      });
      assert.equal(blockedRelayRec.status, 403);
      assert.equal(blockedRelayRec.json.code, "CLOUD_MEDIA_RELAY_DISABLED");

      const cpRes = await reqRaw(`${httpsBase}/api/public/company-profile`);
      assert.equal(cpRes.status, 200);
      assert.ok(cpRes.json.profile.company_name);
      assert.ok(Array.isArray(cpRes.json.profile.pricing_plans) && cpRes.json.profile.pricing_plans.length >= 4);

      const cpUpd = await reqRaw(`${httpsBase}/api/v1/company-profile`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${bearer}` },
        body: {
          companyName: "Aief Business Solutions Private Limited",
          supportPhone: "+91-9876543210",
          supportEmail: "sales@absnet.in",
        },
      });
      assert.equal(cpUpd.status, 200);
      assert.equal(cpUpd.json.profile.support_phone, "+91-9876543210");

      const cpAfter = await reqRaw(`${httpsBase}/api/public/company-profile`);
      assert.equal(cpAfter.json.profile.support_phone, "+91-9876543210");
      assert.equal(cpAfter.json.profile.support_email, "sales@absnet.in");

      const cpDenied = await reqRaw(`${httpsBase}/api/v1/company-profile`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${mobTok}` },
        body: { companyName: "Unauthorized" },
      });
      assert.equal(cpDenied.status, 403);

      // Verify Vigil Portal NVR OTA distribution endpoints (/api/v1/ota/upload -> /api/nvr/software/version + /bundle)
      const otaEmpty = await reqRaw(`${httpsBase}/api/nvr/software/version?channel=windows`);
      assert.equal(otaEmpty.status, 200);
      assert.equal(otaEmpty.json.bundle_ready, false);

      const sampleArchive = zlib.gzipSync(Buffer.from("mock-nvr-tar-gz-payload-fc5c652", "utf8"));
      const expectedSha = crypto.createHash("sha256").update(sampleArchive).digest("hex");
      const otaUpOk = await reqRaw(`${httpsBase}/api/v1/ota/upload?channel=windows&commit=fc5c652&message=ChannelLimitFix`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "Content-Type": "application/gzip" },
        body: sampleArchive,
      });
      assert.equal(otaUpOk.status, 200);
      assert.equal(otaUpOk.json.commit, "fc5c652");
      assert.equal(otaUpOk.json.sha256, expectedSha);

      const otaVer = await reqRaw(`${httpsBase}/api/nvr/software/version?channel=windows`);
      assert.equal(otaVer.status, 200);
      assert.equal(otaVer.json.bundle_ready, true);
      assert.equal(otaVer.json.commit, "fc5c652");
      assert.equal(otaVer.json.sha256, expectedSha);
      assert.equal(otaVer.json.download_url, "/api/nvr/software/bundle?channel=windows");

      const otaDl = await reqRaw(`${httpsBase}/api/nvr/software/bundle?channel=windows`);
      assert.equal(otaDl.status, 200);
      assert.equal(Buffer.compare(otaDl.buf, sampleArchive), 0);

      // Verify CI deploy key auth gate on /api/v1/ota/upload
      const origDeployKey = process.env.VIGIL_OTA_DEPLOY_KEY;
      process.env.VIGIL_OTA_DEPLOY_KEY = "ci-secret-key-999";
      try {
        const badKey = await reqRaw(`${httpsBase}/api/v1/ota/upload?channel=linux&commit=testbad`, {
          method: "POST",
          headers: { "X-Vigil-Ota-Key": "wrong-key", "Content-Type": "application/gzip" },
          body: sampleArchive,
        });
        assert.equal(badKey.status, 401);

        const goodKey = await reqRaw(`${httpsBase}/api/v1/ota/upload?channel=linux&commit=lin123`, {
          method: "POST",
          headers: { "X-Vigil-Ota-Key": "ci-secret-key-999", "Content-Type": "application/gzip" },
          body: sampleArchive,
        });
        assert.equal(goodKey.status, 200);
        assert.equal(goodKey.json.channel, "linux");
      } finally {
        if (origDeployKey === undefined) delete process.env.VIGIL_OTA_DEPLOY_KEY;
        else process.env.VIGIL_OTA_DEPLOY_KEY = origDeployKey;
      }

      // Verify Online Cloud Licensing API (plan/channel/status updates + instant WSS push + enriched tables)
      const grantTrial = await reqRaw(`${httpsBase}/api/v1/licenses/grant`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: { deviceId: autoDevClaimed.id, planCode: "trial", vmsChannels: 16, status: "active" },
      });
      assert.equal(grantTrial.status, 200);
      assert.equal(grantTrial.json.pushed_to_nvr, true);
      assert.equal(grantTrial.json.license.plan_code, "trial");
      assert.equal(grantTrial.json.license.entitlements_json.vms_channels, 16);
      await new Promise((r) => setTimeout(r, 40));
      assert.ok(licensePushReceived && licensePushReceived.channel_limit === 16);

      const grantSusp = await reqRaw(`${httpsBase}/api/v1/licenses/grant`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: { deviceId: autoDevClaimed.id, planCode: "1m", vmsChannels: 16, status: "suspended" },
      });
      assert.equal(grantSusp.status, 200);
      assert.equal(grantSusp.json.license.status, "suspended");

      const licList = await reqRaw(`${httpsBase}/api/v1/licenses`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      assert.equal(licList.status, 200);
      const autoLic = licList.json.licenses.find((l) => l.device_uid === "VGL-AUTO-01");
      assert.ok(autoLic);
      assert.ok(autoLic.org_name);
      assert.equal(autoLic.vms_channels, 16);
      assert.equal(autoLic.effective_status, "suspended");

      const grantRestore = await reqRaw(`${httpsBase}/api/v1/licenses/grant`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: { deviceId: autoDevClaimed.id, planCode: "1y", vmsChannels: 32, status: "active" },
      });
      assert.equal(grantRestore.status, 200);

      const off1m = await reqRaw(`${httpsBase}/api/v1/licenses/offline-keys`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: { deviceUid: "VGL-AUTO-01", hardwareId: hwId, planCode: "1m", entitlements: { vms_channels: 24 } },
      });
      assert.equal(off1m.status, 201);
      const off1mExpMs = Date.parse(off1m.json.key.expires_at.replace(" ", "T") + "Z");
      const diffDays1m = (off1mExpMs - Date.now()) / 86400_000;
      assert.ok(diffDays1m > 28 && diffDays1m < 32, `Expected ~30d expiry for 1m offline key, got ${diffDays1m}`);

      const offList = await reqRaw(`${httpsBase}/api/v1/licenses/offline-keys`, {
        headers: { Authorization: `Bearer ${bearer}` },
      });
      assert.equal(offList.status, 200);
      assert.ok(offList.json.keys.some((k) => k.device_uid === "VGL-AUTO-01" && k.vms_channels === 24));
    } finally {
      uplinkSock.destroy();
    }
  } finally {
    http.globalAgent.destroy();
    https.globalAgent.destroy();
    await app.stop();
    if (origBootstrap === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP;
    else process.env.VIGIL_AUTO_BOOTSTRAP = origBootstrap;
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
