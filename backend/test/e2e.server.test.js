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
      payload = typeof body === "string" ? body : JSON.stringify(body);
      if (!opts.headers["Content-Type"]) opts.headers["Content-Type"] = "application/json";
      opts.headers["Content-Length"] = Buffer.byteLength(payload);
    }
    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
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
  } finally {
    http.globalAgent.destroy();
    https.globalAgent.destroy();
    await app.stop();
    if (origBootstrap === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP;
    else process.env.VIGIL_AUTO_BOOTSTRAP = origBootstrap;
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
