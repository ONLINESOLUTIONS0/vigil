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
    const payload = body !== null && body !== undefined ? JSON.stringify(body) : null;
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method,
        headers: {
          ...headers,
          ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, json, text });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("Vigil /api/nvr/mobile/p2p-punch exchanges UDP P2P session & candidates over WSS without relaying video", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-p2p-punch-"));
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
    enableGateways: false,
  });

  try {
    const ports = await app.start();
    const httpBase = `http://127.0.0.1:${ports.httpPort}`;

    // Sign in + rotate super-admin
    const initPw = fs.readFileSync(path.join(dataDir, ".initial-superadmin-password"), "utf8").trim();
    const l1 = await reqJson(`${httpBase}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: initPw },
    });
    const tok1 = l1.json.accessToken;
    const strongPw = "Vgl!PunchT3st#2026";
    await reqJson(`${httpBase}/api/v1/auth/change-password`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tok1}` },
      body: { currentPassword: initPw, newPassword: strongPw },
    });
    const l2 = await reqJson(`${httpBase}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "admin@vigil-portal.local", password: strongPw },
    });
    const bearer = l2.json.accessToken;

    // Pair/activate NVR with multi-LAN IPs
    const pairRes = await reqJson(`${httpBase}/api/v1/devices/pairing-token`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: { category: "nvr" },
    });
    const actRes = await reqJson(`${httpBase}/api/nvr/activate`, {
      method: "POST",
      body: {
        pairing_code: pairRes.json.pairingCode,
        claim_token: pairRes.json.claimToken,
        hardware_id: "hw-punch-01",
        lan_ip: "192.168.66.50",
        lan_ips: ["192.168.66.50", "192.168.1.100"],
        web_port: 3443,
      },
    });
    assert.equal(actRes.status, 200);
    const devUid = actRes.json.device_uid;

    // Confirm /api/nvr/mobile/devices returns full lan_ips list
    const devList = await reqJson(`${httpBase}/api/nvr/mobile/devices`, {
      headers: { Authorization: `Bearer ${bearer}` },
    });
    assert.equal(devList.status, 200);
    const found = devList.json.devices.find((d) => d.device_uid === devUid);
    assert.deepEqual(found.lan_ips, ["192.168.66.50", "192.168.1.100"]);

    // Connect NVR WSS uplink manually via net/http WS client and respond to p2p_punch_req
    const hb = await reqJson(`${httpBase}/api/nvr/heartbeat`, {
      method: "POST",
      body: {
        device_uid: devUid,
        hardware_id: "hw-punch-01",
        lan_ip: "192.168.66.50",
        lan_ips: ["192.168.66.50", "192.168.1.100"],
      },
    });
    const ticket = hb.json.uplink_ticket;
    assert.ok(ticket);

    // Use WebSocket upgrade on httpBase
    const crypto = await import("node:crypto");
    const net = await import("node:net");
    let punchSeen = null;
    const sock = net.createConnection({ host: "127.0.0.1", port: ports.httpPort });
    await new Promise((resolve, reject) => {
      sock.once("error", reject);
      const wsKey = crypto.randomBytes(16).toString("base64");
      sock.write(
        `GET /ws/p2p?ticket=${encodeURIComponent(ticket)} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`
      );
      let raw = Buffer.alloc(0);
      let upgraded = false;
      sock.on("data", (c) => {
        raw = Buffer.concat([raw, c]);
        if (!upgraded) {
          const idx = raw.indexOf("\r\n\r\n");
          if (idx >= 0) {
            upgraded = true;
            raw = raw.subarray(idx + 4);
            resolve();
          }
        }
        while (upgraded && raw.length >= 2) {
          let len = raw[1] & 0x7f;
          let off = 2;
          if (len === 126) {
            if (raw.length < 4) break;
            len = raw.readUInt16BE(2);
            off = 4;
          }
          if (raw.length < off + len) break;
          const payload = raw.subarray(off, off + len);
          raw = raw.subarray(off + len);
          const msg = JSON.parse(payload.toString("utf8"));
          if (msg.type === "p2p_punch_req") {
            punchSeen = msg;
            const rep = Buffer.from(
              JSON.stringify({
                type: "p2p_punch_res",
                reqId: msg.reqId,
                ok: true,
                sessionId: msg.offer.sessionId,
                candidates: [{ ip: "192.168.66.50", port: 54321, kind: "lan" }],
                natType: "cone",
                natDelta: 0,
                httpPort: 3000,
                rtspPort: 8554,
              }),
              "utf8"
            );
            const mask = crypto.randomBytes(4);
            const hdr = Buffer.alloc(rep.length < 126 ? 2 : 4);
            hdr[0] = 0x81;
            if (rep.length < 126) hdr[1] = 0x80 | rep.length;
            else {
              hdr[1] = 0x80 | 126;
              hdr.writeUInt16BE(rep.length, 2);
            }
            const m = Buffer.alloc(rep.length);
            for (let i = 0; i < rep.length; i++) m[i] = rep[i] ^ mask[i & 3];
            sock.write(Buffer.concat([hdr, mask, m]));
          }
        }
      });
    });

    const pRes = await reqJson(`${httpBase}/api/nvr/mobile/p2p-punch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bearer}` },
      body: {
        device_uid: devUid,
        peer_candidates: [{ ip: "203.0.113.5", port: 41234, kind: "srflx" }],
        nat_type: "cone",
        nat_delta: 0,
      },
    });
    assert.equal(pRes.status, 200);
    assert.equal(pRes.json.ok, true);
    assert.equal(pRes.json.mode, "p2p_udp");
    assert.equal(pRes.json.session_key.length, 64);
    assert.equal(pRes.json.nvr_candidates[0].port, 54321);
    assert.deepEqual(pRes.json.lan_ips, ["192.168.66.50", "192.168.1.100"]);
    assert.equal(punchSeen.offer.peerCandidates[0].ip, "203.0.113.5");
    sock.destroy();
  } finally {
    await app.stop().catch(() => {});
    if (origBootstrap === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP;
    else process.env.VIGIL_AUTO_BOOTSTRAP = origBootstrap;
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
