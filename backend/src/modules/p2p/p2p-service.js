import crypto from "node:crypto";
import dgram from "node:dgram";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { sha256Hex } from "../../security/crypto-vault.js";
import { signRs256Jwt, verifyRs256Jwt } from "../../security/jwt-authority.js";
import { isLicenseEffectiveActive } from "../licensing/licensing-service.js";

const STUN_MAGIC_COOKIE = 0x2112a442;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/**
 * Minimal RFC 5389 STUN Binding responder for NAT address discovery + WebSocket ICE Broker + Coturn HMAC credentials.
 */
export function createP2pService({ store, secrets, deviceFleet, stunHost = "127.0.0.1", stunPort = 0 }) {
  // Zero-cloud-bandwidth policy: media relay is OFF unless explicitly enabled (VIGIL_ALLOW_MEDIA_RELAY=1).
  // Remote access relies on direct P2P (LAN / IPv6 / UPnP / PCP / NAT-PMP / hole punching).
  const isMediaRelayEnabled = () => process.env.VIGIL_ALLOW_MEDIA_RELAY === "1";
  let stunSocket = null;
  let boundStunPort = stunPort;
  const signalingRooms = new Map(); // sessionId -> Set<{ socket, claims }>
  const nvrUplinks = new Map(); // deviceUid -> { socket, claims, connectedAt, pending: Map }
  const relaySessions = new Map(); // relaySid -> { user, deviceUid, devId, orgId, acl, expiresAt }

  function issueTurnCredentials(deviceUid, ttlSec = 600) {
    const expiry = Math.floor(Date.now() / 1000) + ttlSec;
    const username = `${expiry}:${deviceUid}`;
    const credential = crypto.createHmac("sha1", secrets.turnSecret).update(username).digest("base64");
    const host = process.env.VIGIL_PUBLIC_HOST || stunHost || "127.0.0.1";
    const port = boundStunPort || Number(process.env.VIGIL_STUN_PORT || 3478);
    const iceServers = [{ urls: [`stun:${host}:${port}`] }];
    if (isMediaRelayEnabled()) {
      iceServers.push({
        urls: [`turn:${host}:${port}?transport=udp`, `turns:${host}:${port}?transport=tcp`],
        username,
        credential,
      });
    }
    return {
      iceServers,
      expiresAt: new Date(expiry * 1000).toISOString(),
    };
  }

  function mintStreamTicket(actor, { deviceId, channel = "1", mode = "live", verificationCode = "" }, ip = "") {
    const dev = store.state.devices.find((d) => d.id === deviceId);
    if (!dev) return { status: 404, error: "Device not found." };
    const permKey = mode === "playback" ? "can_playback" : "can_live";
    if (!deviceFleet.userHasDevicePermission(actor, dev, permKey)) {
      appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "p2p_stream_denied", targetRef: dev.device_uid, outcome: "denied" });
      return { status: 403, error: `Permission '${permKey}' denied for this device.` };
    }
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (lic && !isLicenseEffectiveActive(lic)) {
      const st = String(lic.status || "").toLowerCase() === "active" ? "expired" : lic.status;
      return { status: 403, error: `Device license is ${st}.` };
    }
    if (dev.stream_enc_hash && sha256Hex(String(verificationCode || "")) !== dev.stream_enc_hash) {
      return { status: 403, error: "Invalid device stream encryption verification code." };
    }

    const sessionId = crypto.randomUUID();
    const ticket = signRs256Jwt(
      {
        iss: "vigil-portal",
        typ: "p2p_ws",
        sid: sessionId,
        sub: actor.id,
        org_id: dev.org_id,
        device_id: dev.id,
        device_uid: dev.device_uid,
        channel: String(channel || "1"),
        mode,
      },
      secrets.jwt.privateKeyPem,
      { kid: secrets.jwt.kid, expiresInSec: 300 }
    );
    const ice = issueTurnCredentials(dev.device_uid, 600);
    store.state.p2p_sessions.push({
      id: sessionId,
      org_id: dev.org_id,
      user_id: actor.id,
      device_id: dev.id,
      device_uid: dev.device_uid,
      mode,
      created_at: new Date().toISOString(),
    });
    if (store.state.p2p_sessions.length > 500) {
      store.state.p2p_sessions.splice(0, store.state.p2p_sessions.length - 500);
    }
    appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "p2p_ticket_mint", targetRef: dev.device_uid, outcome: "success", details: { mode, channel } });
    return {
      status: 200,
      data: {
        ok: true,
        sessionId,
        ticket,
        uplinkMode: dev.uplink_mode,
        lanHint: dev.lan_ip ? { ip: dev.lan_ip, port: dev.web_port } : null,
        ...ice,
      },
    };
  }

  function buildStunBindingResponse(reqBuf, rinfo) {
    if (!Buffer.isBuffer(reqBuf) || reqBuf.length < 20) return null;
    const msgType = reqBuf.readUInt16BE(0);
    const magic = reqBuf.readUInt32BE(4);
    if (msgType !== 0x0001 || magic !== STUN_MAGIC_COOKIE) return null;

    const txId = reqBuf.subarray(8, 20);
    const parts = String(rinfo.address || "127.0.0.1").replace(/^::ffff:/, "").split(".").map((n) => Number(n) & 0xff);
    const ipv4 = parts.length === 4 ? Buffer.from(parts) : Buffer.from([127, 0, 0, 1]);

    // Attribute XOR-MAPPED-ADDRESS (0x0020): type(2) len(2) zero(1) family(1=IPv4) xport(2) xip(4) = 12 bytes
    const attr = Buffer.alloc(12);
    attr.writeUInt16BE(0x0020, 0);
    attr.writeUInt16BE(8, 2);
    attr.writeUInt8(0x00, 4);
    attr.writeUInt8(0x01, 5);
    attr.writeUInt16BE(rinfo.port ^ (STUN_MAGIC_COOKIE >>> 16), 6);
    const cookieBuf = Buffer.alloc(4);
    cookieBuf.writeUInt32BE(STUN_MAGIC_COOKIE, 0);
    for (let i = 0; i < 4; i++) {
      attr[8 + i] = ipv4[i] ^ cookieBuf[i];
    }

    const resp = Buffer.alloc(20 + attr.length);
    resp.writeUInt16BE(0x0101, 0); // Binding Success Response
    resp.writeUInt16BE(attr.length, 2);
    resp.writeUInt32BE(STUN_MAGIC_COOKIE, 4);
    txId.copy(resp, 8);
    attr.copy(resp, 20);
    return resp;
  }

  async function startStunServer(port = stunPort, host = "0.0.0.0") {
    if (stunSocket) return boundStunPort;
    stunSocket = dgram.createSocket("udp4");
    stunSocket.on("message", (msg, rinfo) => {
      const resp = buildStunBindingResponse(msg, rinfo);
      if (resp) stunSocket.send(resp, rinfo.port, rinfo.address, () => {});
    });
    await new Promise((resolve, reject) => {
      stunSocket.once("error", reject);
      stunSocket.bind(port, host, () => {
        boundStunPort = stunSocket.address().port;
        resolve();
      });
    });
    return boundStunPort;
  }

  function stopStunServer() {
    if (stunSocket) {
      try { stunSocket.close(); } catch {}
      stunSocket = null;
    }
    for (const room of signalingRooms.values()) {
      for (const peer of room) {
        try { peer.socket.destroy(); } catch {}
      }
    }
    signalingRooms.clear();
    for (const up of nvrUplinks.values()) {
      for (const p of up.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new Error("Portal shutting down"));
      }
      up.pending.clear();
      try { up.socket.destroy(); } catch {}
    }
    nvrUplinks.clear();
    relaySessions.clear();
  }

  function encodeWsFrame(opcode, payloadBuf) {
    const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(String(payloadBuf), "utf8");
    const len = payload.length;
    if (len < 126) {
      return Buffer.concat([Buffer.from([0x80 | opcode, len]), payload]);
    }
    if (len <= 65535) {
      const hdr = Buffer.alloc(4);
      hdr[0] = 0x80 | opcode;
      hdr[1] = 126;
      hdr.writeUInt16BE(len, 2);
      return Buffer.concat([hdr, payload]);
    }
    const hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
    return Buffer.concat([hdr, payload]);
  }

  function encodeWsTextFrame(text) {
    return encodeWsFrame(0x1, Buffer.from(String(text), "utf8"));
  }

  function readWsFrames(buf, onFrame, onError, maxFrameBytes = 16 * 1024 * 1024, fragState = { opcode: 0, chunks: [] }) {
    while (buf.length >= 2) {
      const fin = Boolean(buf[0] & 0x80);
      const opcode = buf[0] & 0x0f;
      const masked = Boolean(buf[1] & 0x80);
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) break;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) break;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > BigInt(maxFrameBytes)) {
          onError(new Error("Frame too large"));
          return Buffer.alloc(0);
        }
        len = Number(bigLen);
        offset = 10;
      }
      if (len > maxFrameBytes) {
        onError(new Error("Frame too large"));
        return Buffer.alloc(0);
      }
      const need = offset + (masked ? 4 : 0) + len;
      if (buf.length < need) break;
      const mask = masked ? buf.subarray(offset, offset + 4) : null;
      const payload = Buffer.from(buf.subarray(offset + (masked ? 4 : 0), need));
      buf = buf.subarray(need);
      if (mask) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      }
      if (opcode >= 0x8) {
        onFrame(opcode, payload);
        continue;
      }
      if (opcode !== 0x0) {
        if (!fin) {
          fragState.opcode = opcode;
          fragState.chunks = [payload];
          continue;
        }
        fragState.opcode = 0;
        fragState.chunks = [];
        onFrame(opcode, payload);
      } else {
        if (!fragState.opcode) continue;
        fragState.chunks.push(payload);
        const total = fragState.chunks.reduce((s, c) => s + c.length, 0);
        if (total > maxFrameBytes) {
          fragState.opcode = 0;
          fragState.chunks = [];
          onError(new Error("Fragmented frame too large"));
          return Buffer.alloc(0);
        }
        if (fin) {
          const assembled = Buffer.concat(fragState.chunks);
          const fullOp = fragState.opcode;
          fragState.opcode = 0;
          fragState.chunks = [];
          onFrame(fullOp, assembled);
        }
      }
    }
    return buf;
  }

  function isNvrUplinkConnected(deviceUid) {
    const key = String(deviceUid || "").trim().toUpperCase();
    const up = nvrUplinks.get(key);
    return Boolean(up && !up.socket.destroyed);
  }

  function pushEventToNvr(deviceUid, eventObj) {
    const key = String(deviceUid || "").trim().toUpperCase();
    const up = nvrUplinks.get(key);
    if (!up || up.socket.destroyed) return false;
    try {
      up.socket.write(encodeWsTextFrame(JSON.stringify(eventObj)));
      return true;
    } catch {
      return false;
    }
  }

  function proxyHttpOverUplink(deviceUid, { method = "GET", subPath = "/", headers = {}, bodyBuf = Buffer.alloc(0), vigilUser = null, timeoutMs = 28_000 }) {
    const key = String(deviceUid || "").trim().toUpperCase();
    const up = nvrUplinks.get(key);
    if (!up || up.socket.destroyed) {
      return Promise.reject(new Error(`NVR ${key} is not connected to Vigil Cloud relay uplink.`));
    }
    if (up.pending.size >= 128) {
      return Promise.reject(new Error("NVR relay queue saturated; try again shortly."));
    }
    const reqId = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        up.pending.delete(reqId);
        reject(new Error("NVR relay request timed out"));
      }, timeoutMs);
      up.pending.set(reqId, { resolve, reject, timer });
      try {
        const msg = {
          type: "http_req",
          reqId,
          method,
          path: subPath,
          headers,
          bodyB64: bodyBuf.length ? bodyBuf.toString("base64") : "",
          vigilUser,
        };
        up.socket.write(encodeWsTextFrame(JSON.stringify(msg)));
      } catch (err) {
        clearTimeout(timer);
        up.pending.delete(reqId);
        reject(err);
      }
    });
  }

  function mintRelaySession(actor, dev, acl = null) {
    const now = Date.now();
    for (const [k, v] of relaySessions.entries()) {
      if (v.expiresAt <= now) relaySessions.delete(k);
    }
    if (relaySessions.size >= 1000) {
      const oldest = relaySessions.keys().next().value;
      if (oldest) relaySessions.delete(oldest);
    }
    const rsid = `rsid_${crypto.randomBytes(24).toString("base64url")}`;
    relaySessions.set(rsid, {
      rsid,
      user: {
        id: actor.id,
        email: actor.email,
        name: actor.full_name,
        role: actor.role,
        org_id: actor.org_id,
      },
      deviceUid: dev.device_uid,
      devId: dev.id,
      orgId: dev.org_id,
      acl,
      expiresAt: now + 15 * 60_000,
      maxExpiresAt: now + 6 * 3600_000,
    });
    return rsid;
  }

  function resolveRelaySession(rsid) {
    const sess = relaySessions.get(String(rsid || "").trim());
    if (!sess) return null;
    const now = Date.now();
    if (now > sess.expiresAt || (sess.maxExpiresAt && now > sess.maxExpiresAt)) {
      relaySessions.delete(sess.rsid);
      return null;
    }
    const liveUser = store.state.portal_users.find((u) => u.id === sess.user?.id);
    if (!liveUser || liveUser.status !== "active") {
      relaySessions.delete(sess.rsid);
      return null;
    }
    sess.expiresAt = Math.min(sess.maxExpiresAt || (now + 6 * 3600_000), now + 15 * 60_000);
    return sess;
  }

  function bootstrapMobileP2p(actor, { deviceUid, verificationCode = "" }, ip = "", { publicBaseUrl = "" } = {}) {
    const cleanUid = String(deviceUid || "").trim().toUpperCase();
    const dev = store.state.devices.find((d) => d.device_uid === cleanUid);
    if (!dev) return { status: 404, error: "Device not found." };
    const perm = mintStreamTicket(actor, { deviceId: dev.id, channel: "1", mode: "live", verificationCode }, ip);
    if (perm.status !== 200) return perm;

    const nowMs = Date.now();
    const shareRec = store.assertRecordScope(dev, actor)
      ? null
      : store.state.resource_shares.find((s) => s.device_id === dev.id && s.grantee_user_id === actor.id && !s.revoked_at && Date.parse(s.expires_at) > nowMs);
    const acl = shareRec
      ? {
          allowed_channels: shareRec.allowed_channels || ["*"],
          can_playback: Boolean(shareRec.can_playback),
          can_ptz: Boolean(shareRec.can_ptz),
          can_export: Boolean(shareRec.can_export),
        }
      : null;

    const allowRelay = isMediaRelayEnabled();
    const relaySid = allowRelay ? mintRelaySession(actor, dev, acl) : "";
    const relayConnected = isNvrUplinkConnected(dev.device_uid);
    const baseHttps = (publicBaseUrl || `https://${process.env.VIGIL_PUBLIC_HOST || "vigil.absnet.in"}`).replace(/\/+$/, "");
    return {
      status: 200,
      data: {
        ok: true,
        mode: allowRelay ? (relayConnected ? "vigil_relay" : "vigil_p2p") : "p2p_only",
        media_relay_disabled: !allowRelay,
        relay_connected: relayConnected,
        control_url: baseHttps,
        ws_url: `${baseHttps.replace(/^http/i, "ws")}/ws/p2p`,
        relay_base_url: allowRelay ? `${baseHttps}/api/nvr/relay/${encodeURIComponent(dev.device_uid)}` : "",
        relay_stream_base: allowRelay ? `${baseHttps}/api/nvr/r/${encodeURIComponent(relaySid)}` : "",
        relay_sid: relaySid,
        device_uid: dev.device_uid,
        lan_ip: dev.lan_ip || "",
        lan_ips: Array.isArray(dev.telemetry_json?.lan_ips)
          ? dev.telemetry_json.lan_ips
          : (dev.lan_ip ? [dev.lan_ip] : []),
        vpn_ip: dev.vpn_ip || "",
        web_port: Number(dev.web_port || 3443),
        scheme: dev.telemetry_json?.scheme || "https",
        tls_fingerprint: dev.telemetry_json?.tls_fingerprint || "",
        ticket: perm.data.ticket,
        sessionId: perm.data.sessionId,
        iceServers: perm.data.iceServers,
      },
    };
  }

  async function punchMobileP2p(actor, { deviceUid, verificationCode = "", peerCandidates = [], natType = "unknown", natDelta = 0 } = {}, ip = "") {
    const cleanUid = String(deviceUid || "").trim().toUpperCase();
    const dev = store.state.devices.find((d) => d.device_uid === cleanUid);
    if (!dev) return { status: 404, error: "Device not found." };
    const perm = mintStreamTicket(actor, { deviceId: dev.id, channel: "1", mode: "live", verificationCode }, ip);
    if (perm.status !== 200) return perm;

    const up = nvrUplinks.get(cleanUid);
    if (!up || up.socket.destroyed) {
      return { status: 503, error: `NVR ${cleanUid} is not connected to Vigil signaling uplink.` };
    }

    const sessionId = perm.data.sessionId;
    const sessionKey = crypto.randomBytes(32).toString("hex");
    const reqId = crypto.randomUUID();

    const reply = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        up.pending.delete(reqId);
        reject(new Error("NVR P2P punch signaling timed out"));
      }, 6500);
      up.pending.set(reqId, { resolve, reject, timer });
      try {
        up.socket.write(
          encodeWsTextFrame(
            JSON.stringify({
              type: "p2p_punch_req",
              reqId,
              offer: {
                sessionId,
                sessionKey,
                peerCandidates: Array.isArray(peerCandidates) ? peerCandidates.slice(0, 24) : [],
                natType: String(natType || "unknown"),
                natDelta: Number(natDelta || 0),
                ttlSec: 900,
              },
            })
          )
        );
      } catch (err) {
        clearTimeout(timer);
        up.pending.delete(reqId);
        reject(err);
      }
    }).catch((err) => ({ ok: false, error: err?.message || "NVR P2P punch failed" }));

    if (!reply?.ok) {
      return { status: 502, error: reply?.error || "NVR rejected P2P punch." };
    }

    const lanIps = Array.isArray(dev.telemetry_json?.lan_ips)
      ? dev.telemetry_json.lan_ips
      : (dev.lan_ip ? [dev.lan_ip] : []);
    return {
      status: 200,
      data: {
        ok: true,
        mode: "p2p_udp",
        device_uid: dev.device_uid,
        session_id: sessionId,
        session_key: sessionKey,
        nvr_candidates: Array.isArray(reply.candidates) ? reply.candidates : [],
        nvr_nat_type: String(reply.natType || "unknown"),
        nvr_nat_delta: Number(reply.natDelta || 0),
        http_port: Number(reply.httpPort || 3000),
        rtsp_port: Number(reply.rtspPort || 8554),
        upnp_mapped: Boolean(reply.upnpMapped),
        lan_ip: dev.lan_ip || "",
        lan_ips: lanIps,
        vpn_ip: dev.vpn_ip || "",
        web_port: Number(dev.web_port || 3443),
      },
    };
  }

  function handleWebSocketUpgrade(req, socket, headUrl) {
    const key = req.headers["sec-websocket-key"];
    const ticket = headUrl.searchParams.get("ticket") || "";
    if (!key || !ticket) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    let claims;
    try {
      claims = verifyRs256Jwt(ticket, secrets.jwt.publicKeyPem);
    } catch {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    if (claims.typ !== "p2p_ws" && claims.typ !== "nvr_uplink") {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    const accept = crypto.createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n")
    );

    if (claims.typ === "nvr_uplink") {
      const devUid = String(claims.device_uid || "").trim().toUpperCase();
      const prev = nvrUplinks.get(devUid);
      if (prev && prev.socket !== socket) {
        for (const p of prev.pending.values()) {
          clearTimeout(p.timer);
          p.reject(new Error("Superseded by newer NVR uplink"));
        }
        prev.pending.clear();
        try { prev.socket.destroy(); } catch {}
      }
      const uplink = { socket, claims, devUid, connectedAt: Date.now(), lastRxAt: Date.now(), pending: new Map() };
      nvrUplinks.set(devUid, uplink);
      const dev = store.state.devices.find((d) => d.device_uid === devUid);
      if (dev) {
        dev.online = true;
        dev.last_heartbeat_at = new Date().toISOString();
        store.markDirty("devices");
      }

      const fragState = { opcode: 0, chunks: [] };
      let buf = Buffer.alloc(0);
      const uplinkWatchdog = setInterval(() => {
        if (socket.destroyed || nvrUplinks.get(devUid) !== uplink) {
          clearInterval(uplinkWatchdog);
          return;
        }
        if (Date.now() - uplink.lastRxAt > 90_000) {
          try { socket.destroy(); } catch {}
          return;
        }
        try { socket.write(encodeWsFrame(0x9, Buffer.from("vp-ka"))); } catch {}
      }, 30_000);
      uplinkWatchdog.unref?.();

      socket.on("data", (chunk) => {
        uplink.lastRxAt = Date.now();
        if (buf.length + chunk.length > 18 * 1024 * 1024) {
          try { socket.destroy(); } catch {}
          return;
        }
        buf = Buffer.concat([buf, chunk]);
        buf = readWsFrames(
          buf,
          (opcode, payload) => {
            if (opcode === 0xA) return;
            if (opcode === 0x8) {
              socket.end();
              return;
            }
            if (opcode === 0x9) {
              try { socket.write(encodeWsFrame(0xA, payload)); } catch {}
              return;
            }
            if (opcode === 0x1 || opcode === 0x2) {
              try {
                const msg = JSON.parse(payload.toString("utf8"));
                if (msg?.type === "http_res" && msg.reqId && uplink.pending.has(msg.reqId)) {
                  const p = uplink.pending.get(msg.reqId);
                  uplink.pending.delete(msg.reqId);
                  clearTimeout(p.timer);
                  p.resolve({
                    status: Number(msg.status || 200),
                    headers: msg.headers && typeof msg.headers === "object" ? msg.headers : {},
                    body: msg.bodyB64 ? Buffer.from(msg.bodyB64, "base64") : Buffer.alloc(0),
                  });
                } else if (msg?.type === "p2p_punch_res" && msg.reqId && uplink.pending.has(msg.reqId)) {
                  const p = uplink.pending.get(msg.reqId);
                  uplink.pending.delete(msg.reqId);
                  clearTimeout(p.timer);
                  p.resolve(msg);
                }
              } catch {}
            }
          },
          () => { try { socket.destroy(); } catch {} },
          16 * 1024 * 1024,
          fragState
        );
      });
      const cleanupUplink = () => {
        clearInterval(uplinkWatchdog);
        if (nvrUplinks.get(devUid) === uplink) {
          nvrUplinks.delete(devUid);
          const d = store.state.devices.find((x) => x.device_uid === devUid);
          if (d && d.online) {
            d.online = false;
            store.markDirty("devices");
          }
        }
        for (const p of uplink.pending.values()) {
          clearTimeout(p.timer);
          p.reject(new Error("NVR uplink disconnected"));
        }
        uplink.pending.clear();
      };
      socket.on("close", cleanupUplink);
      socket.on("error", cleanupUplink);
      return;
    }

    const roomId = claims.sid;
    if (!signalingRooms.has(roomId)) signalingRooms.set(roomId, new Set());
    const peer = { socket, claims };
    signalingRooms.get(roomId).add(peer);

    const sigFrag = { opcode: 0, chunks: [] };
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      if (buf.length + chunk.length > 128 * 1024) {
        try { socket.destroy(); } catch {}
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      buf = readWsFrames(
        buf,
        (opcode, payload) => {
          if (opcode === 0x8) {
            socket.end();
            return;
          }
          if (opcode === 0x9) {
            try { socket.write(encodeWsFrame(0xA, payload)); } catch {}
            return;
          }
          if (opcode === 0x1) {
            const text = payload.toString("utf8").slice(0, 16_384);
            const room = signalingRooms.get(roomId);
            if (room) {
              const frame = encodeWsTextFrame(text);
              for (const other of room) {
                if (other !== peer && !other.socket.destroyed) other.socket.write(frame);
              }
            }
          }
        },
        () => { try { socket.destroy(); } catch {} },
        64 * 1024,
        sigFrag
      );
    });

    const cleanup = () => {
      const room = signalingRooms.get(roomId);
      if (room) {
        room.delete(peer);
        if (room.size === 0) signalingRooms.delete(roomId);
      }
    };
    socket.on("close", cleanup);
    socket.on("error", cleanup);
  }

  return {
    mintStreamTicket,
    issueTurnCredentials,
    buildStunBindingResponse,
    startStunServer,
    stopStunServer,
    handleWebSocketUpgrade,
    isNvrUplinkConnected,
    pushEventToNvr,
    proxyHttpOverUplink,
    mintRelaySession,
    resolveRelaySession,
    bootstrapMobileP2p,
    punchMobileP2p,
    getStunPort: () => boundStunPort,
  };
}
