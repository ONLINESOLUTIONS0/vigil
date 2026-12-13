import crypto from "node:crypto";
import dgram from "node:dgram";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { sha256Hex } from "../../security/crypto-vault.js";
import { signRs256Jwt, verifyRs256Jwt } from "../../security/jwt-authority.js";

const STUN_MAGIC_COOKIE = 0x2112a442;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/**
 * Minimal RFC 5389 STUN Binding responder for NAT address discovery + WebSocket ICE Broker + Coturn HMAC credentials.
 */
export function createP2pService({ store, secrets, deviceFleet, stunHost = "127.0.0.1", stunPort = 0 }) {
  let stunSocket = null;
  let boundStunPort = stunPort;
  const signalingRooms = new Map(); // sessionId -> Set<{ ws, role, orgId, deviceUid }>

  function issueTurnCredentials(deviceUid, ttlSec = 600) {
    const expiry = Math.floor(Date.now() / 1000) + ttlSec;
    const username = `${expiry}:${deviceUid}`;
    const credential = crypto.createHmac("sha1", secrets.turnSecret).update(username).digest("base64");
    const host = process.env.VIGIL_PUBLIC_HOST || stunHost || "127.0.0.1";
    const port = boundStunPort || Number(process.env.VIGIL_STUN_PORT || 3478);
    return {
      iceServers: [
        { urls: [`stun:${host}:${port}`] },
        { urls: [`turn:${host}:${port}?transport=udp`, `turns:${host}:${port}?transport=tcp`], username, credential },
      ],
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
    if (lic && lic.status !== "active") {
      return { status: 403, error: `Device license is ${lic.status}.` };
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
  }

  function encodeWsTextFrame(text) {
    const payload = Buffer.from(String(text), "utf8");
    const len = payload.length;
    if (len < 126) {
      return Buffer.concat([Buffer.from([0x81, len]), payload]);
    }
    const hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
    return Buffer.concat([hdr, payload]);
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
      claims = verifyRs256Jwt(ticket, secrets.jwt.publicKeyPem, { expectedTyp: "p2p_ws" });
    } catch {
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

    const roomId = claims.sid;
    if (!signalingRooms.has(roomId)) signalingRooms.set(roomId, new Set());
    const peer = { socket, claims };
    signalingRooms.get(roomId).add(peer);

    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = Boolean(buf[1] & 0x80);
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          socket.destroy();
          return;
        }
        const need = offset + (masked ? 4 : 0) + len;
        if (buf.length < need) return;
        const mask = masked ? buf.subarray(offset, offset + 4) : null;
        const payload = Buffer.from(buf.subarray(offset + (masked ? 4 : 0), need));
        buf = buf.subarray(need);
        if (opcode === 0x8) {
          socket.end();
          return;
        }
        if (mask) {
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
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
      }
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
    getStunPort: () => boundStunPort,
  };
}
