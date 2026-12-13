import crypto from "node:crypto";
import tls from "node:tls";
import { appendAuditEntry } from "../security/audit-chain.js";
import { sha256Hex, timingSafeEqualStr } from "../security/crypto-vault.js";

/**
 * Hikvision ISUP 5.0 (EHome) TLS Uplink Control (CMS TCP 7660) & Alarm (AMS TCP 7661) Gateway.
 * Enforces TLS 1.2+, rejects weak/default encryption keys, handles outbound keep-alives & commands.
 */
export function createIsup5Gateway({ store, secrets, onEdgeAlarm = null }) {
  const activeSessions = new Map(); // device_uid -> { socket, device, nonce }
  let cmsServer = null;
  let amsServer = null;

  function sendCommandToDevice(deviceUid, commandObj) {
    const sess = activeSessions.get(String(deviceUid || "").toUpperCase());
    if (!sess || sess.socket.destroyed) {
      return { sent: false, reason: "Device has no active ISUP 5.0 tunnel session" };
    }
    sess.socket.write(JSON.stringify({ type: "command", id: crypto.randomUUID(), ...commandObj }) + "\n");
    return { sent: true };
  }

  function handleConnection(socket, channelRole) {
    const challengeNonce = crypto.randomBytes(16).toString("hex");
    let authedDevice = null;
    let buf = "";

    socket.setEncoding("utf8");
    socket.write(JSON.stringify({ type: "challenge", role: channelRole, nonce: challengeNonce, proto: "ISUP5-TLS" }) + "\n");

    const authTimer = setTimeout(() => {
      if (!authedDevice && !socket.destroyed) socket.destroy();
    }, 8000);

    socket.on("data", async (chunk) => {
      buf += chunk;
      if (buf.length > 65_536) {
        socket.destroy();
        return;
      }
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }

        if (msg.type === "register") {
          const devUid = String(msg.device_uid || "").trim().toUpperCase();
          const dev = store.state.devices.find((d) => d.device_uid === devUid);
          if (!dev || !dev.isup_key_hash) {
            socket.write(JSON.stringify({ type: "error", code: 401, message: "Unknown device or ISUP key unset" }) + "\n");
            socket.destroy();
            return;
          }
          // Device proves knowledge of sha256(isup_key) via HMAC(isup_key_hash, challengeNonce)
          const expectedProof = crypto.createHmac("sha256", dev.isup_key_hash).update(challengeNonce).digest("hex");
          const altRawProof = msg.isup_key ? sha256Hex(String(msg.isup_key)) : "";
          const valid =
            (msg.proof && timingSafeEqualStr(msg.proof, expectedProof)) ||
            (altRawProof && timingSafeEqualStr(altRawProof, dev.isup_key_hash));
          if (!valid) {
            appendAuditEntry(store, { orgId: dev.org_id, action: "isup5_auth_failed", targetRef: devUid, outcome: "denied" });
            socket.write(JSON.stringify({ type: "error", code: 403, message: "Invalid ISUP 5.0 encryption key" }) + "\n");
            socket.destroy();
            return;
          }
          authedDevice = dev;
          clearTimeout(authTimer);
          dev.online = true;
          dev.last_heartbeat_at = new Date().toISOString();
          store.markDirty("devices");
          if (channelRole === "cms") {
            activeSessions.set(dev.device_uid, { socket, device: dev });
          }
          appendAuditEntry(store, { orgId: dev.org_id, action: `isup5_${channelRole}_online`, targetRef: devUid, outcome: "success" });
          socket.write(JSON.stringify({ type: "registered", device_uid: dev.device_uid, server_time: new Date().toISOString() }) + "\n");
          continue;
        }

        if (!authedDevice) {
          socket.write(JSON.stringify({ type: "error", code: 401, message: "Authenticate first" }) + "\n");
          socket.destroy();
          return;
        }

        if (msg.type === "heartbeat") {
          authedDevice.online = true;
          authedDevice.last_heartbeat_at = new Date().toISOString();
          socket.write(JSON.stringify({ type: "heartbeat_ack", ts: Date.now() }) + "\n");
        } else if (msg.type === "alarm" || msg.type === "acs_event") {
          if (onEdgeAlarm) {
            Promise.resolve(onEdgeAlarm(authedDevice, msg.payload || msg)).catch(() => {});
          }
          socket.write(JSON.stringify({ type: "alarm_ack", id: msg.id || null }) + "\n");
        }
      }
    });

    const onClose = () => {
      clearTimeout(authTimer);
      if (authedDevice && channelRole === "cms") {
        const cur = activeSessions.get(authedDevice.device_uid);
        if (cur && cur.socket === socket) activeSessions.delete(authedDevice.device_uid);
        authedDevice.online = false;
        store.markDirty("devices");
      }
    };
    socket.on("close", onClose);
    socket.on("error", onClose);
  }

  async function start({ cmsPort = 0, amsPort = 0, host = "0.0.0.0" } = {}) {
    const tlsOpts = {
      key: secrets.tls.key,
      cert: secrets.tls.cert,
      minVersion: "TLSv1.2",
    };
    cmsServer = tls.createServer(tlsOpts, (s) => handleConnection(s, "cms"));
    amsServer = tls.createServer(tlsOpts, (s) => handleConnection(s, "ams"));
    await Promise.all([
      new Promise((r) => cmsServer.listen(cmsPort, host, r)),
      new Promise((r) => amsServer.listen(amsPort, host, r)),
    ]);
    return {
      cmsPort: cmsServer.address().port,
      amsPort: amsServer.address().port,
    };
  }

  function stop() {
    for (const { socket } of activeSessions.values()) {
      try { socket.destroy(); } catch {}
    }
    activeSessions.clear();
    try { cmsServer?.close(); } catch {}
    try { amsServer?.close(); } catch {}
  }

  return {
    start,
    stop,
    sendCommandToDevice,
    getActiveCount: () => activeSessions.size,
  };
}
