import crypto from "node:crypto";
import dgram from "node:dgram";
import { appendAuditEntry } from "../security/audit-chain.js";

/**
 * Video Door Phone (VDP) SIP Signaling Registrar, INVITE Router & Authenticated Call-Leg Gate.
 * Blocks raw unauthenticated DTMF door unlock; requires active SIP call leg or authenticated HTTPS session.
 */
export function createVdpSipGateway({ store, onDoorUnlockRequest = null }) {
  const registrations = new Map(); // sipExtension -> { deviceId, orgId, ip, port, expiresAt }
  const activeCalls = new Map();   // callId -> { orgId, doorId, callerExt, calleeExt, state, startedAt }
  let udpSock = null;
  let boundPort = 0;

  function parseSipHeaders(raw) {
    const text = String(raw || "");
    const lines = text.split(/\r?\n/);
    const startLine = lines[0] || "";
    const headers = {};
    for (let i = 1; i < lines.length; i++) {
      if (!lines[i]) break;
      const col = lines[i].indexOf(":");
      if (col > 0) {
        headers[lines[i].slice(0, col).trim().toLowerCase()] = lines[i].slice(col + 1).trim();
      }
    }
    return { startLine, headers };
  }

  function extractSipUriUser(headerVal) {
    const m = String(headerVal || "").match(/sip:([^@>;\s]+)@/i);
    return m ? m[1] : "";
  }

  function buildSipResponse(code, reason, reqHeaders) {
    return [
      `SIP/2.0 ${code} ${reason}`,
      `Via: ${reqHeaders.via || "SIP/2.0/UDP 127.0.0.1"}`,
      `From: ${reqHeaders.from || "<sip:unknown@vigil.local>"}`,
      `To: ${reqHeaders.to || "<sip:unknown@vigil.local>"}`,
      `Call-ID: ${reqHeaders["call-id"] || crypto.randomUUID()}`,
      `CSeq: ${reqHeaders.cseq || "1 INVITE"}`,
      "Content-Length: 0",
      "",
      "",
    ].join("\r\n");
  }

  function processSipPacket(rawText, rinfo) {
    const nowMs = Date.now();
    for (const [k, v] of registrations.entries()) {
      if (nowMs > v.expiresAt) registrations.delete(k);
    }
    const { startLine, headers } = parseSipHeaders(rawText);
    const method = startLine.split(" ")[0]?.toUpperCase() || "";
    const callId = headers["call-id"] || crypto.randomUUID();

    if (method === "REGISTER") {
      const ext = extractSipUriUser(headers.from || headers.to);
      const door = store.state.access_doors.find((d) => d.sip_extension && d.sip_extension === ext);
      if (!door) {
        return buildSipResponse(403, "Unknown VDP Extension", headers);
      }
      registrations.set(ext, {
        deviceId: door.device_id,
        doorId: door.id,
        orgId: door.org_id,
        ip: rinfo.address,
        port: rinfo.port,
        expiresAt: Date.now() + 300_000,
      });
      return buildSipResponse(200, "OK", headers);
    }

    if (method === "INVITE") {
      const callerExt = extractSipUriUser(headers.from);
      const calleeExt = extractSipUriUser(headers.to);
      const reg = registrations.get(callerExt);
      if (!reg || nowMs > reg.expiresAt) {
        registrations.delete(callerExt);
        return buildSipResponse(403, "Unregistered Door Station", headers);
      }
      if (reg.ip && reg.ip !== rinfo.address) {
        return buildSipResponse(403, "Source IP Mismatch", headers);
      }
      if (activeCalls.size >= 500) {
        const oldest = activeCalls.keys().next().value;
        if (oldest) activeCalls.delete(oldest);
      }
      activeCalls.set(callId, {
        callId,
        orgId: reg.orgId,
        doorId: reg.doorId,
        deviceId: reg.deviceId,
        callerExt,
        calleeExt,
        state: "ringing",
        startedAt: new Date().toISOString(),
      });
      store.state.vdp_calls.unshift({
        id: callId,
        org_id: reg.orgId,
        device_id: reg.deviceId,
        door_id: reg.doorId,
        caller_ext: callerExt,
        callee_ext: calleeExt,
        status: "ring",
        started_at: new Date().toISOString(),
      });
      const maxEventId = store.state.acs_attendance_events.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0);
      store.state.acs_attendance_events.unshift({
        id: maxEventId + 1,
        org_id: reg.orgId,
        device_id: reg.deviceId,
        door_id: reg.doorId,
        person_id: null,
        event_category: "vdp_call",
        major_code: 3,
        minor_code: 1,
        verify_mode: "sip_invite",
        outcome: "ring",
        occurred_at: new Date().toISOString(),
        payload_json: { callId, callerExt, calleeExt },
      });
      store.markDirty("vdp_calls");
      store.markDirty("acs_attendance_events");
      return buildSipResponse(180, "Ringing", headers);
    }

    if (method === "BYE") {
      activeCalls.delete(callId);
      const rec = store.state.vdp_calls.find((c) => c.id === callId);
      if (rec) {
        rec.status = "ended";
        store.markDirty("vdp_calls");
      }
      return buildSipResponse(200, "OK", headers);
    }

    // Raw unauthenticated INFO/DTMF unlock attempts are explicitly rejected!
    if (method === "INFO") {
      appendAuditEntry(store, { actorIp: rinfo.address, action: "vdp_raw_dtmf_blocked", targetRef: callId, outcome: "denied" });
      return buildSipResponse(403, "Use Authenticated Session Unlock", headers);
    }

    return buildSipResponse(405, "Method Not Allowed", headers);
  }

  function unlockFromActiveCall(actor, { callId }, ip = "") {
    const call = activeCalls.get(callId);
    if (!call) return { status: 404, error: "No active VDP call session found for unlock." };
    if (!store.assertRecordScope({ org_id: call.orgId }, actor)) {
      return { status: 403, error: "Cross-tenant VDP unlock denied." };
    }
    if (!onDoorUnlockRequest) return { status: 501, error: "Door controller not wired." };
    return onDoorUnlockRequest(actor, call.doorId, { via: "vdp_call", callId }, ip);
  }

  async function start(port = 0, host = "0.0.0.0") {
    if (udpSock) return boundPort;
    udpSock = dgram.createSocket("udp4");
    udpSock.on("message", (msg, rinfo) => {
      const resp = processSipPacket(msg.toString("utf8"), rinfo);
      if (resp) udpSock.send(Buffer.from(resp, "utf8"), rinfo.port, rinfo.address, () => {});
    });
    await new Promise((resolve, reject) => {
      udpSock.once("error", reject);
      udpSock.bind(port, host, () => {
        boundPort = udpSock.address().port;
        resolve();
      });
    });
    return boundPort;
  }

  function stop() {
    if (udpSock) {
      try { udpSock.close(); } catch {}
      udpSock = null;
    }
    registrations.clear();
    activeCalls.clear();
  }

  return {
    start,
    stop,
    processSipPacket,
    unlockFromActiveCall,
    getPort: () => boundPort,
    getActiveCalls: (orgId) => [...activeCalls.values()].filter((c) => !orgId || c.orgId === orgId),
  };
}
