import crypto from "node:crypto";
import { timingSafeEqualStr } from "../security/crypto-vault.js";

/**
 * Protocol builders and parsers for:
 * - Hikvision ISAPI (JSON/XML, Digest, searchID pagination, UserInfo, FaceDataRecord, AcsEvent, RemoteControl/door)
 * - ONVIF Profiles A & C (Access Control SOAP)
 * - Hikvision SADP UDP multicast discovery (239.255.255.230:37020)
 */
export function buildIsapiUserUpsertPayload(person, cardNo = "") {
  return {
    endpoint: "/ISAPI/AccessControl/UserInfo/Record?format=json",
    method: "POST",
    body: {
      UserInfo: {
        employeeNo: String(person.employee_no),
        name: String(person.full_name),
        userType: person.person_type === "visitor" ? "visitor" : "normal",
        Valid: {
          enable: true,
          beginTime: new Date(person.valid_from || Date.now()).toISOString().slice(0, 19),
          endTime: person.valid_until ? new Date(person.valid_until).toISOString().slice(0, 19) : "2037-12-31T23:59:59",
        },
        ...(cardNo ? { cards: [{ cardNo: String(cardNo), cardType: "normalCard" }] } : {}),
      },
    },
  };
}

export function buildIsapiFaceRecordPayload(employeeNo, fdId = "1") {
  return {
    endpoint: "/ISAPI/Intelligent/FDLib/FaceDataRecord?format=json",
    method: "POST",
    body: {
      faceLibType: "blackFD",
      FDID: String(fdId),
      FPID: String(employeeNo),
    },
  };
}

export function buildIsapiAcsEventQuery({ searchId, startTime, endTime, offset = 0, limit = 50 }) {
  // Always keep identical searchID across sequential pages or Hikvision hardware resets offset to 0!
  return {
    endpoint: "/ISAPI/AccessControl/AcsEvent?format=json",
    method: "POST",
    body: {
      AcsEventCond: {
        searchID: String(searchId || crypto.randomUUID()),
        searchResultPosition: Number(offset || 0),
        maxResults: Math.min(100, Math.max(1, Number(limit || 50))),
        major: 0,
        minor: 0,
        startTime,
        endTime,
      },
    },
  };
}

export function buildIsapiDoorControl(doorNo = 1, cmd = "open") {
  const validCmds = new Set(["open", "close", "alwaysOpen", "alwaysClose"]);
  if (!validCmds.has(cmd)) throw new Error(`Unsupported ISAPI door command '${cmd}'`);
  return {
    endpoint: `/ISAPI/AccessControl/RemoteControl/door/${Number(doorNo)}`,
    method: "PUT",
    xmlBody: `<RemoteControlDoor><cmd>${cmd}</cmd></RemoteControlDoor>`,
  };
}

export function verifyIsapiWebhookSignature(rawBody, signatureHeader, deviceKeyVerifier) {
  if (!signatureHeader || !deviceKeyVerifier) return false;
  const expected = crypto.createHmac("sha256", deviceKeyVerifier).update(rawBody).digest("hex");
  return timingSafeEqualStr(String(signatureHeader).trim().toLowerCase(), expected);
}

export function buildSadpProbePacket() {
  const uuid = crypto.randomUUID().toUpperCase();
  return Buffer.from(
    `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>${uuid}</Uuid><Types>inquiry</Types></Probe>`,
    "utf8"
  );
}

export function parseSadpResponseXml(xmlText) {
  const pick = (tag) => {
    const m = String(xmlText || "").match(new RegExp(`<${tag}>([^<]*)</${tag}>`, "i"));
    return m ? m[1].trim() : "";
  };
  return {
    deviceSn: pick("DeviceSN"),
    mac: pick("MAC"),
    ipv4: pick("IPv4Address"),
    httpPort: Number(pick("HttpPort") || 80),
    commandPort: Number(pick("CommandPort") || 8000),
    deviceDescription: pick("DeviceDescription"),
    activated: pick("Activated").toLowerCase() === "true",
  };
}

export function buildOnvifProfileCDoorCommand(doorToken, unlock = true) {
  const action = unlock ? "AccessDoor" : "LockDoor";
  return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tdc="http://www.onvif.org/ver10/doorcontrol/wsdl"><s:Body><tdc:${action}><tdc:Token>${String(doorToken)}</tdc:Token></tdc:${action}></s:Body></s:Envelope>`;
}
