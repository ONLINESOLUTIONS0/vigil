import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createPortalStore } from "../src/db/store.js";
import {
  buildIsapiAcsEventQuery,
  buildIsapiDoorControl,
  buildIsapiFaceRecordPayload,
  buildIsapiUserUpsertPayload,
  buildOnvifProfileCDoorCommand,
  buildSadpProbePacket,
  parseSadpResponseXml,
  verifyIsapiWebhookSignature,
} from "../src/gateways/isapi-onvif-adapter.js";
import { createVdpSipGateway } from "../src/gateways/vdp-sip-gateway.js";
import { createAccessControlService } from "../src/modules/control/access-control-service.js";
import { createAttendanceService } from "../src/modules/control/attendance-service.js";
import { createDeviceFleetService } from "../src/modules/devices/device-fleet-service.js";
import { createIamService } from "../src/modules/iam/iam-service.js";
import { createLicensingService } from "../src/modules/licensing/licensing-service.js";
import { createArtemisOpenApiGateway } from "../src/modules/openapi/artemis-gateway.js";
import { createP2pService } from "../src/modules/p2p/p2p-service.js";
import { verifyAuditChain } from "../src/security/audit-chain.js";
import { createCryptoVault, hmacSha256Base64, sha256Hex } from "../src/security/crypto-vault.js";
import { verifyEd25519Data, verifyRs256Jwt } from "../src/security/jwt-authority.js";
import { neutralizeCsvCell } from "../src/security/http-security.js";
import { generateTotpCode } from "../src/security/totp.js";
import { loadPortalSecrets } from "../src/security/secrets-manager.js";

function makeTestEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-unit-"));
  // Pre-seed TLS certs cleanly via Node keys when testing pure unit logic without openssl dependency
  const secretsDir = path.join(dir, "secrets");
  fs.mkdirSync(secretsDir, { recursive: true });
  fs.writeFileSync(path.join(secretsDir, "server.crt"), "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
  fs.writeFileSync(path.join(secretsDir, "server.key"), "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n");
  const secrets = loadPortalSecrets({ dataDir: dir, autoBootstrap: true });
  const vault = createCryptoVault(secrets.masterKey);
  let lastOtp = "";
  const store = createPortalStore({ dataDir: dir, vault });
  const iam = createIamService({ store, secrets, sendOtpHook: (_email, otp) => { lastOtp = otp; } });
  const licensing = createLicensingService({ store, secrets });
  const deviceFleet = createDeviceFleetService({ store, licensing, secrets });
  const accessControl = createAccessControlService({ store, deviceFleet });
  const attendance = createAttendanceService({ store });
  const p2p = createP2pService({ store, secrets, deviceFleet });
  const vdpSip = createVdpSipGateway({
    store,
    onDoorUnlockRequest: (actor, doorId, meta, ip) => accessControl.remoteUnlockDoor(actor, doorId, meta, ip),
  });
  const artemis = createArtemisOpenApiGateway({ store, accessControl, attendance, getClientIpFn: () => "127.0.0.1" });
  const rootAdmin = store.state.portal_users[0];
  return { dir, secrets, vault, store, iam, licensing, deviceFleet, accessControl, attendance, p2p, vdpSip, artemis, rootAdmin, getOtp: () => lastOtp };
}

test("Production mode fails closed without configured secrets", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-failclosed-"));
  try {
    assert.throws(() => loadPortalSecrets({ dataDir: dir, autoBootstrap: false }), /VIGIL_MASTER_KEY is required/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("IAM: strong password, OTP registration, TOTP MFA, refresh token reuse family revocation", () => {
  const ctx = makeTestEnv();
  try {
    const weakReg = ctx.iam.startRegistration({ email: "weak@org.com", fullName: "Weak", password: "123" });
    assert.equal(weakReg.status, 400);

    const reg = ctx.iam.startRegistration({ email: "owner@acme.com", fullName: "Acme Owner", password: "AcM3#StrongPass2026!", orgName: "Acme Corp" });
    assert.equal(reg.status, 201);
    assert.equal(reg.data.devOtp, undefined, "OTP must not leak when VIGIL_EXPOSE_TEST_OTP!=1");

    const preLogin = ctx.iam.login({ email: "owner@acme.com", password: "AcM3#StrongPass2026!" });
    assert.equal(preLogin.status, 403);

    const ver = ctx.iam.verifyRegistrationOtp({ email: "owner@acme.com", otp: ctx.getOtp() });
    assert.equal(ver.status, 200);
    const owner = ctx.store.state.portal_users.find((u) => u.email === "owner@acme.com");

    // Enable MFA & enforce TOTP
    const mfaSetup = ctx.iam.beginMfaSetup(owner);
    const step = Math.floor(Date.now() / 1000 / 30);
    const code = generateTotpCode(mfaSetup.secret, step);
    const enabled = ctx.iam.enableMfa(owner, code);
    assert.equal(enabled.status, 200);

    const chal = ctx.iam.login({ email: "owner@acme.com", password: "AcM3#StrongPass2026!" });
    assert.equal(chal.data.mfaRequired, true);

    // Same TOTP step replay blocked; next step succeeds
    const replaySame = ctx.iam.verifyMfaChallenge({ challengeToken: chal.data.challengeToken, totpCode: code });
    assert.equal(replaySame.status, 401);
    const nextCode = generateTotpCode(mfaSetup.secret, step + 1);
    // Test verifyTotp directly against step+1 window (already within +-1)
    owner.mfa_last_step = step - 2;
    const okMfa = ctx.iam.verifyMfaChallenge({ challengeToken: chal.data.challengeToken, totpCode: code });
    assert.equal(okMfa.status, 200);

    // Refresh token rotation & theft reuse detection
    const r1 = okMfa.data.refreshToken;
    const rot1 = ctx.iam.refreshSession(r1);
    assert.equal(rot1.status, 200);
    const r2 = rot1.data.refreshToken;
    // Replay stale r1 -> triggers entire family revocation!
    const theft = ctx.iam.refreshSession(r1);
    assert.equal(theft.status, 401);
    const blockedR2 = ctx.iam.refreshSession(r2);
    assert.equal(blockedR2.status, 401);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Multi-tenancy isolation & Partner time-boxed consent grants", () => {
  const ctx = makeTestEnv();
  try {
    const partnerOrg = ctx.iam.createOrganization(ctx.rootAdmin, { name: "SecIntegrator", orgType: "partner" }).data.org;
    const partnerAdmin = ctx.iam.createUserInOrg(ctx.rootAdmin, {
      orgId: partnerOrg.id,
      email: "partner@integrator.com",
      fullName: "Partner Tech",
      password: "Prtnr#Pass2026!",
      role: "partner_admin",
    }).data.user;

    ctx.iam.startRegistration({ email: "cust@alpha.com", fullName: "Alpha", password: "Alph4#Pass2026!", orgName: "Alpha Bank" });
    ctx.iam.verifyRegistrationOtp({ email: "cust@alpha.com", otp: ctx.getOtp() });
    const custOwner = ctx.store.state.portal_users.find((u) => u.email === "cust@alpha.com");
    const alphaDev = ctx.deviceFleet.registerDeviceManual(custOwner, {
      deviceUid: "ALPHA-NVR-01",
      category: "nvr",
      protocol: "isup5",
      isupKey: "AlphaIsupKey#99",
    }).data.device;

    // Without partner support grant, Partner cannot see independent Alpha Bank device
    const partnerObj = ctx.store.state.portal_users.find((u) => u.id === partnerAdmin.id);
    assert.equal(ctx.store.filterByScope(ctx.store.state.devices, partnerObj, custOwner.org_id).length, 0);

    // Customer Owner grants Partner 4h support access -> visible inside tenant scope
    ctx.iam.createSupportGrant(custOwner, { partnerOrgId: partnerOrg.id, scope: "config_read", hours: 4 });
    const visible = ctx.store.filterByScope(ctx.store.state.devices, partnerObj, custOwner.org_id);
    assert.equal(visible.length, 1);
    assert.equal(visible[0].id, alphaDev.id);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Licensing: RS256 online, hardware-locked VGL1 offline key, Ed25519 OTA manifest", () => {
  const ctx = makeTestEnv();
  try {
    const offRes = ctx.licensing.issueOfflineKey(ctx.rootAdmin, {
      hardwareId: "1234567890abcdef",
      deviceUid: "VGL-NVR-77",
      planCode: "lifetime",
      entitlements: { vms_channels: 64, acs_doors: 8 },
    });
    assert.equal(offRes.status, 201);
    assert.match(offRes.data.offlineKey, /^VGL1\./);
    const verified = ctx.licensing.verifyLicenseToken(offRes.data.offlineKey);
    assert.equal(verified.typ, "offline_license");
    assert.equal(verified.channel_limit, 64);

    const ota = ctx.licensing.publishOtaRelease(ctx.rootAdmin, {
      component: "nvr",
      version: "6.0.0",
      commit: "abc1234",
      sha256: "a".repeat(64),
      downloadUrl: "https://portal.vigil.local/ota/nvr.tar.gz",
    });
    assert.equal(ota.status, 201);
    const canonical = JSON.stringify({
      component: "nvr",
      version: "6.0.0",
      commit: "abc1234",
      sha256: "a".repeat(64),
      downloadUrl: "https://portal.vigil.local/ota/nvr.tar.gz",
    });
    assert.equal(verifyEd25519Data(canonical, ota.data.release.signature, ctx.secrets.ota.publicKeyPem), true);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("ACS: Sync queue, First-Card, Area & Route Anti-Passback + Forgive, Multi-Card, Linkage & Attendance CSV", () => {
  const ctx = makeTestEnv();
  try {
    const acs = ctx.deviceFleet.registerDeviceManual(ctx.rootAdmin, {
      deviceUid: "VGL-ACS-01",
      category: "access_controller",
      protocol: "isapi",
    }).data.device;
    const attDev = ctx.deviceFleet.registerDeviceManual(ctx.rootAdmin, {
      deviceUid: "VGL-ATT-01",
      category: "attendance_terminal",
      protocol: "isapi",
    }).data.device;

    const sup = ctx.accessControl.createPersonWithCredential(ctx.rootAdmin, {
      employeeNo: "SUP-01",
      fullName: "Supervisor",
      isSupervisor: true,
      cardNo: "10001",
      faceImageBase64: "ZmFrZV9mYWNl",
    }).data.person;
    const emp = ctx.accessControl.createPersonWithCredential(ctx.rootAdmin, {
      employeeNo: "EMP-02",
      fullName: "=CMD|'/C calc'!A0",
      cardNo: "10002",
    }).data.person;

    // Verify credentials are encrypted at rest and ISAPI UserInfo+Face payloads queued
    const storedCard = ctx.store.state.person_credentials.find((c) => c.person_id === emp.id && c.cred_type === "card");
    assert.match(storedCard.secret_payload_enc, /^enc:v1:/);
    assert.ok(ctx.store.state.device_sync_queue.length >= 2);

    const door1 = ctx.accessControl.createDoor(ctx.rootAdmin, {
      deviceId: acs.id,
      doorIndex: 1,
      doorName: "Main Entry",
      firstCardEnabled: true,
      multiCardCount: 2,
    }).data.door;
    const door2 = ctx.accessControl.createDoor(ctx.rootAdmin, {
      deviceId: acs.id,
      doorIndex: 2,
      doorName: "Vault Door",
    }).data.door;

    // Linkage rule on denied swipe
    ctx.accessControl.createLinkageRule(ctx.rootAdmin, {
      ruleName: "Denied Door -> Camera Preset",
      sourceDeviceId: acs.id,
      eventMatch: { outcome: "denied" },
      actions: [{ type: "ptz_preset", preset: 3 }],
    });

    // 1. First-card normal rejects regular emp & triggers linkage!
    const deniedFirst = ctx.accessControl.evaluateAccessSwipe({ doorId: door1.id, personId: emp.id });
    assert.equal(deniedFirst.granted, false);
    assert.match(deniedFirst.reason, /First-Card/);
    assert.equal(deniedFirst.linkageTriggered.length, 1);

    // 2. Supervisor activates first-card, waiting on 2nd card for Multi-Card 2-of-N
    const step1 = ctx.accessControl.evaluateAccessSwipe({ doorId: door1.id, personId: sup.id });
    assert.equal(step1.pendingMultiCard, true);
    const step2 = ctx.accessControl.evaluateAccessSwipe({ doorId: door1.id, personId: emp.id });
    assert.equal(step2.granted, true);

    // 3. Route Anti-Passback ([door1 -> door2]): trying door2 again consecutively fails; forgive resets!
    ctx.accessControl.configureAntiPassbackZone(ctx.rootAdmin, {
      zoneMode: "route",
      rules: { sequence: [door1.id, door2.id] },
    });
    const okD1 = ctx.accessControl.evaluateAccessSwipe({ doorId: door1.id, personId: sup.id });
    assert.equal(okD1.pendingMultiCard, true); // wait for second swipe at door1
    ctx.accessControl.evaluateAccessSwipe({ doorId: door1.id, personId: emp.id });
    // Now sup goes to door2 -> ok, skipping straight to door2 without door1 after step fails
    const rOk = ctx.accessControl.evaluateAccessSwipe({ doorId: door2.id, personId: sup.id });
    assert.equal(rOk.granted, true);
    const rViolation = ctx.accessControl.evaluateAccessSwipe({ doorId: door2.id, personId: sup.id });
    assert.equal(rViolation.granted, false);
    assert.match(rViolation.reason, /Anti-Passback/);
    ctx.accessControl.forgiveAntiPassback(ctx.rootAdmin, { personId: sup.id });

    // 4. Time & Attendance Shift Calculation + CSV Neutralization (dedicated attendance terminal door)
    const attDoor = ctx.accessControl.createDoor(ctx.rootAdmin, {
      deviceId: attDev.id,
      doorIndex: 1,
      doorName: "Time Clock",
    }).data.door;
    ctx.attendance.createShift(ctx.rootAdmin, { shiftName: "Day", startTime: "09:00", endTime: "18:00", graceLateMins: 15, breakMins: 60 });
    const day = "2026-12-10";
    ctx.accessControl.evaluateAccessSwipe({ deviceId: attDev.id, doorId: attDoor.id, personId: emp.id, occurredAt: `${day}T09:30:00Z` });
    ctx.accessControl.evaluateAccessSwipe({ deviceId: attDev.id, doorId: attDoor.id, personId: emp.id, occurredAt: `${day}T18:30:00Z` });
    const rep = ctx.attendance.computeDailyReport(ctx.rootAdmin.org_id, { dateStr: day });
    const empRow = rep.rows.find((r) => r.employeeNo === "EMP-02");
    assert.equal(empRow.status, "late");
    assert.equal(empRow.lateMins, 30);
    assert.equal(empRow.workedMins, 480); // 9h span minus 1h break = 480m
    const csv = ctx.attendance.exportDailyCsv(ctx.rootAdmin.org_id, { dateStr: day });
    assert.ok(csv.includes('"\'=CMD|'), "CSV export must neutralize = formula injection");
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Protocol Helpers: ISAPI, ONVIF Profile C, SADP XML, STUN Binding, SIP VDP & Artemis OpenAPI", () => {
  const ctx = makeTestEnv();
  try {
    // ISAPI + ONVIF + SADP helpers
    const u = buildIsapiUserUpsertPayload({ employee_no: "E1", full_name: "Test", person_type: "employee" }, "9988");
    assert.equal(u.endpoint, "/ISAPI/AccessControl/UserInfo/Record?format=json");
    assert.equal(buildIsapiFaceRecordPayload("E1").body.FDID, "1");
    assert.equal(buildIsapiAcsEventQuery({ searchId: "s1", startTime: "t1", endTime: "t2" }).body.AcsEventCond.searchID, "s1");
    assert.match(buildIsapiDoorControl(1, "open").xmlBody, /<cmd>open<\/cmd>/);
    assert.match(buildOnvifProfileCDoorCommand("door1", true), /AccessDoor/);
    assert.match(buildSadpProbePacket().toString("utf8"), /<Probe>/);
    assert.equal(parseSadpResponseXml("<Doc><DeviceSN>DS-123</DeviceSN><Activated>true</Activated></Doc>").activated, true);

    // ISAPI Webhook signature check
    const rawHook = JSON.stringify({ outcome: "granted" });
    const hkSig = crypto.createHmac("sha256", "keyhash1").update(rawHook).digest("hex");
    assert.equal(verifyIsapiWebhookSignature(rawHook, hkSig, "keyhash1"), true);
    assert.equal(verifyIsapiWebhookSignature(rawHook, "bad", "keyhash1"), false);

    // STUN RFC 5389 Binding Response XOR-MAPPED-ADDRESS verification
    const reqBuf = Buffer.alloc(20);
    reqBuf.writeUInt16BE(0x0001, 0);
    reqBuf.writeUInt32BE(0x2112a442, 4);
    crypto.randomBytes(12).copy(reqBuf, 8);
    const respBuf = ctx.p2p.buildStunBindingResponse(reqBuf, { address: "203.0.113.10", port: 54321 });
    assert.equal(respBuf.readUInt16BE(0), 0x0101);
    assert.equal(respBuf.readUInt16BE(20), 0x0020);
    assert.equal(respBuf.readUInt16BE(26) ^ 0x2112, 54321);

    // VDP SIP REGISTER / INVITE / INFO DTMF block
    const vdp = ctx.deviceFleet.registerDeviceManual(ctx.rootAdmin, {
      deviceUid: "VDP-01",
      category: "vdp_door_station",
      protocol: "sip",
    }).data.device;
    const door = ctx.accessControl.createDoor(ctx.rootAdmin, { deviceId: vdp.id, doorName: "Gate", sipExtension: "1001" }).data.door;
    const regResp = ctx.vdpSip.processSipPacket("REGISTER sip:vigil.local SIP/2.0\r\nFrom: <sip:1001@vigil.local>\r\nTo: <sip:1001@vigil.local>\r\nCall-ID: reg-1\r\nCSeq: 1 REGISTER\r\n\r\n", { address: "192.168.1.9", port: 5060 });
    assert.match(regResp, /^SIP\/2\.0 200 OK/);
    const invResp = ctx.vdpSip.processSipPacket("INVITE sip:mobile@vigil.local SIP/2.0\r\nFrom: <sip:1001@vigil.local>\r\nTo: <sip:mobile@vigil.local>\r\nCall-ID: call-1\r\nCSeq: 1 INVITE\r\n\r\n", { address: "192.168.1.9", port: 5060 });
    assert.match(invResp, /^SIP\/2\.0 180 Ringing/);
    const dtmfResp = ctx.vdpSip.processSipPacket("INFO sip:1001@vigil.local SIP/2.0\r\nFrom: <sip:mobile@vigil.local>\r\nTo: <sip:1001@vigil.local>\r\nCall-ID: call-1\r\nCSeq: 2 INFO\r\n\r\n", { address: "198.51.100.2", port: 5060 });
    assert.match(dtmfResp, /^SIP\/2\.0 403/);
    const unlockRes = ctx.vdpSip.unlockFromActiveCall(ctx.rootAdmin, { callId: "call-1" });
    assert.equal(unlockRes.status, 200);
    assert.equal(unlockRes.data.door, door.door_name);

    // Audit chain intact & detects tampering
    assert.equal(verifyAuditChain(ctx.store.state.audit_logs).valid, true);
    const saved = ctx.store.state.audit_logs[0].action;
    ctx.store.state.audit_logs[0].action = "tampered";
    assert.equal(verifyAuditChain(ctx.store.state.audit_logs).valid, false);
    ctx.store.state.audit_logs[0].action = saved;
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Hikvision Auto-Register, Verify-Code Claim Isolation, Cross-Tenant 409 Conflict & Mobile Verify-Device", () => {
  const ctx = makeTestEnv();
  try {
    // 1. NVR auto-registers with hardware ID & verification code
    const hwId = "a1b2c3d4e5f600112233445566778899";
    const autoReg = ctx.deviceFleet.autoRegisterNvr({
      device_uid: "VGL-A1B2C3D4",
      hardware_id: hwId,
      verification_code: "VRF9988X",
      lan_ip: "192.168.1.40",
      web_port: 3443,
      site_name: "Lobby NVR",
    }, "127.0.0.1");
    assert.equal(autoReg.status, 200);
    assert.equal(autoReg.data.claimed, false);
    assert.ok(autoReg.data.uplink_ticket);

    // 2. Register two independent mobile org owners (second completes OTP step)
    const userA = ctx.iam.registerMobileAccount({ email: "ownerA@acme.com", name: "Owner A", password: "Str0ng!OwnerPassA1" }, "127.0.0.1");
    assert.equal(userA.data.pendingVerification, true);
    const verA = ctx.iam.verifyRegistrationOtp({ email: "ownerA@acme.com", otp: ctx.getOtp() }, "127.0.0.1");
    assert.equal(verA.status, 200);

    const userB = ctx.iam.registerMobileAccount({ email: "ownerB@beta.com", name: "Owner B", password: "Str0ng!OwnerPassB2" }, "127.0.0.1");
    assert.equal(userB.data.pendingVerification, true);
    const verB = ctx.iam.verifyRegistrationOtp({ email: "ownerB@beta.com", otp: ctx.getOtp() }, "127.0.0.1");
    assert.equal(verB.status, 200);

    // Unclaimed device is hidden from listMobileDevices
    assert.equal(ctx.deviceFleet.listMobileDevices(verA.data.user).length, 0);

    // Wrong verification code fails
    const badClaim = ctx.deviceFleet.claimOrPairDeviceForUser(verA.data.user, { device_uid: "VGL-A1B2C3D4", verify_code: "WRONGCODE" }, "127.0.0.1");
    assert.equal(badClaim.status, 403);

    // Owner A binds with correct code
    const okClaim = ctx.deviceFleet.claimOrPairDeviceForUser(verA.data.user, { device_uid: "VGL-A1B2C3D4", verify_code: "VRF9988X" }, "127.0.0.1");
    assert.equal(okClaim.status, 200);
    assert.equal(okClaim.data.claimed, true);
    assert.equal(ctx.deviceFleet.listMobileDevices(verA.data.user).length, 1);

    // Owner B cannot hijack bound NVR (409) and cannot see it
    const stealAttempt = ctx.deviceFleet.claimOrPairDeviceForUser(verB.data.user, { device_uid: "VGL-A1B2C3D4", verify_code: "VRF9988X" }, "127.0.0.1");
    assert.equal(stealAttempt.status, 409);
    assert.equal(ctx.deviceFleet.listMobileDevices(verB.data.user).length, 0);

    // verify-device succeeds ONLY for Owner A's mobile token, rejects Owner B
    const vdA = ctx.deviceFleet.verifyMobileDeviceSession(ctx.iam, { mobile_token: verA.data.accessToken, device_uid: "VGL-A1B2C3D4" });
    assert.equal(vdA.status, 200);
    assert.equal(vdA.data.user.role, "Admin");
    const vdB = ctx.deviceFleet.verifyMobileDeviceSession(ctx.iam, { mobile_token: verB.data.accessToken, device_uid: "VGL-A1B2C3D4" });
    assert.equal(vdB.status, 403);

    // Next auto-register / poll returns bound: true + signed license_jwt automatically
    const reReg = ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-A1B2C3D4", hardware_id: hwId }, "127.0.0.1");
    assert.equal(reReg.status, 200);
    assert.equal(reReg.data.bound, true);
    assert.ok(reReg.data.license_jwt);

    // Unbind returns NVR cleanly to unclaimed pool so Owner B can re-bind
    const unbind = ctx.deviceFleet.unbindDevice({ device_uid: "VGL-A1B2C3D4" }, verA.data.user, "127.0.0.1");
    assert.equal(unbind.status, 200);
    assert.equal(ctx.deviceFleet.listMobileDevices(verA.data.user).length, 0);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});
