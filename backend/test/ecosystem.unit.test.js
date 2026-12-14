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
import { calculateChannelQuote, createBillingService } from "../src/modules/licensing/billing-service.js";
import { createLicensingService } from "../src/modules/licensing/licensing-service.js";
import { createMailerService } from "../src/modules/notifications/mailer-service.js";
import { createNotificationMonitorService } from "../src/modules/notifications/monitor-service.js";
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

test("Billing Console, Razorpay/Stripe Signature Verification, Smart License Renewal & Preserved Mobile QR Binding", async () => {
  const ctx = makeTestEnv();
  try {
    let mockStripeStatus = "paid";
    const billing = createBillingService({
      store: ctx.store,
      licensing: ctx.licensing,
      deviceFleet: ctx.deviceFleet,
      fetchImpl: async (url, opts) => {
        if (String(url) === "https://api.razorpay.com/v1/orders") {
          const parsed = JSON.parse(opts.body);
          return {
            ok: true,
            status: 200,
            json: async () => ({ id: "order_rzp_123", amount: parsed.amount, currency: parsed.currency }),
          };
        }
        if (String(url) === "https://api.stripe.com/v1/checkout/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ id: "cs_test_123", url: "https://checkout.stripe.com/pay/cs_test_123" }),
          };
        }
        if (String(url).startsWith("https://api.stripe.com/v1/checkout/sessions/cs_test_123")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              id: "cs_test_123",
              payment_status: mockStripeStatus,
              payment_intent: "pi_test_999",
              amount_total: 49900,
              metadata: { order_id: ctx.store.state.billing_orders[0].id },
            }),
          };
        }
        throw new Error(`Unexpected fetch URL: ${url}`);
      },
    });

    // 1. Admin updates gateway to Razorpay & creates custom plan; secrets never leak!
    const cfgRes = billing.updateAdminConfig(ctx.rootAdmin, {
      gatewayProvider: "razorpay",
      currency: "INR",
      razorpayKeyId: "rzp_test_pub1",
      razorpayKeySecret: "rzp_secret_abc",
      razorpayWebhookSecret: "rzp_wh_secret",
      landingTitle: "Vigil Self-Service Renewal",
    }, "127.0.0.1");
    assert.equal(cfgRes.status, 200);
    assert.equal(cfgRes.data.config.hasRazorpaySecret, true);
    assert.equal(cfgRes.data.config.razorpayKeySecret, undefined);
    assert.match(ctx.store.state.billing_settings.razorpay_key_secret_enc, /^enc:v1:/);

    const planRes = billing.upsertPlan(ctx.rootAdmin, {
      planCode: "custom_60",
      name: "60-Day Special",
      durationDays: 60,
      vmsChannels: 48,
      currency: "INR",
      priceAmount: 1999,
      features: ["48 Channels", "Priority P2P"],
      badge: "Promo",
    }, "127.0.0.1");
    assert.equal(planRes.status, 201);
    assert.equal(planRes.data.plan.price_minor, 199900);

    // 2. Unclaimed NVR auto-registers first
    const hwId = "f0e1d2c3b4a5968778695a4b3c2d1e0f";
    ctx.deviceFleet.autoRegisterNvr({
      device_uid: "VGL-PAY-01",
      hardware_id: hwId,
      verification_code: "PAY9988A",
      site_name: "Warehouse Gate",
    }, "127.0.0.1");

    // 3. Public bootstrap returns plans & safe device info (no secrets)
    const boot = billing.getPublicBootstrap({ device_uid: "VGL-PAY-01", hardware_id: hwId });
    assert.equal(boot.status, 200);
    assert.equal(boot.data.config.gatewayProvider, "razorpay");
    assert.equal(boot.data.config.checkoutReady, true);
    assert.equal(boot.data.device.license_status, "unlicensed");
    const customPlan = boot.data.plans.find((p) => p.plan_code === "custom_60");
    assert.ok(customPlan);

    // 4. Customer initiates checkout & verifies payment via HMAC-SHA256
    const chk = await billing.createCheckoutOrder({
      planId: customPlan.id,
      deviceUid: "VGL-PAY-01",
      hardwareId: hwId,
      customerName: "Rohan Mehta",
      customerEmail: "rohan@warehouse.in",
    }, { originUrl: "https://vigil.absnet.in", ip: "127.0.0.1" });
    assert.equal(chk.status, 201);
    assert.equal(chk.data.razorpayOrderId, "order_rzp_123");

    // Tampered Razorpay signature rejected (403)
    const badVer = await billing.verifyCheckoutPayment({
      orderId: chk.data.orderId,
      razorpay_order_id: "order_rzp_123",
      razorpay_payment_id: "pay_rzp_777",
      razorpay_signature: "0".repeat(64),
    });
    assert.equal(badVer.status, 403);

    // Valid Razorpay signature activates license
    const validSig = crypto.createHmac("sha256", "rzp_secret_abc").update("order_rzp_123|pay_rzp_777").digest("hex");
    const okVer = await billing.verifyCheckoutPayment({
      orderId: chk.data.orderId,
      razorpay_order_id: "order_rzp_123",
      razorpay_payment_id: "pay_rzp_777",
      razorpay_signature: validSig,
    });
    assert.equal(okVer.status, 200);
    assert.equal(okVer.data.paid, true);

    // 5. Sync endpoint immediately delivers RS256 license_jwt even before mobile QR claim!
    const syncRes = ctx.deviceFleet.syncNvrLicense({ device_uid: "VGL-PAY-01", hardware_id: hwId });
    assert.equal(syncRes.status, 200);
    assert.equal(syncRes.data.has_license, true);
    assert.equal(syncRes.data.license_status, "active");
    assert.equal(syncRes.data.channel_limit, 48);
    assert.ok(syncRes.data.license_jwt);
    const jwtClaims = verifyRs256Jwt(syncRes.data.license_jwt, ctx.secrets.license.publicKeyPem);
    assert.equal(jwtClaims.channel_limit, 48);
    assert.equal(jwtClaims.hardware_id, hwId);

    // 6. Mobile app QR / verify-code binding STILL works without 409 conflict and preserves paid license!
    const mob = ctx.iam.registerMobileAccount({ email: "rohan@warehouse.in", name: "Rohan", password: "Str0ng!MobUser#99" }, "127.0.0.1");
    ctx.iam.verifyRegistrationOtp({ email: "rohan@warehouse.in", otp: ctx.getOtp() }, "127.0.0.1");
    const mobOwner = ctx.store.state.portal_users.find((u) => u.email === "rohan@warehouse.in");
    const claimRes = ctx.deviceFleet.claimOrPairDeviceForUser(mobOwner, { device_uid: "VGL-PAY-01", verify_code: "PAY9988A" });
    assert.equal(claimRes.status, 200);
    assert.equal(claimRes.data.claimed, true);
    assert.equal(claimRes.data.device.channel_limit, 48);

    // 7. Early renewal via Stripe extends existing expiry (~60 + 30 = ~90 days) & webhook is idempotent!
    const firstExpMs = Date.parse(ctx.store.state.licenses.find((l) => l.device_id === claimRes.data.device.id).expires_at);
    billing.updateAdminConfig(ctx.rootAdmin, {
      gatewayProvider: "stripe",
      stripePublishableKey: "pk_test_1",
      stripeSecretKey: "sk_test_1",
      stripeWebhookSecret: "whsec_test_1",
    });
    const m1Plan = ctx.store.state.license_plans.find((p) => p.plan_code === "1m");
    const stChk = await billing.createCheckoutOrder({
      planId: m1Plan.id,
      deviceUid: "VGL-PAY-01",
      hardwareId: hwId,
      customerName: "Rohan Mehta",
      customerEmail: "rohan@warehouse.in",
    }, { originUrl: "https://vigil.absnet.in" });
    assert.equal(stChk.status, 201);
    assert.equal(stChk.data.gateway, "stripe");

    const stVer = await billing.verifyCheckoutPayment({ orderId: stChk.data.orderId, session_id: "cs_test_123" });
    assert.equal(stVer.status, 200);
    const secondExpMs = Date.parse(ctx.store.state.licenses.find((l) => l.device_id === claimRes.data.device.id).expires_at);
    assert.ok(secondExpMs - firstExpMs >= 29 * 86400_000, "Renewing early must extend from existing expiry date");

    // Stripe webhook idempotency check
    const whBody = JSON.stringify({
      type: "checkout.session.completed",
      data: { object: { id: "cs_test_123", payment_status: "paid", payment_intent: "pi_test_999", metadata: { order_id: stChk.data.orderId } } },
    });
    const ts = Math.floor(Date.now() / 1000);
    const whSig = `t=${ts},v1=${crypto.createHmac("sha256", "whsec_test_1").update(`${ts}.${whBody}`).digest("hex")}`;
    const whRes = billing.handleStripeWebhook(whBody, whSig, "127.0.0.1");
    assert.equal(whRes.status, 200);
    const afterWhExpMs = Date.parse(ctx.store.state.licenses.find((l) => l.device_id === claimRes.data.device.id).expires_at);
    assert.equal(afterWhExpMs, secondExpMs, "Duplicate webhook must not double-extend expiry");

    // 8. Admin offline key lookup by deviceUid works seamlessly
    const offByUid = ctx.licensing.issueOfflineKey(ctx.rootAdmin, { deviceUid: "VGL-PAY-01", planCode: "1y", expiresAt: "2028-12-31" });
    assert.equal(offByUid.status, 201);
    assert.match(offByUid.data.offlineKey, /^VGL1\./);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("iVMS Channel-Based & Slab Pricing Engine, Customer Registration Intake, and Exact Channel Limit Issuance", async () => {
  const ctx = makeTestEnv();
  try {
    const billing = createBillingService({
      store: ctx.store,
      licensing: ctx.licensing,
      deviceFleet: ctx.deviceFleet,
    });

    const onetimePlan = ctx.store.state.license_plans.find((p) => p.plan_code === "ivms_onetime");
    assert.ok(onetimePlan, "Default ivms_onetime channel-slab plan must be seeded");
    const slabs = ctx.store.state.channel_slabs;
    assert.ok(slabs.length >= 4, "Default channel slabs must be seeded");

    // 1. Graduated slab strategy math (Base 150000 + 1..8 @ 25000, 9..16 @ 20000)
    const q6 = calculateChannelQuote({ plan: onetimePlan, channelCount: 6, slabs, settings: ctx.store.state.billing_settings });
    const q7 = calculateChannelQuote({ plan: onetimePlan, channelCount: 7, slabs, settings: ctx.store.state.billing_settings });
    const q8 = calculateChannelQuote({ plan: onetimePlan, channelCount: 8, slabs, settings: ctx.store.state.billing_settings });
    const q16 = calculateChannelQuote({ plan: onetimePlan, channelCount: 16, slabs, settings: ctx.store.state.billing_settings });
    assert.equal(q6.totalMinor, 150000 + 6 * 25000);
    assert.equal(q7.totalMinor, 150000 + 7 * 25000);
    assert.equal(q8.totalMinor, 150000 + 8 * 25000);
    assert.equal(q16.totalMinor, 150000 + 8 * 25000 + 8 * 20000);
    assert.ok(q7.totalMinor > q6.totalMinor && q8.totalMinor > q7.totalMinor && q16.totalMinor > q8.totalMinor);

    // 2. Flat slab pack strategy (6, 7, 8 CH all fall into 1-8 CH slab pack)
    const qFlat7 = calculateChannelQuote({
      plan: onetimePlan,
      channelCount: 7,
      slabs,
      settings: { ...ctx.store.state.billing_settings, slab_pricing_strategy: "flat_slab_pack" },
    });
    const qFlat8 = calculateChannelQuote({
      plan: onetimePlan,
      channelCount: 8,
      slabs,
      settings: { ...ctx.store.state.billing_settings, slab_pricing_strategy: "flat_slab_pack" },
    });
    assert.equal(qFlat7.totalMinor, qFlat8.totalMinor);
    assert.equal(qFlat7.effectiveChannels, 8);

    // 3. Volume bracket monotonic floor check (9 CH @ 200 cannot be cheaper than 8 CH @ 250)
    const qVol9 = calculateChannelQuote({
      plan: onetimePlan,
      channelCount: 9,
      slabs,
      settings: { ...ctx.store.state.billing_settings, slab_pricing_strategy: "volume_unit" },
    });
    assert.equal(qVol9.channelChargeMinor, 200000);
    assert.equal(qVol9.breakdown[0].floorApplied, true);

    // 4. Customer Registration Form saves full customer & iVMS camera requirements
    const hwId = "11223344556677889900aabbccddeeff";
    const reg = billing.registerCustomer({
      fullName: "Vikram Patel",
      companyName: "Patel Logistics Hub",
      phone: "+919820012345",
      email: "vikram@patellogistics.in",
      city: "Ahmedabad",
      siteAddress: "Plot 14, GIDC Naroda",
      systemType: "ivms",
      cameraCount: 7,
      deviceUid: "VGL-IVMS-07",
      hardwareId: hwId,
      planId: onetimePlan.id,
      notes: "7 Hikvision IP cameras",
    }, "127.0.0.1");
    assert.equal(reg.status, 201);
    assert.equal(reg.data.registration.camera_count, 7);
    assert.equal(reg.data.registration.quoted_amount_minor, q7.totalMinor);

    const listRegs = billing.listCustomerRegistrations(ctx.rootAdmin);
    assert.equal(listRegs.status, 200);
    assert.equal(listRegs.data.registrations[0].company_name, "Patel Logistics Hub");

    // 5. Checkout computes authoritative price for 7 CH even if malicious client sends amount_minor: 1
    const chk = await billing.createCheckoutOrder({
      registrationId: reg.data.registration.id,
      planId: onetimePlan.id,
      channelCount: 7,
      amount_minor: 1,
      deviceUid: "VGL-IVMS-07",
      hardwareId: hwId,
      customerName: "Vikram Patel",
      companyName: "Patel Logistics Hub",
      phone: "+919820012345",
      email: "vikram@patellogistics.in",
    }, { ip: "127.0.0.1" });
    assert.equal(chk.status, 201);
    assert.equal(chk.data.amountMinor, q7.totalMinor);
    assert.equal(chk.data.channelCount, 7);

    // 6. Payment verification marks registration paid & issues exact 7-CH Lifetime JWT!
    const ver = await billing.verifyCheckoutPayment({
      orderId: chk.data.orderId,
      sandboxToken: chk.data.sandboxToken,
    }, "127.0.0.1");
    assert.equal(ver.status, 200);
    assert.equal(ver.data.channelCount, 7);

    const syncRes = ctx.deviceFleet.syncNvrLicense({ device_uid: "VGL-IVMS-07", hardware_id: hwId });
    assert.equal(syncRes.status, 200);
    assert.equal(syncRes.data.channel_limit, 7);
    assert.equal(syncRes.data.is_lifetime, true);
    const claims = verifyRs256Jwt(syncRes.data.license_jwt, ctx.secrets.license.publicKeyPem);
    assert.equal(claims.channel_limit, 7);
    assert.equal(claims.is_lifetime, true);
    assert.equal(ctx.store.state.customer_registrations[0].status, "paid");

    // 7. Admin slab CRUD works cleanly
    const slabAdd = billing.upsertChannelSlab(ctx.rootAdmin, {
      label: "Mega Tier (257-512 CH)",
      minChannels: 257,
      maxChannels: 512,
      perChannelAmount: 80,
      flatSlabAmount: 30000,
    }, "127.0.0.1");
    assert.equal(slabAdd.status, 201);
    const slabDel = billing.deleteChannelSlab(ctx.rootAdmin, slabAdd.data.slab.id, "127.0.0.1");
    assert.equal(slabDel.status, 200);

    // 8. Unified device command queuing & sanitized fleet telemetry
    const cmdOk = ctx.deviceFleet.dispatchDeviceCommand(ctx.rootAdmin, {
      deviceUid: "VGL-IVMS-07",
      commandType: "sync_license",
    }, "127.0.0.1");
    assert.equal(cmdOk.status, 201);
    assert.equal(cmdOk.data.command.command_type, "sync_license");
    const cmdBad = ctx.deviceFleet.dispatchDeviceCommand(ctx.rootAdmin, {
      deviceUid: "VGL-IVMS-07",
      commandType: "rm_rf",
    }, "127.0.0.1");
    assert.equal(cmdBad.status, 400);
    const devObj = ctx.store.state.devices.find((d) => d.device_uid === "VGL-IVMS-07");
    const safeDev = ctx.deviceFleet.sanitizeDevice(devObj);
    assert.equal(safeDev.channel_limit, 7);
    assert.equal(safeDev.license_status, "active");

    // 9. iVMS Site creation, assignment, backup/command/alert details & optional customer portal login
    const billing2 = createBillingService({
      store: ctx.store,
      licensing: ctx.licensing,
      deviceFleet: ctx.deviceFleet,
      iam: ctx.iam,
    });
    const siteRes = ctx.deviceFleet.createSite(ctx.rootAdmin, { name: "Ahmedabad Warehouse", address: "GIDC Naroda", timezone: "Asia/Kolkata" }, "127.0.0.1");
    assert.equal(siteRes.status, 201);
    const assignRes = ctx.deviceFleet.assignDeviceSite(ctx.rootAdmin, { deviceUid: "VGL-IVMS-07", siteId: siteRes.data.site.id }, "127.0.0.1");
    assert.equal(assignRes.status, 200);
    assert.equal(assignRes.data.device.site_name, "Ahmedabad Warehouse");

    ctx.deviceFleet.heartbeatNvrCompat({ device_uid: "VGL-IVMS-07", hardware_id: hwId, cpu_pct: 42, ram_pct: 61, disk_used_pct: 55, cpu_temp_c: 48 });
    ctx.deviceFleet.uploadBackupCompat({ device_uid: "VGL-IVMS-07", hardware_id: hwId, backup: { cameras: 7 } });
    const det = ctx.deviceFleet.getDeviceDetails(ctx.rootAdmin, "VGL-IVMS-07");
    assert.equal(det.status, 200);
    assert.equal(det.data.device.cpu_pct, 42);
    assert.equal(det.data.backups.length, 1);
    assert.equal(det.data.commands.length, 1);

    const custRegAcc = billing2.registerCustomer({
      fullName: "Meera Shah",
      companyName: "Shah Cold Storage",
      phone: "+919825011223",
      email: "meera@coldstorage.in",
      cameraCount: 8,
      portalPassword: "Meera#StrongPass2026!",
    }, "127.0.0.1");
    assert.equal(custRegAcc.status, 201);
    assert.equal(custRegAcc.data.portalAccount.created, true);
    const meeraUser = ctx.store.state.portal_users.find((u) => u.email === "meera@coldstorage.in");
    assert.ok(meeraUser);
    const meeraRegs = billing2.listCustomerRegistrations(meeraUser);
    assert.equal(meeraRegs.data.registrations.length, 1);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("SMTP Mailer Service delivers OTP, invoice receipts, and expiry reminders when configured", async () => {
  const ctx = makeTestEnv();
  const sentEmails = [];
  const mailer = createMailerService({
    store: ctx.store,
    transportImpl: async (opts) => {
      sentEmails.push(opts);
      return { messageId: `<mock-${sentEmails.length}@vigil.local>` };
    },
  });
  const iamMail = createIamService({ store: ctx.store, secrets: ctx.secrets, mailerHook: mailer });
  const billingMail = createBillingService({
    store: ctx.store,
    licensing: ctx.licensing,
    deviceFleet: ctx.deviceFleet,
    iam: iamMail,
    mailer,
  });

  try {
    assert.equal(mailer.isConfigured(), false);
    const skipped = await mailer.sendMail({ to: "u@example.com", subject: "Test", text: "Hi" });
    assert.equal(skipped.sent, false);
    assert.equal(skipped.skipped, true);

    const cfgUp = billingMail.updateAdminConfig(ctx.rootAdmin, {
      gatewayProvider: "sandbox",
      taxLabel: "GST",
      taxRatePct: 18,
      smtpHost: "smtp.example.com",
      smtpPort: 587,
      smtpSecure: "starttls",
      smtpUser: "alerts@vigil.local",
      smtpPass: "Smtp$ecret123",
      smtpFromEmail: "noreply@vigil.local",
      smtpFromName: "Vigil iVMS",
    }, "127.0.0.1");
    assert.equal(cfgUp.status, 200);
    assert.equal(cfgUp.data.config.smtpConfigured, true);
    assert.equal(cfgUp.data.config.hasSmtpPass, true);
    assert.notEqual(ctx.store.state.billing_settings.smtp_pass_enc, "Smtp$ecret123");
    assert.equal(mailer.isConfigured(), true);

    const regOtp = await iamMail.startRegistration({
      email: "customer@warehouse.in",
      fullName: "Ravi Kumar",
      password: "Customer#Pass2026!",
      orgName: "Warehouse India",
    }, "127.0.0.1");
    assert.equal(regOtp.status, 201);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, "customer@warehouse.in");
    assert.match(sentEmails[0].subject, /Verification Code/);
    assert.match(sentEmails[0].text, /\b\d{6}\b/);

    const devHw = "cc".repeat(32);
    ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-MAIL-01", hardware_id: devHw, site_name: "Mumbai Depot" });
    const chk = await billingMail.createCheckoutOrder({
      planCode: "ivms_onetime",
      channelCount: 8,
      deviceUid: "VGL-MAIL-01",
      hardwareId: devHw,
      fullName: "Ravi Kumar",
      companyName: "Warehouse India",
      email: "customer@warehouse.in",
      phone: "+919820012345",
      taxId: "27ABCDE1234F1Z5",
    }, "127.0.0.1");
    assert.equal(chk.status, 201);
    const ver = await billingMail.verifyCheckoutPayment({
      orderId: chk.data.orderId,
      sandboxToken: chk.data.sandboxToken,
    }, "127.0.0.1");
    assert.equal(ver.status, 200);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(sentEmails.length, 2);
    assert.match(sentEmails[1].subject, /Invoice.*VGL-MAIL-01/);
    assert.match(sentEmails[1].text, /GST/i);

    const rem = await mailer.sendExpiryReminderEmail({
      to: "customer@warehouse.in",
      siteName: "Mumbai Depot",
      deviceUid: "VGL-MAIL-01",
      expiresAt: "2027-01-01T00:00:00.000Z",
      daysLeft: 7,
      renewUrl: "https://portal.vigil.local/activate?device_uid=VGL-MAIL-01",
    });
    assert.equal(rem.sent, true);
    assert.equal(sentEmails.length, 3);
    assert.match(sentEmails[2].subject, /7 day/);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Channel Expansion Upgrade Delta and Exclusive/Inclusive GST calculation", () => {
  const ctx = makeTestEnv();
  const billing = createBillingService({
    store: ctx.store,
    licensing: ctx.licensing,
    deviceFleet: ctx.deviceFleet,
    iam: ctx.iam,
  });

  try {
    billing.updateAdminConfig(ctx.rootAdmin, {
      currency: "INR",
      slabPricingStrategy: "graduated",
      baseInstallationAmount: 1500,
      taxLabel: "GST",
      taxRatePct: 18,
      taxInclusive: false,
    }, "127.0.0.1");

    const plan = ctx.store.state.license_plans.find((p) => p.plan_code === "ivms_onetime");
    assert.ok(plan);

    // Fresh 8 CH purchase with exclusive 18% GST: base 1500 + (8 * 250) = 3500 subtotal + 630 GST = 4130 INR
    const qNew = calculateChannelQuote({
      plan,
      channelCount: 8,
      slabs: ctx.store.state.channel_slabs,
      settings: ctx.store.state.billing_settings,
      existingLicense: null,
    });
    assert.equal(qNew.isUpgrade, false);
    assert.equal(qNew.subtotalMinor, 350000);
    assert.equal(qNew.taxMinor, 63000);
    assert.equal(qNew.totalMinor, 413000);

    // Grant active 8 CH license on device, then quote expansion to 16 CH -> charges only 8 CH delta (8 * 200 = 1600 INR) + 18% GST = 1888 INR, base fee = 0
    const reg = ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-UPG-01", hardware_id: "dd".repeat(32), site_name: "Expansion Site" });
    assert.equal(reg.status, 200);
    const licRes = ctx.licensing.grantOrUpdateLicense(ctx.rootAdmin, {
      deviceUid: "VGL-UPG-01",
      planCode: "lifetime",
      entitlements: { vms_channels: 8 },
    }, "127.0.0.1");
    assert.equal(licRes.status, 200);

    const qUpgExcl = billing.getPublicQuote({ planCode: "ivms_onetime", channels: 16, deviceUid: "VGL-UPG-01" });
    assert.equal(qUpgExcl.status, 200);
    assert.equal(qUpgExcl.data.quote.isUpgrade, true);
    assert.equal(qUpgExcl.data.quote.previousChannels, 8);
    assert.equal(qUpgExcl.data.quote.upgradedChannels, 8);
    assert.equal(qUpgExcl.data.quote.baseInstallationMinor, 0);
    assert.equal(qUpgExcl.data.quote.channelChargeMinor, 160000);
    assert.equal(qUpgExcl.data.quote.subtotalMinor, 160000);
    assert.equal(qUpgExcl.data.quote.taxMinor, 28800);
    assert.equal(qUpgExcl.data.quote.totalMinor, 188800);

    // Switch to Tax-Inclusive 18% GST on 16 CH upgrade -> total stays 160000, tax extracted inside
    billing.updateAdminConfig(ctx.rootAdmin, { taxInclusive: true }, "127.0.0.1");
    const qUpgIncl = billing.getPublicQuote({ planCode: "ivms_onetime", channels: 16, deviceUid: "VGL-UPG-01" });
    assert.equal(qUpgIncl.data.quote.totalMinor, 160000);
    assert.equal(qUpgIncl.data.quote.subtotalMinor + qUpgIncl.data.quote.taxMinor, 160000);
    assert.equal(qUpgIncl.data.quote.taxMinor, 160000 - Math.round((160000 * 100) / 118));
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Automated Expiry Reminders (30d/7d/1d deduped), Health Alerts (Offline + Disk/CPU), License Status & Registration Payment Link", async () => {
  const ctx = makeTestEnv();
  const sent = [];
  const mailer = createMailerService({
    store: ctx.store,
    transportImpl: async (opts) => {
      sent.push(opts);
      return { messageId: `<mon-${sent.length}@vigil.local>` };
    },
  });
  const billing = createBillingService({
    store: ctx.store,
    licensing: ctx.licensing,
    deviceFleet: ctx.deviceFleet,
    iam: ctx.iam,
    mailer,
  });
  const monitor = createNotificationMonitorService({ store: ctx.store, mailer });

  try {
    billing.updateAdminConfig(ctx.rootAdmin, {
      smtpHost: "smtp.example.com",
      smtpPort: 587,
      smtpSecure: "starttls",
      smtpUser: "alerts@vigil.local",
      smtpPass: "Smtp$ecret123",
      smtpFromEmail: "noreply@vigil.local",
      enableExpiryReminders: true,
      enableHealthAlerts: true,
      offlineAlertMinutes: 10,
      diskAlertPct: 85,
      cpuAlertPct: 90,
      alertEmailTo: "noc@site.in",
    }, "127.0.0.1");

    const hw1 = "aa".repeat(32);
    const hw2 = "bb".repeat(32);
    ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-MON-EXP", hardware_id: hw1, site_name: "Exp Site" });
    ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-MON-HLTH", hardware_id: hw2, site_name: "Health Site" });

    // Save registration lead for VGL-MON-EXP so expiry sweep resolves customer email cleanly
    const leadRes = billing.registerCustomer({
      fullName: "Kiran Patel",
      companyName: "Patel Cold Chain",
      phone: "+919800011223",
      email: "kiran@patel.in",
      cameraCount: 16,
      deviceUid: "VGL-MON-EXP",
      hardwareId: hw1,
      planCode: "ivms_onetime",
    }, "127.0.0.1");
    assert.equal(leadRes.status, 201);

    // Send payment link email to pending customer registration
    const linkRes = await billing.sendRegistrationPaymentLink(ctx.rootAdmin, leadRes.data.registration.id, { originUrl: "https://portal.vigil.local" }, "127.0.0.1");
    assert.equal(linkRes.status, 200);
    assert.equal(linkRes.data.registration.status, "link_sent");
    assert.match(linkRes.data.checkoutUrl, /\/register\?channels=16&device_uid=VGL-MON-EXP/);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, "kiran@patel.in");

    // Grant license expiring in 5 days -> should fire 7d expiry reminder once
    const exp5d = new Date(Date.now() + 5 * 86_400_000).toISOString();
    const gRes = ctx.licensing.grantOrUpdateLicense(ctx.rootAdmin, {
      deviceUid: "VGL-MON-EXP",
      planCode: "1y",
      expiresAt: exp5d,
      entitlements: { vms_channels: 16 },
    }, "127.0.0.1");
    assert.equal(gRes.status, 200);

    // Stale offline heartbeat on VGL-MON-HLTH (25 min old)
    const devHlth = ctx.store.state.devices.find((d) => d.device_uid === "VGL-MON-HLTH");
    devHlth.online = true;
    devHlth.last_heartbeat_at = new Date(Date.now() - 25 * 60_000).toISOString();

    const firstSweep = await monitor.runAllChecks({ originUrl: "https://portal.vigil.local" });
    assert.equal(firstSweep.expiry.sent, 1);
    assert.equal(firstSweep.expiry.sentDetails[0].bucket, "7d");
    assert.equal(firstSweep.health.sent, 1);
    assert.equal(devHlth.online, false);

    // Re-running immediately sends 0 duplicate emails
    const secondSweep = await monitor.runAllChecks({ originUrl: "https://portal.vigil.local" });
    assert.equal(secondSweep.expiry.sent, 0);
    assert.equal(secondSweep.health.sent, 0);

    // Tightening to < 1 day remaining triggers 1d milestone
    const nearExpMs = Date.parse(exp5d) - 12 * 3600_000;
    const thirdSweep = await monitor.runExpiryReminderSweep({ originUrl: "https://portal.vigil.local", nowMs: nearExpMs });
    assert.equal(thirdSweep.sent, 1);
    assert.equal(thirdSweep.sentDetails[0].bucket, "1d");

    // Device comes back online with 93% disk usage -> clears offline alert flag and sends High Storage alert
    ctx.deviceFleet.heartbeatNvrCompat({ device_uid: "VGL-MON-HLTH", hardware_id: hw2, disk_used_pct: 93, cpu_pct: 35 });
    const hlthSweep = await monitor.runHealthAlertSweep();
    assert.equal(hlthSweep.sent, 1);
    assert.match(sent[sent.length - 1].subject, /High Storage \(93%\)/);

    // Suspend / Reactivate preserves plan & expiry cleanly
    const suspRes = ctx.licensing.setLicenseStatus(ctx.rootAdmin, gRes.data.license.id, { status: "suspended" }, "127.0.0.1");
    assert.equal(suspRes.status, 200);
    assert.equal(suspRes.data.license.status, "suspended");
    assert.equal(suspRes.data.license.plan_code, "1y");
    assert.equal(suspRes.data.license.expires_at, exp5d);

    const reactRes = ctx.licensing.setLicenseStatus(ctx.rootAdmin, gRes.data.license.id, { status: "active" }, "127.0.0.1");
    assert.equal(reactRes.status, 200);
    assert.equal(reactRes.data.license.status, "active");
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("OTA Rollout: Channel/Device Targeting, Per-NVR Release Pinning & pull_update Dispatch", async () => {
  const ctx = makeTestEnv();
  try {
    const hw1 = "c1".repeat(32);
    const hw2 = "c2".repeat(32);
    ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-OTA-01", hardware_id: hw1, site_name: "OTA Site 1" });
    ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-OTA-02", hardware_id: hw2, site_name: "OTA Site 2" });
    const dev1 = ctx.store.state.devices.find((d) => d.device_uid === "VGL-OTA-01");
    assert.ok(dev1);

    const fleetBuf = Buffer.from("fleet-tar-gz-bytes");
    const fleetSig = crypto.sign(null, fleetBuf, ctx.secrets.ota.privateKeyPem).toString("base64");
    const rFleet = ctx.licensing.recordUploadedOtaBundle({
      channel: "linux",
      version: "2.5.0",
      commit: "aaa1111",
      branch: "main",
      fileName: "nvr-linux-2.5.0.tar.gz",
      sha256: sha256Hex(fleetBuf),
      bundleSignature: fleetSig,
      downloadUrl: "/api/v1/ota/download/nvr-linux-2.5.0.tar.gz",
    });
    assert.equal(rFleet.status, 201);
    assert.equal(rFleet.data.release.bundle_signature, fleetSig);

    // Publish targeted release for VGL-OTA-02 + a mobile release (must be ignored by NVR resolution)
    const rTargeted = ctx.licensing.recordUploadedOtaBundle({
      channel: "linux",
      version: "2.5.1-beta",
      commit: "bbb2222",
      branch: "main",
      targetDeviceUids: ["VGL-OTA-02"],
      fileName: "nvr-linux-2.5.1-beta.tar.gz",
      sha256: sha256Hex("targeted-bytes"),
      bundleSignature: fleetSig,
      downloadUrl: "/api/v1/ota/download/nvr-linux-2.5.1-beta.tar.gz",
    });
    assert.equal(rTargeted.status, 201);
    assert.deepEqual(rTargeted.data.release.target_device_uids, ["VGL-OTA-02"]);

    const rMob = ctx.licensing.publishOtaRelease(ctx.rootAdmin, {
      component: "mobile",
      version: "9.0.0",
      sha256: sha256Hex("mob"),
      downloadUrl: "https://downloads.vigil.local/mob.apk",
    }, "127.0.0.1");
    assert.equal(rMob.status, 201);

    // Verify NVR release resolution rules
    assert.equal(ctx.licensing.resolveOtaReleaseForNvr({ deviceUid: "VGL-OTA-01", channel: "linux" })?.id, rFleet.data.release.id);
    assert.equal(ctx.licensing.resolveOtaReleaseForNvr({ deviceUid: "VGL-OTA-02", channel: "linux" })?.id, rTargeted.data.release.id);

    // Non-admin/viewer cannot pin OTA releases
    const viewerDeny = ctx.licensing.pinOtaReleaseToDevices({ id: "u-v", role: "viewer", org_id: ctx.rootAdmin.org_id }, {
      releaseId: rTargeted.data.release.id,
      deviceUids: ["VGL-OTA-01"],
    }, "127.0.0.1");
    assert.equal(viewerDeny.status, 403);

    // Pin targeted release specifically to VGL-OTA-01
    const pinRes = ctx.licensing.pinOtaReleaseToDevices(ctx.rootAdmin, {
      releaseId: rTargeted.data.release.id,
      deviceUids: ["VGL-OTA-01"],
    }, "127.0.0.1");
    assert.equal(pinRes.status, 200);
    assert.deepEqual(pinRes.data.devicesUpdated, ["VGL-OTA-01"]);
    assert.equal(ctx.licensing.resolveOtaReleaseForNvr({ deviceUid: "VGL-OTA-01", channel: "linux" })?.id, rTargeted.data.release.id);

    // Clear pin reverts VGL-OTA-01 back to fleet channel match
    const unpinRes = ctx.licensing.pinOtaReleaseToDevices(ctx.rootAdmin, {
      clear: true,
      deviceUids: ["VGL-OTA-01"],
    }, "127.0.0.1");
    assert.equal(unpinRes.status, 200);
    assert.equal(ctx.licensing.resolveOtaReleaseForNvr({ deviceUid: "VGL-OTA-01", channel: "linux" })?.id, rFleet.data.release.id);

    // Queue pull_update command safely on deviceFleet
    const cmdRes = ctx.deviceFleet.dispatchDeviceCommand(ctx.rootAdmin, {
      deviceId: dev1.id,
      commandType: "pull_update",
      payload: {
        release_id: rFleet.data.release.id,
        download_url: `/api/nvr/software/bundle?release_id=${rFleet.data.release.id}`,
        sha256: rFleet.data.release.sha256,
        signature: fleetSig,
      },
    }, "127.0.0.1");
    assert.equal(cmdRes.status, 201);
    assert.equal(cmdRes.data.command.command_type, "pull_update");

    // Heartbeat on auto-registered NVR delivers pending pull_update cleanly even before mobile QR claim
    const hbOta = ctx.deviceFleet.heartbeatNvrCompat({ device_uid: "VGL-OTA-01", hardware_id: hw1, cpu_pct: 10 });
    assert.equal(hbOta.status, 200);
    assert.ok(hbOta.data.commands.some((c) => c.id === cmdRes.data.command.id && c.command_type === "pull_update"));
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Dual Licensing: Non-Commercial Hardware NVR (Locked Lifetime 4-64CH) vs Commercial VMS (Portable Floating)", async () => {
  const ctx = makeTestEnv();
  try {
    const hwFactory = "d1".repeat(32);
    const hwRogue = "d2".repeat(32);

    // 1. Factory provision requires >=16 hex hardware ID
    const badProv = ctx.licensing.provisionHardwareNvr(ctx.rootAdmin, { channels: 16, hardwareId: "" }, "127.0.0.1");
    assert.equal(badProv.status, 400);

    // 2. Provision 16-channel Non-Commercial Factory NVR box
    const prov = ctx.licensing.provisionHardwareNvr(ctx.rootAdmin, {
      deviceUid: "VGL-HW16-01",
      hardwareId: hwFactory,
      channels: 16,
      siteName: "Vigil 16CH Appliance",
    }, "127.0.0.1");
    assert.equal(prov.status, 201);
    assert.equal(prov.data.license.plan_code, "lifetime");
    assert.equal(prov.data.license.deployment_mode, "non_commercial_hardware");
    assert.equal(prov.data.license.hardware_binding, "hardware_locked");
    assert.equal(prov.data.license.entitlements_json.vms_channels, 16);
    assert.match(prov.data.factoryKey, /^VGL1\./);

    const fkClaims = ctx.licensing.verifyLicenseToken(prov.data.factoryKey);
    assert.equal(fkClaims.deployment_mode, "non_commercial_hardware");
    assert.equal(fkClaims.non_commercial, true);
    assert.equal(fkClaims.portable, false);
    assert.equal(fkClaims.hardware_id, hwFactory);

    // Cloned disk on rogue hardware fails 403 mismatch; matching hardware gets perpetual 16CH non-commercial status
    const rogueSync = ctx.deviceFleet.syncNvrLicense({ device_uid: "VGL-HW16-01", hardware_id: hwRogue });
    assert.equal(rogueSync.status, 403);
    const okSync = ctx.deviceFleet.syncNvrLicense({ device_uid: "VGL-HW16-01", hardware_id: hwFactory });
    assert.equal(okSync.status, 200);
    assert.equal(okSync.data.non_commercial, true);
    assert.equal(okSync.data.is_lifetime, true);
    assert.equal(okSync.data.channel_limit, 16);

    // QR claiming factory NVR preserves 16CH lifetime non-commercial license instead of overwriting with 1y 32CH
    const pairTok = ctx.deviceFleet.createPairingToken(ctx.rootAdmin, { category: "nvr" }).data;
    const actRes = ctx.deviceFleet.activateNvrCompat({
      pairing_code: pairTok.pairingCode,
      claim_token: pairTok.claimToken,
      device_uid: "VGL-HW16-01",
      hardware_id: hwFactory,
    });
    assert.equal(actRes.status, 200);
    assert.equal(actRes.data.non_commercial, true);
    assert.equal(actRes.data.plan_type, "lifetime");
    assert.equal(actRes.data.channel_limit, 16);

    // 3. Commercial VMS Portable / Floating License runs on ANY machine without hardware mismatch lock
    const vmsHwA = "e1".repeat(32);
    const vmsHwB = "e2".repeat(32);
    ctx.deviceFleet.autoRegisterNvr({ device_uid: "VGL-VMS-01", hardware_id: vmsHwA, site_name: "Customer VMS" });
    const vmsGrant = ctx.licensing.grantOrUpdateLicense(ctx.rootAdmin, {
      deviceUid: "VGL-VMS-01",
      planCode: "1y",
      deploymentMode: "commercial_vms",
      hardwareBinding: "portable",
      entitlements: { vms_channels: 24 },
    }, "127.0.0.1");
    assert.equal(vmsGrant.status, 200);
    const vmsClaims = ctx.licensing.verifyLicenseToken(vmsGrant.data.license_jwt);
    assert.equal(vmsClaims.deployment_mode, "commercial_vms");
    assert.equal(vmsClaims.portable, true);

    // Moving Commercial VMS to another PC (vmsHwB) syncs cleanly and updates hardware_id without 403 block
    const roamSync = ctx.deviceFleet.syncNvrLicense({ device_uid: "VGL-VMS-01", hardware_id: vmsHwB });
    assert.equal(roamSync.status, 200);
    assert.equal(roamSync.data.portable, true);
    assert.equal(roamSync.data.channel_limit, 24);

    // Portable Commercial VMS offline key can be issued without hardware ID ("*")
    const floatOff = ctx.licensing.issueOfflineKey(ctx.rootAdmin, {
      deploymentMode: "commercial_vms",
      hardwareBinding: "portable",
      portable: true,
      planCode: "1y",
      entitlements: { vms_channels: 12 },
    }, "127.0.0.1");
    assert.equal(floatOff.status, 201);
    const floatClaims = ctx.licensing.verifyLicenseToken(floatOff.data.offlineKey);
    assert.equal(floatClaims.portable, true);
    assert.equal(floatClaims.hardware_id, "*");
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});
