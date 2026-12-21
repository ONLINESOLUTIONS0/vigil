import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";
import { buildEffectiveShareAcl, isShareScheduleOpen } from "../src/modules/devices/device-fleet-service.js";
import { verifyEd25519Data } from "../src/security/jwt-authority.js";

async function reqJson(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  let json = {};
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json };
}

async function bootApp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-p1-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevExpose = process.env.VIGIL_EXPOSE_TEST_OTP;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_EXPOSE_TEST_OTP = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;

  const app = await createVigilPortalApp({
    dataDir: dir,
    httpPort: 0,
    httpsPort: 0,
    host: "127.0.0.1",
    enableGateways: false,
  });
  const ports = await app.start();
  const base = `http://127.0.0.1:${ports.httpPort}`;
  const initPw = fs.readFileSync(path.join(dir, ".initial-superadmin-password"), "utf8").trim();
  const login = await reqJson(`${base}/api/v1/auth/login`, {
    method: "POST",
    body: { email: "admin@vigil-portal.local", password: initPw },
  });
  await reqJson(`${base}/api/v1/auth/change-password`, {
    method: "POST",
    headers: { Authorization: `Bearer ${login.json.accessToken}` },
    body: { currentPassword: initPw, newPassword: "SuperAdmin#2026!Phase1" },
  });
  const reLogin = await reqJson(`${base}/api/v1/auth/login`, {
    method: "POST",
    body: { email: "admin@vigil-portal.local", password: "SuperAdmin#2026!Phase1" },
  });

  const cleanup = async () => {
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevExpose === undefined) delete process.env.VIGIL_EXPOSE_TEST_OTP; else process.env.VIGIL_EXPOSE_TEST_OTP = prevExpose;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    fs.rmSync(dir, { recursive: true, force: true });
  };
  return { app, base, adminTok: reLogin.json.accessToken, cleanup };
}

test("Phase 1: Partner grant scope enforcement, Share ACL/Schedule/Pause/Invite/QR, Lifetime guard, Dynamic Grace & Signed CRL", async () => {
  const ctx = await bootApp();
  try {
    const authHdr = (tok) => ({ Authorization: `Bearer ${tok}` });

    // 1. Setup Partner org + Partner admin + Independent Customer owner + NVR
    const pOrg = (await reqJson(`${ctx.base}/api/v1/orgs`, {
      method: "POST",
      headers: authHdr(ctx.adminTok),
      body: { name: "Apex Partner", orgType: "partner" },
    })).json.org;
    await reqJson(`${ctx.base}/api/v1/users`, {
      method: "POST",
      headers: authHdr(ctx.adminTok),
      body: { orgId: pOrg.id, email: "tech@apex.in", fullName: "Apex Tech", password: "Partner#2026!Pass", role: "partner_admin" },
    });
    const partnerTok = (await reqJson(`${ctx.base}/api/v1/auth/login`, {
      method: "POST",
      body: { email: "tech@apex.in", password: "Partner#2026!Pass" },
    })).json.accessToken;

    const cReg = await reqJson(`${ctx.base}/api/nvr/mobile/register`, {
      method: "POST",
      body: { email: "owner@shop.in", name: "Shop Owner", password: "Owner#2026!Strong", orgName: "Shop Ltd" },
    });
    assert.equal(cReg.status, 201);
    const ownerTok = cReg.json.token;

    // Neutral brand fallback check (B9)
    const hwId = "11223344556677889900aabbccddeeff";
    const autoReg = await reqJson(`${ctx.base}/api/nvr/auto-register`, {
      method: "POST",
      body: {
        device_uid: "VGL-P1-TEST",
        hardware_id: hwId,
        verification_code: "VRF123",
        cameras: [{ id: "cam1", channel: 1, name: "Gate", online: true }, { id: "cam2", channel: 2, name: "Vault", online: true }],
      },
    });
    assert.equal(autoReg.status, 200);
    const rawDev = ctx.app.services.store.state.devices.find((d) => d.device_uid === "VGL-P1-TEST");
    assert.ok(!String(rawDev.telemetry_json.site_name || "").includes("WeiLink"), "Default site_name must not hardcode WeiLink");

    const claim = await reqJson(`${ctx.base}/api/nvr/mobile/pair`, {
      method: "POST",
      headers: authHdr(ownerTok),
      body: { device_uid: "VGL-P1-TEST", verify_code: "VRF123" },
    });
    assert.equal(claim.status, 200);
    const devId = claim.json.device.id;

    // 2. Partner Grant ENUM + Scope Enforcement (B1 + B2)
    const badScope = await reqJson(`${ctx.base}/api/v1/partner-grants`, {
      method: "POST",
      headers: authHdr(ownerTok),
      body: { partnerOrgId: pOrg.id, scope: "full_admin_hack", hours: 2 },
    });
    assert.equal(badScope.status, 400);

    const gHealth = await reqJson(`${ctx.base}/api/v1/partner-grants`, {
      method: "POST",
      headers: authHdr(ownerTok),
      body: { partnerOrgId: pOrg.id, scope: "health_only", hours: 4 },
    });
    assert.equal(gHealth.status, 201);
    const grantId = gHealth.json.grant.id;

    // Can list device summary, CANNOT read settings / update settings / reboot / unbind / share!
    const pDevs = await reqJson(`${ctx.base}/api/v1/devices`, { headers: authHdr(partnerTok) });
    assert.equal(pDevs.json.devices.length, 1);
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices/${devId}/settings`, { headers: authHdr(partnerTok) })).status, 403);
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices/${devId}/settings`, { method: "PUT", headers: authHdr(partnerTok), body: { airGapMode: false } })).status, 403);
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices/command`, { method: "POST", headers: authHdr(partnerTok), body: { deviceId: devId, commandType: "reboot" } })).status, 403);
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices/unbind`, { method: "POST", headers: authHdr(partnerTok), body: { device_uid: "VGL-P1-TEST" } })).status, 403);
    assert.equal((await reqJson(`${ctx.base}/api/v1/shares`, { method: "POST", headers: authHdr(partnerTok), body: { deviceId: devId, recipientEmail: "owner@shop.in" } })).status, 403);

    // Grants list & revoke work
    const gList = await reqJson(`${ctx.base}/api/v1/partner-grants`, { headers: authHdr(ownerTok) });
    assert.equal(gList.json.grants.length, 1);
    const gOta = await reqJson(`${ctx.base}/api/v1/partner-grants`, {
      method: "POST",
      headers: authHdr(ownerTok),
      body: { partnerOrgId: pOrg.id, scope: "firmware_ota", hours: 4 },
    });
    assert.equal(gOta.status, 201);
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices/command`, { method: "POST", headers: authHdr(partnerTok), body: { deviceId: devId, commandType: "pull_update" } })).status, 201);
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices/command`, { method: "POST", headers: authHdr(partnerTok), body: { deviceId: devId, commandType: "reboot" } })).status, 403);
    await reqJson(`${ctx.base}/api/v1/partner-grants/${grantId}`, { method: "DELETE", headers: authHdr(ownerTok) });
    await reqJson(`${ctx.base}/api/v1/partner-grants/${gOta.json.grant.id}`, { method: "DELETE", headers: authHdr(ownerTok) });
    assert.equal((await reqJson(`${ctx.base}/api/v1/devices`, { headers: authHdr(partnerTok) })).json.devices.length, 0);

    // 3. Share Invite (unregistered email) -> Register -> Inbox Accept -> Full ACL + Pause + Schedule (B3)
    const inv = await reqJson(`${ctx.base}/api/v1/shares/invite`, {
      method: "POST",
      headers: authHdr(ownerTok),
      body: {
        deviceId: devId,
        recipientEmail: "guard@shop.in",
        deliveryChannel: "email",
        allowedChannels: ["cam1"],
        canLive: true,
        canPlayback: true,
        canPtz: false,
        canTalk: true,
        canExport: false,
        canUnlockDoor: true,
        canReceiveAlerts: true,
        validHours: 12,
      },
    });
    assert.equal(inv.status, 201);
    assert.ok(inv.json.inviteToken.startsWith("vgl_share_"));

    // Guard registers later and accepts from inbox
    const gReg = await reqJson(`${ctx.base}/api/nvr/mobile/register`, {
      method: "POST",
      body: { email: "guard@shop.in", name: "Guard", password: "Guard#2026!Strong", orgName: "Guard Org" },
    });
    const guardTok = gReg.json.token;
    const inbox = await reqJson(`${ctx.base}/api/nvr/mobile/shares/inbox`, { headers: authHdr(guardTok) });
    assert.equal(inbox.json.invites.length, 1);

    const acc = await reqJson(`${ctx.base}/api/nvr/mobile/shares/invites/${inbox.json.invites[0].id}/respond`, {
      method: "POST",
      headers: authHdr(guardTok),
      body: { action: "accept" },
    });
    assert.equal(acc.status, 200);
    const shareId = acc.json.share.id;
    assert.equal(acc.json.share_acl.can_talk, true);
    assert.equal(acc.json.share_acl.can_unlock_door, true);
    assert.equal(acc.json.share_acl.can_live, true);
    assert.equal(acc.json.share_acl.can_export, false);
    assert.equal(acc.json.share_acl.can_receive_alerts, true);
    assert.ok(acc.json.share_acl.expires_at);
    assert.deepEqual(acc.json.share_acl.allowed_channels, ["cam1"]);

    // verify-device preserves ALL share ACL fields
    const vd = await reqJson(`${ctx.base}/api/nvr/mobile/verify-device`, {
      method: "POST",
      body: { mobile_token: guardTok, device_uid: "VGL-P1-TEST" },
    });
    assert.equal(vd.status, 200);
    assert.equal(vd.json.acl.can_talk, true);
    assert.equal(vd.json.acl.can_unlock_door, true);
    assert.equal(vd.json.acl.can_export, false);

    // Relay enforces camera channel + export restriction right on Vigil Portal
    const blockedExport = await reqJson(`${ctx.base}/api/nvr/relay/VGL-P1-TEST/api/recordings/download?id=1`, { headers: authHdr(guardTok) });
    assert.equal(blockedExport.status, 403);
    const blockedCam = await reqJson(`${ctx.base}/api/nvr/relay/VGL-P1-TEST/api/cameras/cam2/thumb`, { headers: authHdr(guardTok) });
    assert.equal(blockedCam.status, 403);

    // Pause blocks access immediately; resume restores
    await reqJson(`${ctx.base}/api/v1/shares/${shareId}`, { method: "PATCH", headers: authHdr(ownerTok), body: { paused: true } });
    assert.equal((await reqJson(`${ctx.base}/api/nvr/mobile/devices`, { headers: authHdr(guardTok) })).json.devices.length, 0);
    await reqJson(`${ctx.base}/api/v1/shares/${shareId}`, { method: "PATCH", headers: authHdr(ownerTok), body: { paused: false } });
    assert.equal((await reqJson(`${ctx.base}/api/nvr/mobile/devices`, { headers: authHdr(guardTok) })).json.devices.length, 1);

    // QR Share Invite works too
    const qrInv = await reqJson(`${ctx.base}/api/v1/shares/invite`, {
      method: "POST",
      headers: authHdr(ownerTok),
      body: { deviceId: devId, deliveryChannel: "qr", canLive: true, validHours: 6 },
    });
    assert.equal(qrInv.status, 201);
    const qrAcc = await reqJson(`${ctx.base}/api/nvr/mobile/shares/accept-qr`, {
      method: "POST",
      headers: authHdr(guardTok),
      body: { token: qrInv.json.inviteToken },
    });
    assert.equal(qrAcc.status, 200);

    // Overnight schedule helper check (20:00 -> 08:00 IST, offset +330)
    const sched = { days: [1], start: "20:00", end: "08:00", tzOffsetMin: 330 };
    assert.equal(isShareScheduleOpen(sched, Date.parse("2026-12-21T16:00:00Z")), true);  // Mon 21:30 IST
    assert.equal(isShareScheduleOpen(sched, Date.parse("2026-12-22T01:30:00Z")), true);  // Tue 07:00 IST
    assert.equal(isShareScheduleOpen(sched, Date.parse("2026-12-22T05:00:00Z")), false); // Tue 10:30 IST

    // Helper sanity
    assert.equal(buildEffectiveShareAcl({ allowed_channels: [], can_talk: 1 }).can_talk, true);

    // 4. Lifetime license downgrade protection + dynamic grace hours (B5 + B7)
    const prov = await reqJson(`${ctx.base}/api/v1/licensing/provision-hardware-nvr`, {
      method: "POST",
      headers: authHdr(ctx.adminTok),
      body: { hardwareId: "aabbccddeeff00112233445566778899", channels: 8, siteName: "Factory Box" },
    });
    assert.equal(prov.status, 201);
    const boxDev = ctx.app.services.store.state.devices.find((d) => d.id === prov.json.device.id);
    const afterPaid = ctx.app.services.licensing.grantLicenseFromPaidOrder({
      device: boxDev,
      planCode: "1m",
      durationDays: 30,
      isLifetime: false,
      entitlements: { vms_channels: 16 },
      orderNumber: "TEST-UPG-1",
    });
    assert.equal(afterPaid.license.plan_code, "lifetime");
    assert.ok(String(afterPaid.license.expires_at).startsWith("2099"));
    assert.equal(afterPaid.license.deployment_mode, "non_commercial_hardware");
    assert.equal(afterPaid.license.hardware_binding, "hardware_locked");
    assert.equal(afterPaid.license.entitlements_json.vms_channels, 16);

    // Dynamic offline grace: trial -> 24h, 1m -> 168h
    const trialRes = ctx.app.services.licensing.grantOrUpdateLicense(
      ctx.app.services.store.state.portal_users[0],
      { deviceId: devId, planCode: "trial", durationDays: 7, entitlements: { vms_channels: 8 } }
    );
    const trialPayload = JSON.parse(Buffer.from(trialRes.data.license_jwt.split(".")[1], "base64url").toString("utf8"));
    assert.equal(trialPayload.offline_grace_hours, 24);

    // 5. Offline Key Revoke + Ed25519 Signed CRL (B7)
    const offKey = prov.json.keyRecord;
    const rev = await reqJson(`${ctx.base}/api/v1/licenses/offline-keys/${offKey.id}/revoke`, {
      method: "POST",
      headers: authHdr(ctx.adminTok),
      body: { reason: "Hardware replaced" },
    });
    assert.equal(rev.status, 200);
    const crl = await reqJson(`${ctx.base}/api/nvr/licenses/crl`);
    assert.equal(crl.status, 200);
    assert.ok(crl.json.revoked_jtis.includes(offKey.jti));
    const canonical = JSON.stringify({ revoked_jtis: crl.json.revoked_jtis, generated_at: crl.json.generated_at });
    assert.equal(verifyEd25519Data(canonical, crl.json.signature, crl.json.signing_public_key_pem), true);
  } finally {
    await ctx.cleanup();
  }
});
