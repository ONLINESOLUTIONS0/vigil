import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";
import { calculateChannelQuote } from "../src/modules/licensing/billing-service.js";

async function reqJson(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    body: opts.body !== undefined ? (typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body)) : undefined,
  });
  const text = await res.text();
  let json = {};
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json };
}

async function bootApp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-p2-"));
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

  const app = await createVigilPortalApp({ dataDir: dir, httpPort: 0, httpsPort: 0, host: "127.0.0.1", enableGateways: false });
  const ports = await app.start();
  const base = `http://127.0.0.1:${ports.httpPort}`;
  const initPw = fs.readFileSync(path.join(dir, ".initial-superadmin-password"), "utf8").trim();
  const login = await reqJson(`${base}/api/v1/auth/login`, { method: "POST", body: { email: "admin@vigil-portal.local", password: initPw } });
  await reqJson(`${base}/api/v1/auth/change-password`, {
    method: "POST",
    headers: { Authorization: `Bearer ${login.json.accessToken}` },
    body: { currentPassword: initPw, newPassword: "SuperAdmin#2026!Phase2" },
  });
  const adminTok = (await reqJson(`${base}/api/v1/auth/login`, { method: "POST", body: { email: "admin@vigil-portal.local", password: "SuperAdmin#2026!Phase2" } })).json.accessToken;
  return {
    app, base, adminTok,
    cleanup: async () => {
      await app.stop();
      if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
      if (prevExpose === undefined) delete process.env.VIGIL_EXPOSE_TEST_OTP; else process.env.VIGIL_EXPOSE_TEST_OTP = prevExpose;
      if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
      if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
      if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

test("Phase 2: Renewal base fee fix, camera downgrade guard, refund webhook, partner credit pool, handover, transfer, unbind request, migration & co-branding", async () => {
  const ctx = await bootApp();
  try {
    const H = (tok) => ({ Authorization: `Bearer ${tok}` });

    // 1. Renewal of active channel-slab license does NOT re-charge base installation fee
    const plan = { pricing_model: "channel_slab", include_base_fee: true, rate_multiplier_pct: 100, currency: "INR" };
    const slabs = [{ min_channels: 1, max_channels: 32, per_channel_minor: 10000, active: true }];
    const settings = { base_installation_minor: 150000, slab_pricing_strategy: "graduated" };
    const activeLic = { status: "active", plan_code: "1y", expires_at: new Date(Date.now() + 100 * 86400_000).toISOString(), entitlements_json: { vms_channels: 16 } };
    const qNew = calculateChannelQuote({ plan, channelCount: 16, slabs, settings, existingLicense: null });
    const qRenew = calculateChannelQuote({ plan, channelCount: 16, slabs, settings, existingLicense: activeLic });
    assert.equal(qNew.baseInstallationMinor, 150000);
    assert.equal(qRenew.baseInstallationMinor, 0);

    // 2. Partner org + Co-Branding + Credit Pool
    const pOrg = (await reqJson(`${ctx.base}/api/v1/orgs`, { method: "POST", headers: H(ctx.adminTok), body: { name: "Star Security", orgType: "partner" } })).json.org;
    await reqJson(`${ctx.base}/api/v1/users`, {
      method: "POST", headers: H(ctx.adminTok),
      body: { orgId: pOrg.id, email: "dealer@star.in", fullName: "Star Dealer", password: "Dealer#2026!Strong", role: "partner_admin" },
    });
    const dealerTok = (await reqJson(`${ctx.base}/api/v1/auth/login`, { method: "POST", body: { email: "dealer@star.in", password: "Dealer#2026!Strong" } })).json.accessToken;

    const br = await reqJson(`${ctx.base}/api/v1/orgs/${pOrg.id}/branding`, {
      method: "PUT", headers: H(dealerTok),
      body: { brandName: "StarCam Cloud", supportPhone: "+91-9800000000", primaryColor: "#10b981" },
    });
    assert.equal(br.status, 200);
    assert.equal(br.json.org.branding_json.brandName, "StarCam Cloud");

    // Partner registers NVR with 6 online cameras
    const regDev = await reqJson(`${ctx.base}/api/v1/devices`, {
      method: "POST", headers: H(dealerTok),
      body: { deviceUid: "VGL-P2-BOX", hardwareId: "00112233445566778899aabbccddeeff", category: "nvr", protocol: "isup5", isupKey: "StrongKey#2026" },
    });
    const devId = regDev.json.device.id;
    const rawDev = ctx.app.services.store.state.devices.find((d) => d.id === devId);
    rawDev.telemetry_json = { ...(rawDev.telemetry_json || {}), online_cameras: 6 };

    // Downgrade below active online cameras blocked (400)
    const badDown = await reqJson(`${ctx.base}/api/v1/licenses/grant`, {
      method: "POST", headers: H(ctx.adminTok),
      body: { deviceId: devId, vmsChannels: 4, planCode: "1y" },
    });
    assert.equal(badDown.status, 400);

    // Partner Credit Pool top-up & redeem
    const topup = await reqJson(`${ctx.base}/api/v1/partners/credits/topup`, {
      method: "POST", headers: H(ctx.adminTok),
      body: { partnerOrgId: pOrg.id, channelCredits: 24, doorCredits: 4, aiCredits: 2, note: "Starter pack" },
    });
    assert.equal(topup.status, 200);
    const redeem = await reqJson(`${ctx.base}/api/v1/partners/credits/redeem`, {
      method: "POST", headers: H(dealerTok),
      body: { deviceId: devId, channels: 16, acsDoors: 2, aiChannels: 2, planCode: "1y" },
    });
    assert.equal(redeem.status, 200);
    assert.equal(redeem.json.wallet.channel_credits, 8);
    assert.equal(redeem.json.license.entitlements_json.ai_channels, 2);

    // 3. Site Handover -> Customer Accepts -> Auto Maintenance Grant Created!
    const cust = (await reqJson(`${ctx.base}/api/nvr/mobile/register`, {
      method: "POST", body: { email: "buyer@mall.in", name: "Mall Owner", password: "Buyer#2026!Strong", orgName: "Mall Pvt Ltd" },
    })).json;
    const hnd = await reqJson(`${ctx.base}/api/v1/devices/handovers`, {
      method: "POST", headers: H(dealerTok),
      body: { deviceIds: [devId], customerEmail: "buyer@mall.in", requestedGrantScope: "health_only", requestedGrantHours: 168 },
    });
    assert.equal(hnd.status, 201);
    const hAcc = await reqJson(`${ctx.base}/api/v1/devices/handovers/accept`, {
      method: "POST", headers: H(cust.token),
      body: { handoverToken: hnd.json.handoverToken, approveMaintenanceGrant: true },
    });
    assert.equal(hAcc.status, 200);
    assert.ok(hAcc.json.partnerGrant);
    assert.equal(hAcc.json.partnerGrant.scope, "health_only");
    assert.deepEqual(hAcc.json.transferredDevices, ["VGL-P2-BOX"]);

    // 4. Unbind Request & Dead-Server Hardware Migration
    const other = (await reqJson(`${ctx.base}/api/nvr/mobile/register`, {
      method: "POST", body: { email: "newowner@mall.in", name: "New Owner", password: "NewOwn#2026!Strong", orgName: "New Org" },
    })).json;
    const ubReq = await reqJson(`${ctx.base}/api/v1/devices/unbind-requests`, {
      method: "POST", headers: H(other.token),
      body: { deviceUid: "VGL-P2-BOX", reason: "Bought store" },
    });
    assert.equal(ubReq.status, 201);

    // Dead-server migration request by customer -> pending -> super_admin approves!
    const licId = redeem.json.license.id;
    const migReq = await reqJson(`${ctx.base}/api/v1/licenses/${licId}/migrate-hardware`, {
      method: "POST", headers: H(cust.token),
      body: { newHardwareId: "ffeeddccbbaa99887766554433221100", mode: "dead_server", reason: "Motherboard died" },
    });
    assert.equal(migReq.status, 202);
    const migApp = await reqJson(`${ctx.base}/api/v1/licenses/migrations/${migReq.json.migration.id}/resolve`, {
      method: "POST", headers: H(ctx.adminTok),
      body: { action: "approve" },
    });
    assert.equal(migApp.status, 200);
    assert.equal(ctx.app.services.store.state.devices.find((d) => d.id === devId).hardware_id, "ffeeddccbbaa99887766554433221100");

    // Ownership transfer works cleanly
    const xfer = await reqJson(`${ctx.base}/api/v1/devices/transfer-ownership`, {
      method: "POST", headers: H(cust.token),
      body: { deviceUid: "VGL-P2-BOX", targetEmail: "newowner@mall.in" },
    });
    assert.equal(xfer.status, 200);
    assert.equal(ctx.app.services.store.state.devices.find((d) => d.id === devId).telemetry_json.claimed_by_email, "newowner@mall.in");

    // Unbind request resolved by new owner -> unbinds cleanly
    const ubRes = await reqJson(`${ctx.base}/api/v1/devices/unbind-requests/${ubReq.json.request.id}/resolve`, {
      method: "POST", headers: H(other.token),
      body: { action: "approve" },
    });
    assert.equal(ubRes.status, 200);

    // 5. Stripe refund webhook suspends linked timed license
    ctx.app.services.billing.updateAdminConfig(ctx.app.services.store.state.portal_users[0], {
      gatewayProvider: "stripe", stripePublishableKey: "pk_1", stripeSecretKey: "sk_1", stripeWebhookSecret: "whsec_ref",
    });
    ctx.app.services.store.state.billing_orders.push({
      id: "ord-ref-1", order_number: "VGL-ORD-REF", org_id: other.user.org_id, device_id: devId, device_uid: "VGL-P2-BOX",
      plan_code: "1y", plan_name: "1Y", channel_count: 16, currency: "INR", amount_minor: 10000, gateway: "stripe",
      gateway_payment_id: "pi_refund_me", status: "paid", created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    });
    const rBody = JSON.stringify({ type: "charge.refunded", data: { object: { payment_intent: "pi_refund_me" } } });
    const ts = Math.floor(Date.now() / 1000);
    const sig = `t=${ts},v1=${crypto.createHmac("sha256", "whsec_ref").update(`${ts}.${rBody}`).digest("hex")}`;
    const rWh = await reqJson(`${ctx.base}/api/public/billing/webhook/stripe`, {
      method: "POST", headers: { "stripe-signature": sig }, body: rBody,
    });
    assert.equal(rWh.status, 200);
    assert.equal(rWh.json.refunded, true);
    assert.equal(ctx.app.services.store.state.licenses.find((l) => l.id === licId).status, "suspended");
  } finally {
    await ctx.cleanup();
  }
});
