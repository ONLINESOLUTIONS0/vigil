import test from "node:test";
import assert from "node:assert/strict";
import { createMeshBridge } from "../src/modules/p2p/mesh-bridge.js";

test("mesh bridge is disabled without a strong secret", async () => {
  const b = createMeshBridge({ env: {}, fetchImpl: async () => { throw new Error("must not call"); } });
  assert.equal(b.isEnabled(), false);
  const r = await b.requestMobileKey({ deviceUid: "NVR-1" });
  assert.equal(r.ok, false);
});

test("mesh bridge sends secret header and parses keys", async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, opts });
    return { ok: true, status: 200, json: async () => ({ ok: true, auth_key: "k1", control_url: "https://vpn.absnet.in", mesh_ip: "100.64.0.9" }) };
  };
  const b = createMeshBridge({ env: { VIGIL_MESH_BRIDGE_SECRET: "0123456789abcdef0123", VIGIL_MESH_BRIDGE_URL: "https://hs.example/portal/" }, fetchImpl });
  assert.equal(b.isEnabled(), true);
  const r = await b.requestMobileKey({ deviceUid: "NVR-ABC" });
  assert.equal(r.ok, true);
  assert.equal(r.data.auth_key, "k1");
  assert.equal(calls[0].url, "https://hs.example/portal/api/internal/vigil/mesh/mobile-key");
  assert.equal(calls[0].opts.headers["X-Vigil-Bridge-Secret"], "0123456789abcdef0123");
  assert.deepEqual(JSON.parse(calls[0].opts.body), { device_uid: "NVR-ABC" });
});

test("mesh bridge surfaces upstream errors without throwing", async () => {
  const fetchImpl = async () => ({ ok: false, status: 409, json: async () => ({ detail: "NVR has not joined the mesh yet" }) });
  const b = createMeshBridge({ env: { VIGIL_MESH_BRIDGE_SECRET: "0123456789abcdef0123" }, fetchImpl, logger: null });
  const r = await b.requestNvrKey({ deviceUid: "NVR-ABC" });
  assert.equal(r.ok, false);
  assert.equal(r.status, 409);
  assert.match(r.error, /not joined/);
});

test("VIGIL_MESH_ENABLED=0 force-disables the bridge", () => {
  const b = createMeshBridge({ env: { VIGIL_MESH_BRIDGE_SECRET: "0123456789abcdef0123", VIGIL_MESH_ENABLED: "0" } });
  assert.equal(b.isEnabled(), false);
});
