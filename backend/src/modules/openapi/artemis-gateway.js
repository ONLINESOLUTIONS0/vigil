import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { hmacSha256Base64, sha256Hex, timingSafeEqualStr } from "../../security/crypto-vault.js";

/**
 * HikCentral Artemis-Style OpenAPI Gateway (/artemis/api/v1/*)
 * Enforces X-Ca-Key + X-Ca-Timestamp (+-300s replay guard) + nonce dedup + Base64 HMAC-SHA256 X-Ca-Signature.
 */
export function createArtemisOpenApiGateway({ store, accessControl, attendance, getClientIpFn }) {
  function createApiClient(actor, { orgId = "", appName, scopes = ["persons:read", "attendance:read", "devices:read", "events:read"] }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner"].includes(actor.role)) {
      return { status: 403, error: "Owner/Admin required to provision OpenAPI clients." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) return { status: 403, error: "Forbidden." };
    const appKey = `vgl_ak_${crypto.randomBytes(12).toString("hex")}`;
    const appSecret = crypto.randomBytes(24).toString("base64url");
    const rec = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      app_name: String(appName || "Enterprise Integration"),
      app_key: appKey,
      app_secret_enc: store.vault.encryptSecret(appSecret),
      scopes_json: Array.isArray(scopes) ? scopes : [],
      ip_allowlist: [],
      status: "active",
      created_at: new Date().toISOString(),
    };
    store.state.api_clients.push(rec);
    store.markDirty("api_clients");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "openapi_client_create", targetRef: appKey, outcome: "success" });
    return { status: 201, data: { ok: true, client: { id: rec.id, app_name: rec.app_name, app_key: appKey, scopes: rec.scopes_json }, appSecret } };
  }

  function buildCanonicalStringToSign(method, req, pathname) {
    const verb = String(method || "GET").toUpperCase();
    const accept = String(req.headers.accept || "application/json");
    const contentType = String(req.headers["content-type"] || "application/json");
    const sigHdrNames = String(req.headers["x-ca-signature-headers"] || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
      .sort();
    const headerLines = sigHdrNames.map((h) => `${h}:${String(req.headers[h] || "")}`);
    return [verb, accept, contentType, ...headerLines, pathname].join("\n");
  }

  function authenticateArtemis(req, pathname, requiredScope = "") {
    const appKey = String(req.headers["x-ca-key"] || "").trim();
    const sig = String(req.headers["x-ca-signature"] || "").trim();
    const tsRaw = String(req.headers["x-ca-timestamp"] || "").trim();
    if (!appKey || !sig || !tsRaw) {
      return { ok: false, status: 401, error: "Missing X-Ca-Key, X-Ca-Timestamp, or X-Ca-Signature." };
    }
    const tsMs = Number(tsRaw);
    if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > 300_000) {
      return { ok: false, status: 401, error: "X-Ca-Timestamp outside +-300s replay window." };
    }
    const client = store.state.api_clients.find((c) => c.app_key === appKey && c.status === "active");
    if (!client) return { ok: false, status: 401, error: "Unknown or revoked X-Ca-Key." };

    const clientIp = getClientIpFn(req);
    if (Array.isArray(client.ip_allowlist) && client.ip_allowlist.length > 0 && !client.ip_allowlist.includes(clientIp)) {
      return { ok: false, status: 403, error: "Source IP not in API client allowlist." };
    }
    if (requiredScope && !client.scopes_json.includes(requiredScope) && !client.scopes_json.includes("*")) {
      return { ok: false, status: 403, error: `Missing OpenAPI scope '${requiredScope}'.` };
    }

    const appSecret = store.vault.decryptSecret(client.app_secret_enc);
    const strToSign = buildCanonicalStringToSign(req.method, req, pathname);
    const expectedSig = hmacSha256Base64(appSecret, strToSign);
    if (!timingSafeEqualStr(sig, expectedSig)) {
      appendAuditEntry(store, { orgId: client.org_id, actorIp: clientIp, action: "openapi_invalid_sig", targetRef: appKey, outcome: "denied" });
      return { ok: false, status: 401, error: "Invalid X-Ca-Signature." };
    }

    // Replay nonce guard for signed requests (when X-Ca-Nonce present or unique sig+ts)
    const replayId = sha256Hex(`${appKey}|${tsRaw}|${String(req.headers["x-ca-nonce"] || sig)}`);
    const nowMs = Date.now();
    store.state.replay_nonces = store.state.replay_nonces.filter((n) => n.exp > nowMs);
    if (store.state.replay_nonces.some((n) => n.id === replayId)) {
      return { ok: false, status: 401, error: "Replayed signed OpenAPI request rejected." };
    }
    store.state.replay_nonces.push({ id: replayId, exp: nowMs + 310_000 });
    return { ok: true, client };
  }

  function handleArtemisRoute(req, pathname, body = {}) {
    if (req.method === "POST" && pathname === "/artemis/api/v1/resource/persons") {
      const auth = authenticateArtemis(req, pathname, "persons:read");
      if (!auth.ok) return { status: auth.status, data: { error: auth.error } };
      const persons = store.state.persons.filter((p) => p.org_id === auth.client.org_id);
      return { status: 200, data: { code: "0", msg: "success", data: { total: persons.length, list: persons } } };
    }
    if (req.method === "POST" && pathname === "/artemis/api/v1/attendance/daily") {
      const auth = authenticateArtemis(req, pathname, "attendance:read");
      if (!auth.ok) return { status: auth.status, data: { error: auth.error } };
      const rep = attendance.computeDailyReport(auth.client.org_id, { dateStr: body.date || new Date().toISOString().slice(0, 10) });
      return { status: 200, data: { code: "0", msg: "success", data: rep } };
    }
    if (req.method === "POST" && pathname === "/artemis/api/v1/acs/doors/unlock") {
      const auth = authenticateArtemis(req, pathname, "doors:control");
      if (!auth.ok) return { status: auth.status, data: { error: auth.error } };
      const syntheticActor = { id: null, email: `openapi:${auth.client.app_key}`, role: "operator", org_id: auth.client.org_id };
      const r = accessControl.remoteUnlockDoor(syntheticActor, body.doorId, { via: "artemis_openapi" }, getClientIpFn(req));
      return { status: r.status, data: r.status === 200 ? { code: "0", msg: "success", data: r.data } : { code: String(r.status), msg: r.error } };
    }
    if (req.method === "POST" && pathname === "/artemis/api/v1/events/search") {
      const auth = authenticateArtemis(req, pathname, "events:read");
      if (!auth.ok) return { status: auth.status, data: { error: auth.error } };
      const list = store.state.acs_attendance_events.filter((e) => e.org_id === auth.client.org_id).slice(0, Math.min(200, Number(body.limit || 50)));
      return { status: 200, data: { code: "0", msg: "success", data: { total: list.length, list } } };
    }
    return null;
  }

  return {
    createApiClient,
    buildCanonicalStringToSign,
    authenticateArtemis,
    handleArtemisRoute,
  };
}
