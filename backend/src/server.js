import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createMysqlAdapter } from "./db/mysql-adapter.js";
import { createPortalStore } from "./db/store.js";
import { verifyIsapiWebhookSignature } from "./gateways/isapi-onvif-adapter.js";
import { createIsup5Gateway } from "./gateways/isup5-gateway.js";
import { createVdpSipGateway } from "./gateways/vdp-sip-gateway.js";
import { createAccessControlService } from "./modules/control/access-control-service.js";
import { createAttendanceService } from "./modules/control/attendance-service.js";
import { createDeviceFleetService } from "./modules/devices/device-fleet-service.js";
import { createIamService } from "./modules/iam/iam-service.js";
import { createBillingService } from "./modules/licensing/billing-service.js";
import { createLicensingService } from "./modules/licensing/licensing-service.js";
import { createMailerService } from "./modules/notifications/mailer-service.js";
import { createNotificationMonitorService } from "./modules/notifications/monitor-service.js";
import { createArtemisOpenApiGateway } from "./modules/openapi/artemis-gateway.js";
import { createP2pService } from "./modules/p2p/p2p-service.js";
import { appendAuditEntry, verifyAuditChain } from "./security/audit-chain.js";
import { createCryptoVault } from "./security/crypto-vault.js";
import { buildSecurityHeaders, createRateLimiter, getClientIp, isSameOriginRequest } from "./security/http-security.js";
import { exportRsaJwk } from "./security/jwt-authority.js";
import { loadPortalSecrets } from "./security/secrets-manager.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const UI_DIR = path.join(REPO_ROOT, "portal-ui");

(function loadLocalEnvFile() {
  if (process.env.VIGIL_IGNORE_DOTENV === "1") return;
  const envPath = path.join(REPO_ROOT, ".env");
  if (!fs.existsSync(envPath)) return;
  for (const rawLine of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
})();

function parseCookies(req) {
  const raw = String(req.headers.cookie || "");
  const out = {};
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) {
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
  }
  return out;
}

function readRawBody(req, maxBytes = 4_194_304) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) {
        req.destroy();
        reject(new Error("Payload too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function timingSafeKeyMatch(a, b) {
  const aBuf = Buffer.from(String(a || ""), "utf8");
  const bBuf = Buffer.from(String(b || ""), "utf8");
  if (!aBuf.length || aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function readJsonBody(req, maxBytes = 2_097_152) {
  return readRawBody(req, maxBytes).then((buf) => {
    const raw = buf.toString("utf8");
    if (!raw.trim()) return { parsed: {}, raw };
    try {
      return { parsed: JSON.parse(raw), raw };
    } catch {
      throw new Error("Invalid JSON payload");
    }
  });
}

function sendJson(req, res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    ...buildSecurityHeaders(req),
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

const UI_MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".webp": "image/webp",
};

function serveUiFile(req, res, fileName, headerOpts = {}) {
  const safeName = path.basename(fileName);
  const fullPath = path.join(UI_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return sendJson(req, res, 404, { error: "UI asset not found" });
  }
  const ext = path.extname(safeName).toLowerCase();
  const mime = UI_MIME_TYPES[ext] || "application/octet-stream";
  res.writeHead(200, {
    ...buildSecurityHeaders(req, headerOpts),
    "Content-Type": mime,
    "Cache-Control": ext === ".html" ? "no-store" : "public, max-age=300",
  });
  fs.createReadStream(fullPath).pipe(res);
}

export async function createVigilPortalApp({
  dataDir = process.env.VIGIL_DATA_DIR ? path.resolve(process.env.VIGIL_DATA_DIR) : path.join(REPO_ROOT, "data"),
  httpPort = Number(process.env.PORT || 8080),
  httpsPort = Number(process.env.HTTPS_PORT || 8443),
  isupCmsPort = Number(process.env.ISUP_CMS_PORT || 7660),
  isupAmsPort = Number(process.env.ISUP_AMS_PORT || 7661),
  stunPort = Number(process.env.STUN_PORT || 3478),
  sipPort = Number(process.env.SIP_PORT || 5060),
  host = process.env.HOST || "127.0.0.1",
  gatewayHost = process.env.GATEWAY_HOST || host,
  enableGateways = true,
  sendOtpHook = null,
  mailerTransportHook = null,
} = {}) {
  const secrets = loadPortalSecrets({ dataDir, autoBootstrap: process.env.VIGIL_AUTO_BOOTSTRAP === "1" || process.env.NODE_ENV !== "production" });
  const vault = createCryptoVault(secrets.masterKey);
  const mysql = await createMysqlAdapter();
  const preloadedTables = mysql ? await mysql.loadAllTables() : null;
  const store = createPortalStore({ dataDir, vault, mysql, preloadedTables });
  await store.flushSync();

  const mailer = createMailerService({
    store,
    ...(mailerTransportHook ? { transportImpl: mailerTransportHook } : {}),
  });
  const iam = createIamService({ store, secrets, sendOtpHook, mailerHook: sendOtpHook ? null : mailer });
  const licensing = createLicensingService({ store, secrets });
  let p2p;
  const deviceFleet = createDeviceFleetService({
    store,
    licensing,
    secrets,
    onDeviceEvent: (uid, ev) => p2p?.pushEventToNvr(uid, ev),
  });
  const billing = createBillingService({
    store,
    licensing,
    deviceFleet,
    iam,
    mailer,
    onDeviceEvent: (uid, ev) => p2p?.pushEventToNvr(uid, ev),
  });
  const monitor = createNotificationMonitorService({ store, mailer });

  let accessControl;
  const isupGateway = createIsup5Gateway({
    store,
    secrets,
    onEdgeAlarm: (dev, payload) => {
      const ev = {
        id: store.state.acs_attendance_events.length + 1,
        org_id: dev.org_id,
        device_id: dev.id,
        door_id: payload.door_id || null,
        person_id: payload.person_id || null,
        event_category: payload.event_category || "alarm",
        major_code: Number(payload.major_code || 0),
        minor_code: Number(payload.minor_code || 0),
        verify_mode: String(payload.verify_mode || "isup5"),
        outcome: payload.outcome || "alert",
        occurred_at: payload.occurred_at || new Date().toISOString(),
        payload_json: payload,
      };
      store.state.acs_attendance_events.unshift(ev);
      store.markDirty("acs_attendance_events");
      accessControl?.evaluateLinkageRules(dev.org_id, dev.id, ev);
    },
  });

  accessControl = createAccessControlService({ store, deviceFleet, isupGateway });
  const attendance = createAttendanceService({ store });
  p2p = createP2pService({ store, secrets, deviceFleet, stunPort });
  const vdpSip = createVdpSipGateway({
    store,
    onDoorUnlockRequest: (actor, doorId, meta, ip) => accessControl.remoteUnlockDoor(actor, doorId, meta, ip),
  });
  const artemis = createArtemisOpenApiGateway({ store, accessControl, attendance, getClientIpFn: getClientIp });

  const authRateLimit = createRateLimiter({ windowMs: 60_000, max: 30 });
  const billingRateLimit = createRateLimiter({ windowMs: 60_000, max: 60 });

  function buildAuthCookies(req, { accessToken, refreshToken }) {
    const isHttps = Boolean(req.socket?.encrypted || req.headers?.["x-forwarded-proto"] === "https");
    const secFlag = isHttps ? "; Secure" : "";
    const out = [
      `vigil_access=${encodeURIComponent(accessToken)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=900${secFlag}`,
    ];
    if (refreshToken) {
      out.push(`vigil_refresh=${encodeURIComponent(refreshToken)}; Path=/api/v1/auth; HttpOnly; SameSite=Strict; Max-Age=${14 * 86400}${secFlag}`);
    }
    return out;
  }

  function clearAuthCookies(req) {
    const isHttps = Boolean(req.socket?.encrypted || req.headers?.["x-forwarded-proto"] === "https");
    const secFlag = isHttps ? "; Secure" : "";
    return [
      `vigil_access=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secFlag}`,
      `vigil_refresh=; Path=/api/v1/auth; HttpOnly; SameSite=Strict; Max-Age=0${secFlag}`,
    ];
  }

  function authenticateRequest(req) {
    const authHdr = String(req.headers.authorization || "");
    let token = "";
    let viaBearer = false;
    if (authHdr.startsWith("Bearer ")) {
      token = authHdr.slice(7).trim();
      viaBearer = true;
    } else {
      token = parseCookies(req).vigil_access || "";
    }
    if (!token) return null;
    try {
      const { claims, user } = iam.authenticateAccessJwt(token);
      return { claims, user, viaBearer };
    } catch {
      return null;
    }
  }

  const PUBLIC_ROLE_MAP = {
    super_admin: "Admin",
    partner_admin: "Admin",
    org_owner: "Admin",
    operator: "Operator",
    viewer: "Viewer",
  };

  async function forwardOverNvrRelay(req, res, devUid, subPath, bodyBuf, userObj, aclObj = null) {
    const dev = store.state.devices.find((d) => d.device_uid === String(devUid || "").toUpperCase());
    if (!dev || dev.telemetry_json?.claim_status === "unclaimed") {
      return sendJson(req, res, 404, { error: "Device not found or unclaimed." });
    }
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (lic && lic.status !== "active") {
      return sendJson(req, res, 403, { error: `Device license is ${lic.status}.`, licenseBlocked: true, licenseStatus: lic.status });
    }
    const fwdHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (["host", "connection", "content-length", "transfer-encoding", "keep-alive", "cookie", "authorization"].includes(lk) || lk.startsWith("x-vigil-")) {
        continue;
      }
      if (typeof v === "string") fwdHeaders[lk] = v;
    }
    const vigilUser = {
      email: userObj.email,
      name: userObj.full_name || userObj.name || userObj.email,
      role: PUBLIC_ROLE_MAP[userObj.role] || "Viewer",
      acl: aclObj,
    };
    try {
      const reply = await p2p.proxyHttpOverUplink(dev.device_uid, {
        method: req.method,
        subPath,
        headers: fwdHeaders,
        bodyBuf,
        vigilUser,
      });
      const outHdrs = { ...buildSecurityHeaders(req), "Cache-Control": "no-store" };
      for (const [hk, hv] of Object.entries(reply.headers || {})) {
        const lhk = hk.toLowerCase();
        if (["content-type", "content-disposition", "accept-ranges", "content-range", "location"].includes(lhk) && hv !== undefined) {
          outHdrs[hk] = String(hv);
        }
      }
      res.writeHead(reply.status || 200, outHdrs);
      res.end(reply.body || Buffer.alloc(0));
    } catch (err) {
      return sendJson(req, res, 502, { error: err.message || "NVR relay unreachable." });
    }
  }

  async function requestHandler(req, res) {
    const reqUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    const pathname = reqUrl.pathname;
    const ip = getClientIp(req);

    try {
      // Static UI Routes (no secret leakage; auth enforced strictly on /api/*)
      if (req.method === "GET" && (pathname === "/" || pathname === "/index.html" || pathname === "/login")) {
        return serveUiFile(req, res, "index.html");
      }
      if (req.method === "GET" && (pathname === "/styles.css" || pathname === "/app.js")) {
        return serveUiFile(req, res, pathname.slice(1));
      }
      if (req.method === "GET" && (pathname === "/activate" || pathname === "/register" || pathname === "/renew" || pathname === "/plans" || pathname === "/checkout")) {
        const allowRazorpayCheckout = store.state.billing_settings?.gateway_provider === "razorpay";
        return serveUiFile(req, res, "activate.html", { allowRazorpayCheckout });
      }
      if (req.method === "GET" && (pathname === "/activate.css" || pathname === "/activate.js")) {
        return serveUiFile(req, res, pathname.slice(1));
      }
      if (req.method === "GET" && (pathname === "/vigil-logo.png" || pathname === "/favicon.ico")) {
        return serveUiFile(req, res, "vigil-logo.png");
      }
      if (req.method === "GET" && (pathname === "/health" || pathname === "/api/v1/health")) {
        const dbOk = mysql ? await mysql.healthCheck().catch(() => false) : true;
        return sendJson(req, res, dbOk ? 200 : 503, { ok: dbOk, service: "vigil-portal", dbMode: mysql ? "mysql8" : "local-store" });
      }
      if (req.method === "GET" && pathname === "/.well-known/jwks.json") {
        return sendJson(req, res, 200, { keys: [exportRsaJwk(secrets.jwt.publicKeyPem, secrets.jwt.kid)] });
      }
      if (req.method === "GET" && pathname === "/api/nvr/public-key") {
        res.writeHead(200, { ...buildSecurityHeaders(req), "Content-Type": "text/plain; charset=utf-8" });
        res.end(secrets.license.publicKeyPem);
        return;
      }
      if (req.method === "GET" && pathname === "/api/public/company-profile") {
        const cp = store.state.company_profile || {};
        return sendJson(req, res, 200, {
          ok: true,
          profile: {
            company_name: cp.name || "Vigil Security Systems",
            tagline: cp.tagline || "Unified Physical Security & Control Plane",
            about_text: cp.tagline || "Vigil Portal — Enterprise VMS, Access Control & Remote Surveillance",
            support_phone: cp.supportPhone || "",
            support_email: cp.supportEmail || "",
            website: cp.website || "https://vigil.absnet.in",
            support_hours: "Mon-Sat · 9:30 AM - 6:30 PM",
          },
        });
      }

      // Public Self-Service Licensing Landing, Quote & Order Lookup
      if (req.method === "GET" && pathname === "/api/public/billing/bootstrap") {
        const rl = billingRateLimit(ip);
        if (!rl.allowed) return sendJson(req, res, 429, { error: "Rate limit exceeded. Try again shortly." });
        const r = billing.getPublicBootstrap({
          device_uid: reqUrl.searchParams.get("device_uid") || "",
          hardware_id: reqUrl.searchParams.get("hardware_id") || "",
          site_name: reqUrl.searchParams.get("site_name") || "",
          channels: reqUrl.searchParams.get("channels") || "",
        });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/public/billing/quote") {
        const rl = billingRateLimit(ip);
        if (!rl.allowed) return sendJson(req, res, 429, { error: "Rate limit exceeded. Try again shortly." });
        const r = billing.getPublicQuote({
          planId: reqUrl.searchParams.get("plan_id") || "",
          planCode: reqUrl.searchParams.get("plan_code") || "",
          channels: reqUrl.searchParams.get("channels") || "8",
          deviceUid: reqUrl.searchParams.get("device_uid") || "",
        });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/public/billing/order-status") {
        const rl = billingRateLimit(ip);
        if (!rl.allowed) return sendJson(req, res, 429, { error: "Rate limit exceeded. Try again shortly." });
        const r = billing.getPublicOrderStatus(reqUrl.searchParams.get("order_id") || "");
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Scoped 15-minute HLS/media stream relay endpoint (supports relative media_kit / HLS segment URLs)
      if (pathname.startsWith("/api/nvr/r/")) {
        const rest = pathname.slice("/api/nvr/r/".length);
        const slashIdx = rest.indexOf("/");
        const relaySid = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
        const rawSub = slashIdx === -1 ? "/" : rest.slice(slashIdx);
        const sess = p2p.resolveRelaySession(relaySid);
        if (!sess) return sendJson(req, res, 401, { error: "Relay stream session expired or invalid." });
        const dev = store.state.devices.find((d) => d.id === sess.devId);
        if (!dev || !deviceFleet.userHasDevicePermission(sess.user, dev, "can_live")) {
          return sendJson(req, res, 403, { error: "Stream access denied." });
        }
        const safeMediaPath =
          rawSub.startsWith("/mtx/hls/") ||
          rawSub.startsWith("/api/streams/") ||
          rawSub === "/api/cameras" ||
          rawSub.startsWith("/api/cameras/") && rawSub.endsWith("/thumb") ||
          rawSub.startsWith("/api/recordings/stream") ||
          rawSub.startsWith("/api/recordings/download") ||
          rawSub.startsWith("/api/snapshots");
        if (!safeMediaPath) {
          return sendJson(req, res, 403, { error: "Stream relay path not permitted." });
        }
        const rawBuf = ["POST", "PUT", "PATCH"].includes(req.method) ? await readRawBody(req) : Buffer.alloc(0);
        return forwardOverNvrRelay(req, res, sess.deviceUid, `${rawSub}${reqUrl.search}`, rawBuf, sess.user, sess.acl);
      }

      // Authenticated full NVR reverse relay over WSS uplink (/api/nvr/relay/:deviceUid/*)
      if (pathname.startsWith("/api/nvr/relay/")) {
        const auth = authenticateRequest(req);
        if (!auth) return sendJson(req, res, 401, { error: "Authentication required." });
        const rest = pathname.slice("/api/nvr/relay/".length);
        const slashIdx = rest.indexOf("/");
        const targetUid = decodeURIComponent(slashIdx === -1 ? rest : rest.slice(0, slashIdx)).toUpperCase();
        const rawSub = slashIdx === -1 ? "/api/health" : rest.slice(slashIdx);
        const dev = store.state.devices.find((d) => d.device_uid === targetUid);
        if (!dev || dev.telemetry_json?.claim_status === "unclaimed") {
          return sendJson(req, res, 404, { error: "Device not found or unclaimed." });
        }
        if (!deviceFleet.userHasDevicePermission(auth.user, dev, "can_live")) {
          return sendJson(req, res, 403, { error: "Relay access denied for this NVR." });
        }
        const nowMs = Date.now();
        const shareRec = store.assertRecordScope(dev, auth.user)
          ? null
          : store.state.resource_shares.find((s) => s.device_id === dev.id && s.grantee_user_id === auth.user.id && !s.revoked_at && Date.parse(s.expires_at) > nowMs);
        const acl = shareRec
          ? { allowed_channels: shareRec.allowed_channels || ["*"], can_playback: Boolean(shareRec.can_playback), can_ptz: Boolean(shareRec.can_ptz), can_export: Boolean(shareRec.can_export) }
          : null;
        const rawBuf = ["POST", "PUT", "PATCH"].includes(req.method) ? await readRawBody(req) : Buffer.alloc(0);
        return forwardOverNvrRelay(req, res, targetUid, `${rawSub}${reqUrl.search}`, rawBuf, auth.user, acl);
      }

      function streamOtaBundleFile(req, res, rawName) {
        const cleanName = String(rawName || "").trim();
        const safeName = path.basename(cleanName);
        if (!safeName || safeName !== cleanName || !/^[a-zA-Z0-9._-]+$/.test(safeName)) {
          return sendJson(req, res, 400, { error: "Invalid OTA bundle filename." });
        }
        const otaBundlesDir = path.resolve(dataDir, "ota-bundles");
        const fullPath = path.resolve(otaBundlesDir, safeName);
        if (!fullPath.startsWith(otaBundlesDir + path.sep) || !fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
          return sendJson(req, res, 404, { error: "OTA bundle not found." });
        }
        res.writeHead(200, {
          ...buildSecurityHeaders(req),
          "Content-Type": "application/gzip",
          "Content-Disposition": `attachment; filename="${safeName}"`,
        });
        fs.createReadStream(fullPath).pipe(res);
      }

      // Binary CI or Console OTA bundle upload & authenticated download (handled before JSON body parsing)
      if (req.method === "POST" && pathname === "/api/v1/ota/upload") {
        const expectedKey = String(process.env.VIGIL_OTA_DEPLOY_KEY || "").trim();
        const suppliedKey = String(req.headers["x-vigil-ota-key"] || "").trim();
        const keyValid = expectedKey.length > 0 && timingSafeKeyMatch(suppliedKey, expectedKey);
        const otaAuth = keyValid ? null : authenticateRequest(req);
        if (!keyValid) {
          if (!otaAuth) {
            return sendJson(req, res, 401, { error: "Valid X-Vigil-Ota-Key or super_admin authentication required." });
          }
          if (!otaAuth.viaBearer && !isSameOriginRequest(req)) {
            return sendJson(req, res, 403, { error: "Cross-origin state-changing request rejected by CSRF guard." });
          }
          if (otaAuth.user.role !== "super_admin") {
            return sendJson(req, res, 403, { error: "Only platform super_admin or deploy key can upload OTA bundles." });
          }
        }
        const rawBuf = await readRawBody(req, 100 * 1024 * 1024);
        if (!rawBuf.length) {
          return sendJson(req, res, 400, { error: "Empty OTA bundle payload." });
        }
        const rawChannel = String(reqUrl.searchParams.get("channel") || "linux").toLowerCase();
        const cleanChannel = rawChannel.replace(/[^a-z0-9._-]/g, "") || "linux";
        const commit = String(reqUrl.searchParams.get("commit") || "").trim();
        const version = String(reqUrl.searchParams.get("version") || "").trim();
        const branch = String(reqUrl.searchParams.get("branch") || "main").trim() || "main";
        const message = String(reqUrl.searchParams.get("message") || "").trim();
        const ciSignature = String(reqUrl.searchParams.get("signature") || "").trim();
        const component = String(reqUrl.searchParams.get("component") || "").trim();
        const targetDeviceUids = String(reqUrl.searchParams.get("target_device_uids") || "")
          .split(",")
          .map((u) => u.trim().toUpperCase())
          .filter(Boolean);
        const cleanTag = String(version || commit || Date.now()).toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 32) || String(Date.now());
        const safeFilename = `nvr-${cleanChannel}-${cleanTag}-${crypto.randomBytes(4).toString("hex")}.tar.gz`;
        const otaBundlesDir = path.resolve(dataDir, "ota-bundles");
        fs.mkdirSync(otaBundlesDir, { recursive: true });
        fs.writeFileSync(path.resolve(otaBundlesDir, safeFilename), rawBuf);
        const sha256 = crypto.createHash("sha256").update(rawBuf).digest("hex");
        const bundleSignature = crypto.sign(null, rawBuf, secrets.ota.privateKeyPem).toString("base64");
        const downloadUrl = `/api/v1/ota/download/${encodeURIComponent(safeFilename)}`;
        const r = licensing.recordUploadedOtaBundle({
          channel: cleanChannel,
          component,
          version,
          commit,
          branch,
          message,
          ciSignature,
          bundleSignature,
          targetDeviceUids,
          sha256,
          fileName: safeFilename,
          downloadUrl,
          actorId: otaAuth?.user?.id || null,
          actorEmail: otaAuth?.user?.email || "github-ota-ci",
          ip,
        });
        return sendJson(req, res, r.status, { ...(r.data || { error: r.error }), sizeBytes: rawBuf.length, channel: cleanChannel });
      }
      if (req.method === "GET" && pathname.startsWith("/api/v1/ota/download/")) {
        const expectedKey = String(process.env.VIGIL_OTA_DEPLOY_KEY || "").trim();
        const suppliedKey = String(req.headers["x-vigil-ota-key"] || "").trim();
        const keyValid = expectedKey.length > 0 && timingSafeKeyMatch(suppliedKey, expectedKey);
        const dlAuth = keyValid ? null : authenticateRequest(req);
        if (!keyValid && !dlAuth) {
          return sendJson(req, res, 401, { error: "Authentication or X-Vigil-Ota-Key required to download OTA bundles." });
        }
        return streamOtaBundleFile(req, res, decodeURIComponent(pathname.slice("/api/v1/ota/download/".length)));
      }
      if (req.method === "GET" && pathname === "/api/nvr/ota/public-key") {
        return sendJson(req, res, 200, { ok: true, publicKeyPem: secrets.ota.publicKeyPem });
      }
      if (req.method === "GET" && pathname === "/api/nvr/software/version") {
        const channel = String(reqUrl.searchParams.get("channel") || req.headers["x-absnet-channel"] || "linux").toLowerCase();
        const deviceUid = String(reqUrl.searchParams.get("device_uid") || req.headers["x-device-uid"] || "").trim().toUpperCase();
        const releaseId = String(reqUrl.searchParams.get("release_id") || "").trim();
        const rel = licensing.resolveOtaReleaseForNvr({ deviceUid, channel, releaseId });
        if (!rel) {
          return sendJson(req, res, 200, { ok: true, bundle_ready: false, message: "No OTA bundle published on Vigil Portal yet." });
        }
        const nvrDlUrl = rel.download_url?.startsWith("/api/v1/ota/download/")
          ? `/api/nvr/software/bundle?release_id=${encodeURIComponent(rel.id)}&channel=${encodeURIComponent(channel)}${deviceUid ? `&device_uid=${encodeURIComponent(deviceUid)}` : ""}`
          : rel.download_url;
        return sendJson(req, res, 200, {
          ok: true,
          bundle_ready: true,
          source: "vigil-portal",
          release_id: rel.id,
          channel: rel.channel || channel,
          component: rel.component,
          version: rel.version,
          commit: rel.commit || rel.version,
          branch: rel.branch || "main",
          message: rel.notes || `Vigil NVR release ${rel.version}`,
          sha256: rel.sha256,
          signature: rel.bundle_signature || rel.signature,
          download_url: nvrDlUrl,
          updated_at: rel.created_at,
        });
      }
      if (req.method === "GET" && pathname === "/api/nvr/software/bundle") {
        const clientHdr = String(req.headers["x-absnet-client"] || "").trim();
        const devUid = String(reqUrl.searchParams.get("device_uid") || req.headers["x-device-uid"] || "").trim().toUpperCase();
        const knownDev = devUid ? store.state.devices.some((d) => d.device_uid === devUid) : false;
        const dlAuth = (!clientHdr && !knownDev) ? authenticateRequest(req) : null;
        if (!clientHdr && !knownDev && !dlAuth) {
          return sendJson(req, res, 401, { error: "NVR client header, device UID, or portal authentication required." });
        }
        const releaseId = String(reqUrl.searchParams.get("release_id") || "").trim();
        const channel = String(reqUrl.searchParams.get("channel") || req.headers["x-absnet-channel"] || "linux").toLowerCase();
        const rel = licensing.resolveOtaReleaseForNvr({ deviceUid: devUid, channel, releaseId });
        if (!rel) return sendJson(req, res, 404, { error: "OTA release not found." });
        const targetFile = rel.file_name || (String(rel.download_url || "").startsWith("/api/v1/ota/download/") ? decodeURIComponent(String(rel.download_url).slice("/api/v1/ota/download/".length)) : "");
        if (!targetFile) {
          return sendJson(req, res, 404, { error: "OTA release uses external download URL; no local portal bundle file." });
        }
        return streamOtaBundleFile(req, res, targetFile);
      }

      // Parse JSON body when applicable
      let body = {};
      let rawBody = "";
      if (["POST", "PUT", "PATCH"].includes(req.method)) {
        const parsed = await readJsonBody(req);
        body = parsed.parsed;
        rawBody = parsed.raw;
      }

      // Artemis OpenAPI Gateway (/artemis/api/v1/*)
      if (pathname.startsWith("/artemis/api/v1/")) {
        const out = artemis.handleArtemisRoute(req, pathname, body);
        if (out) return sendJson(req, res, out.status, out.data);
        return sendJson(req, res, 404, { error: "OpenAPI endpoint not found" });
      }

      // ISAPI httpHosts Webhook Receiver (per-device HMAC verified)
      if (req.method === "POST" && pathname.startsWith("/api/v1/webhooks/isapi/")) {
        const devUid = decodeURIComponent(pathname.slice("/api/v1/webhooks/isapi/".length)).toUpperCase();
        const dev = store.state.devices.find((d) => d.device_uid === devUid);
        if (!dev || !verifyIsapiWebhookSignature(rawBody, req.headers["x-vigil-signature"], dev.isup_key_hash)) {
          return sendJson(req, res, 401, { error: "Invalid ISAPI webhook signature" });
        }
        const ev = {
          id: store.state.acs_attendance_events.length + 1,
          org_id: dev.org_id,
          device_id: dev.id,
          door_id: body.doorId || null,
          person_id: null,
          event_category: body.category || "access",
          major_code: Number(body.major || 0),
          minor_code: Number(body.minor || 0),
          verify_mode: "isapi_webhook",
          outcome: body.outcome || "alert",
          occurred_at: body.occurredAt || new Date().toISOString(),
          payload_json: body,
        };
        store.state.acs_attendance_events.unshift(ev);
        store.markDirty("acs_attendance_events");
        const triggered = accessControl.evaluateLinkageRules(dev.org_id, dev.id, ev);
        return sendJson(req, res, 200, { ok: true, triggeredLinkages: triggered.length });
      }

      // Self-Service Registration, Checkout, Verification & Payment Gateway Webhooks
      if (pathname.startsWith("/api/public/billing/")) {
        const rl = billingRateLimit(ip);
        if (!rl.allowed) return sendJson(req, res, 429, { error: "Rate limit exceeded. Try again shortly." });
      }
      if (req.method === "POST" && pathname === "/api/public/billing/register") {
        const r = billing.registerCustomer(body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/public/billing/checkout") {
        const proto = req.socket?.encrypted || req.headers?.["x-forwarded-proto"] === "https" ? "https" : "http";
        const originUrl = req.headers.host ? `${proto}://${req.headers.host}` : "";
        const r = await billing.createCheckoutOrder(body, { originUrl, ip });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/public/billing/verify") {
        const r = await billing.verifyCheckoutPayment(body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/public/billing/webhook/razorpay") {
        const r = billing.handleRazorpayWebhook(rawBody, req.headers["x-razorpay-signature"], ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/public/billing/webhook/stripe") {
        const r = billing.handleStripeWebhook(rawBody, req.headers["stripe-signature"], ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Legacy hardened NVR/VMS & Hikvision Auto-Bind compatibility routes (/api/nvr/*)
      if (req.method === "POST" && pathname === "/api/nvr/activate") {
        const r = deviceFleet.activateNvrCompat(body, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/auto-register") {
        const r = deviceFleet.autoRegisterNvr(body, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error, error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/unbind") {
        const r = deviceFleet.unbindDevice(body, null, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error, error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/heartbeat") {
        const r = deviceFleet.heartbeatNvrCompat(body);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/sync-license") {
        const r = deviceFleet.syncNvrLicense(body);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error, error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/backup") {
        const r = deviceFleet.uploadBackupCompat(body);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/verify-device") {
        const r = deviceFleet.verifyMobileDeviceSession(iam, body);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error, error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/nvr/mobile/version") {
        const rel = store.state.ota_releases.find((x) => x.component === "mobile");
        return sendJson(req, res, 200, {
          ok: true,
          channel: "app",
          latest_version: rel?.version || "1.0.42",
          build_number: rel ? 99 : 43,
          force_update: false,
          download_url: rel?.download_url || "",
          release_notes: rel?.notes || "Vigil Portal & WeiLink NVR Integration",
        });
      }
      if (req.method === "POST" && pathname === "/api/nvr/command-result") {
        const cmd = store.state.device_commands.find((c) => c.id === body.command_id);
        if (cmd) {
          cmd.status = body.ok ? "succeeded" : "failed";
          cmd.result = String(body.result || "");
          store.markDirty("device_commands");
          if (cmd.command_type === "pull_update") {
            const dev = store.state.devices.find((d) => d.id === cmd.device_id);
            if (dev) {
              dev.telemetry_json = {
                ...(dev.telemetry_json || {}),
                ota_last_status: cmd.status,
                ota_last_result: cmd.result,
                ota_last_at: new Date().toISOString(),
              };
              store.markDirty("devices");
            }
          }
        }
        return sendJson(req, res, 200, { ok: true });
      }
      if (req.method === "POST" && pathname === "/api/nvr/alerts/push") {
        const dev = store.state.devices.find((d) => d.device_uid === String(body.device_uid || "").toUpperCase());
        if (!dev) return sendJson(req, res, 404, { detail: "Unknown NVR" });
        const ev = {
          id: store.state.acs_attendance_events.length + 1,
          org_id: dev.org_id,
          device_id: dev.id,
          door_id: null,
          person_id: null,
          event_category: "alarm",
          major_code: 0,
          minor_code: 0,
          verify_mode: "nvr_push",
          outcome: "alert",
          occurred_at: new Date().toISOString(),
          payload_json: body,
        };
        store.state.acs_attendance_events.unshift(ev);
        store.markDirty("acs_attendance_events");
        accessControl.evaluateLinkageRules(dev.org_id, dev.id, ev);
        return sendJson(req, res, 200, { ok: true });
      }

      // Public Authentication Routes (rate-limited)
      if (pathname.startsWith("/api/v1/auth/") || pathname.startsWith("/api/nvr/mobile/")) {
        if (["/api/nvr/mobile/login", "/api/nvr/mobile/register", "/api/nvr/mobile/forgot-password", "/api/nvr/mobile/reset-password"].includes(pathname) || pathname.startsWith("/api/v1/auth/")) {
          const rl = authRateLimit(ip);
          if (!rl.allowed) return sendJson(req, res, 429, { error: "Rate limit exceeded. Try again shortly.", detail: "Rate limit exceeded. Try again shortly." });
        }
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/login") {
        const r = iam.login({ email: body.email, password: body.password, totpCode: body.totp_code || body.totpCode || "", deviceLabel: "mobile" }, ip);
        if (r.status !== 200) return sendJson(req, res, r.status, { error: r.error, detail: r.error });
        if (r.data?.mfaRequired) {
          return sendJson(req, res, 403, { error: "MFA TOTP code required.", detail: "MFA TOTP code required.", mfa_required: true, challenge_token: r.data.challengeToken });
        }
        const mobProf = iam.getMobileProfile(r.data.user);
        const devices = deviceFleet.listMobileDevices(r.data.user, mobProf, p2p.isNvrUplinkConnected);
        return sendJson(req, res, 200, {
          ok: true,
          token: r.data.accessToken,
          refresh_token: r.data.refreshToken,
          user: { id: r.data.user.id, email: r.data.user.email, name: r.data.user.full_name, role: r.data.user.role, org_id: r.data.user.org_id },
          user_config: mobProf,
          devices,
        });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/register") {
        const r = iam.registerMobileAccount({ email: body.email, name: body.name, fullName: body.fullName, password: body.password, otp: body.otp, orgName: body.org_name || body.orgName }, ip);
        if (r.status >= 400) return sendJson(req, res, r.status, { error: r.error, detail: r.error });
        if (r.data?.pendingVerification || r.data?.pending_verification) {
          return sendJson(req, res, 202, {
            ok: true,
            pending_verification: true,
            email: r.data.email,
            detail: "Enter the 6-digit verification OTP sent to your email.",
            ...(r.data.devOtp ? { dev_otp: r.data.devOtp } : {}),
          });
        }
        return sendJson(req, res, 201, {
          ok: true,
          token: r.data.accessToken,
          refresh_token: r.data.refreshToken,
          user: { id: r.data.user.id, email: r.data.user.email, name: r.data.user.full_name, role: r.data.user.role, org_id: r.data.user.org_id },
          user_config: { selected_device_uid: "", custom_names: {}, saved_nvrs: [] },
          devices: [],
        });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/forgot-password") {
        const r = iam.requestPasswordReset({ email: body.email }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/reset-password") {
        const r = iam.resetPasswordWithOtp({ email: body.email, otp: body.otp, newPassword: body.new_password || body.newPassword }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/register") {
        const r = iam.startRegistration(body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/forgot-password") {
        const r = iam.requestPasswordReset({ email: body.email }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/reset-password") {
        const r = iam.resetPasswordWithOtp({ email: body.email, otp: body.otp, newPassword: body.newPassword || body.new_password }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/verify-otp") {
        const r = iam.verifyRegistrationOtp(body, ip);
        if (r.status !== 200) return sendJson(req, res, r.status, { error: r.error });
        const cookies = buildAuthCookies(req, r.data);
        return sendJson(req, res, 200, r.data, { "Set-Cookie": cookies });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/login") {
        const r = iam.login(body, ip);
        if (r.status !== 200 || r.data?.mfaRequired) {
          return sendJson(req, res, r.status, r.data || { error: r.error });
        }
        const cookies = buildAuthCookies(req, r.data);
        return sendJson(req, res, 200, r.data, { "Set-Cookie": cookies });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/mfa/verify-login") {
        const r = iam.verifyMfaChallenge(body, ip);
        if (r.status !== 200) return sendJson(req, res, r.status, { error: r.error });
        const cookies = buildAuthCookies(req, r.data);
        return sendJson(req, res, 200, r.data, { "Set-Cookie": cookies });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/refresh") {
        const rt = body.refreshToken || parseCookies(req).vigil_refresh || "";
        const r = iam.refreshSession(rt, ip);
        if (r.status !== 200) return sendJson(req, res, r.status, { error: r.error });
        const cookies = buildAuthCookies(req, r.data);
        return sendJson(req, res, 200, r.data, { "Set-Cookie": cookies });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/logout") {
        const rt = body.refreshToken || parseCookies(req).vigil_refresh || "";
        iam.revokeRefreshToken(rt, ip);
        return sendJson(req, res, 200, { ok: true }, { "Set-Cookie": clearAuthCookies(req) });
      }

      // Protected Authenticated Routes
      const auth = authenticateRequest(req);
      if (!auth) {
        return sendJson(req, res, 401, { error: "Authentication required" });
      }
      const actor = auth.user;

      // CSRF protection for cookie-authenticated mutations
      if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method) && !auth.viaBearer && !isSameOriginRequest(req)) {
        appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "csrf_blocked", targetRef: pathname, outcome: "denied" });
        return sendJson(req, res, 403, { error: "Cross-origin state-changing request rejected by CSRF guard." });
      }

      // Mandatory password rotation check on initial super-admin bootstrap
      if (actor.must_change_password && !["/api/v1/auth/me", "/api/v1/auth/change-password", "/api/v1/auth/logout"].includes(pathname)) {
        return sendJson(req, res, 403, { error: "Initial administrator password must be rotated first.", mustChangePassword: true });
      }

      const actingOrgHdr = String(req.headers["x-acting-org-id"] || "").trim();

      if (req.method === "GET" && pathname === "/api/v1/auth/me") {
        return sendJson(req, res, 200, { user: iam.sanitizeUser(actor), organizations: store.filterByScope(store.state.organizations.map((o) => ({ ...o })), actor) });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/change-password") {
        const r = iam.changePassword(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/mfa/setup") {
        return sendJson(req, res, 200, iam.beginMfaSetup(actor));
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/mfa/enable") {
        const r = iam.enableMfa(actor, body.totpCode, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Organizations, Users & Partner Grants
      if (req.method === "GET" && pathname === "/api/v1/orgs") {
        const scope = store.getAccessibleOrgIds(actor);
        const list = scope === null ? store.state.organizations : store.state.organizations.filter((o) => scope.has(o.id));
        return sendJson(req, res, 200, { organizations: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/orgs") {
        const r = iam.createOrganization(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/users") {
        const list = store.filterByScope(store.state.portal_users, actor, actingOrgHdr).map(iam.sanitizeUser);
        return sendJson(req, res, 200, { users: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/users") {
        const r = iam.createUserInOrg(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/partner-grants") {
        const r = iam.createSupportGrant(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Devices, Onboarding & Shares
      if (req.method === "GET" && pathname === "/api/v1/devices") {
        const list = store.filterByScope(store.state.devices, actor, actingOrgHdr).map((d) =>
          deviceFleet.sanitizeDevice(d, { isUplinkFn: p2p.isNvrUplinkConnected })
        );
        return sendJson(req, res, 200, { devices: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices") {
        const r = deviceFleet.registerDeviceManual(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/sites") {
        const r = deviceFleet.listSites(actor, actingOrgHdr);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/sites") {
        const r = deviceFleet.createSite(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/assign-site") {
        const r = deviceFleet.assignDeviceSite(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname.startsWith("/api/v1/devices/") && pathname.endsWith("/details")) {
        const idOrUid = decodeURIComponent(pathname.slice("/api/v1/devices/".length, -"/details".length));
        const r = deviceFleet.getDeviceDetails(actor, idOrUid, { isUplinkFn: p2p.isNvrUplinkConnected });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/command") {
        const r = deviceFleet.dispatchDeviceCommand(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/pairing-token") {
        const r = deviceFleet.createPairingToken(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/claim") {
        const r = deviceFleet.claimOrPairDeviceForUser(actor, body, ip, { iam, isUplinkFn: p2p.isNvrUplinkConnected });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/unbind") {
        const r = deviceFleet.unbindDevice(body, actor, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Mobile App Authenticated Control Plane Routes (/api/nvr/mobile/*)
      if (req.method === "GET" && pathname === "/api/nvr/mobile/devices") {
        const userConfig = iam.getMobileProfile(actor);
        const devices = deviceFleet.listMobileDevices(actor, userConfig, p2p.isNvrUplinkConnected);
        return sendJson(req, res, 200, { ok: true, devices, user_config: userConfig });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/pair") {
        const r = deviceFleet.claimOrPairDeviceForUser(actor, body, ip, { iam, isUplinkFn: p2p.isNvrUplinkConnected });
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/unbind") {
        const r = deviceFleet.unbindDevice(body, actor, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "GET" && pathname === "/api/nvr/mobile/profile-sync") {
        return sendJson(req, res, 200, { ok: true, user_config: iam.getMobileProfile(actor) });
      }
      if (req.method === "PUT" && pathname === "/api/nvr/mobile/profile-sync") {
        const prof = iam.updateMobileProfile(actor, body);
        return sendJson(req, res, 200, { ok: true, user_config: prof });
      }
      if (req.method === "GET" && pathname === "/api/nvr/mobile/shares") {
        const shares = store.filterByScope(store.state.resource_shares, actor, actingOrgHdr).filter((s) => !s.revoked_at);
        return sendJson(req, res, 200, { ok: true, shares });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/shares") {
        const r = deviceFleet.createResourceShare(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/nvr/mobile/shares/")) {
        const sid = decodeURIComponent(pathname.slice("/api/nvr/mobile/shares/".length));
        const r = deviceFleet.revokeResourceShare(actor, sid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/p2p-bootstrap") {
        const proto = String(req.headers["x-forwarded-proto"] || (req.socket?.encrypted ? "https" : "http")).split(",")[0].trim();
        const hostHdr = String(req.headers["x-forwarded-host"] || req.headers.host || process.env.VIGIL_PUBLIC_HOST || "vigil.absnet.in").split(",")[0].trim();
        const publicBaseUrl = `${proto}://${hostHdr}`;
        const r = p2p.bootstrapMobileP2p(actor, { deviceUid: body.device_uid, verificationCode: body.verification_code || "" }, ip, { publicBaseUrl });
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/shares") {
        const list = store.filterByScope(store.state.resource_shares, actor, actingOrgHdr);
        return sendJson(req, res, 200, { shares: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/shares") {
        const r = deviceFleet.createResourceShare(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/v1/shares/")) {
        const sid = decodeURIComponent(pathname.slice("/api/v1/shares/".length));
        const r = deviceFleet.revokeResourceShare(actor, sid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Licensing & OTA
      if (req.method === "GET" && pathname === "/api/v1/licenses") {
        const list = store.filterByScope(store.state.licenses, actor, actingOrgHdr);
        return sendJson(req, res, 200, { licenses: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/licenses/grant") {
        const r = licensing.grantOrUpdateLicense(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mLicStatus = pathname.match(/^\/api\/v1\/licenses\/([^/]+)\/status$/);
      if (req.method === "POST" && mLicStatus) {
        const r = licensing.setLicenseStatus(actor, decodeURIComponent(mLicStatus[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/licensing/provision-hardware-nvr") {
        const r = licensing.provisionHardwareNvr(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/licenses/offline-keys") {
        const list = store.filterByScope(store.state.offline_keys, actor, actingOrgHdr);
        return sendJson(req, res, 200, { keys: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/licenses/offline-keys") {
        const r = licensing.issueOfflineKey(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/licenses/verify") {
        try {
          return sendJson(req, res, 200, { valid: true, payload: licensing.verifyLicenseToken(body.token) });
        } catch (err) {
          return sendJson(req, res, 400, { valid: false, error: err.message });
        }
      }
      if (req.method === "GET" && pathname === "/api/v1/billing/config") {
        const r = billing.getAdminConfig(actor);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "PUT" && pathname === "/api/v1/billing/config") {
        const r = billing.updateAdminConfig(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/billing/test-email") {
        if (!["super_admin", "partner_admin"].includes(actor.role)) {
          return sendJson(req, res, 403, { error: "Admin role required to send test emails." });
        }
        const targetTo = String(body.to || actor.email || "").trim();
        if (!targetTo || !targetTo.includes("@")) {
          return sendJson(req, res, 400, { error: "Valid recipient email address is required." });
        }
        try {
          const mailRes = await mailer.sendMail({
            to: targetTo,
            subject: String(body.subject || "Vigil Portal SMTP Test Email").slice(0, 140),
            text: String(body.text || `SMTP verification email triggered from Vigil Portal Console by ${actor.email} at ${new Date().toISOString()}.`),
          });
          if (!mailRes.sent) {
            return sendJson(req, res, 400, { error: mailRes.reason || "SMTP is not configured. Save SMTP host, port, and sender email first." });
          }
          appendAuditEntry(store, {
            orgId: actor.org_id,
            actorUserId: actor.id,
            actorEmail: actor.email,
            actorIp: ip,
            action: "smtp_test_email",
            targetRef: targetTo,
            outcome: "success",
          });
          return sendJson(req, res, 200, { ok: true, to: targetTo, messageId: mailRes.messageId || "" });
        } catch (err) {
          return sendJson(req, res, 502, { error: `SMTP delivery failed: ${err.message}` });
        }
      }
      if (req.method === "GET" && pathname === "/api/v1/billing/plans") {
        const r = billing.listAllPlans(actor);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/billing/plans") {
        const r = billing.upsertPlan(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/v1/billing/plans/")) {
        const pid = decodeURIComponent(pathname.slice("/api/v1/billing/plans/".length));
        const r = billing.deletePlan(actor, pid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/billing/slabs") {
        const r = billing.listChannelSlabs(actor);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/billing/slabs") {
        const r = billing.upsertChannelSlab(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/v1/billing/slabs/")) {
        const sid = decodeURIComponent(pathname.slice("/api/v1/billing/slabs/".length));
        const r = billing.deleteChannelSlab(actor, sid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/billing/registrations") {
        const r = billing.listCustomerRegistrations(actor, actingOrgHdr);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mRegLink = pathname.match(/^\/api\/v1\/billing\/registrations\/([^/]+)\/send-payment-link$/);
      if (req.method === "POST" && mRegLink) {
        const originUrl = req.headers.origin || `http${req.socket?.encrypted ? "s" : ""}://${req.headers.host || "localhost"}`;
        const r = await billing.sendRegistrationPaymentLink(actor, decodeURIComponent(mRegLink[1]), { originUrl }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/notifications/run-checks") {
        if (!["super_admin", "partner_admin"].includes(actor.role)) {
          return sendJson(req, res, 403, { error: "Admin role required to trigger notification sweeps." });
        }
        const originUrl = req.headers.origin || `http${req.socket?.encrypted ? "s" : ""}://${req.headers.host || "localhost"}`;
        const summary = await monitor.runAllChecks({ originUrl, actor, ip });
        return sendJson(req, res, 200, { ok: true, ...summary });
      }
      if (req.method === "GET" && pathname === "/api/v1/billing/orders") {
        const r = billing.listOrders(actor, actingOrgHdr);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/ota/releases") {
        return sendJson(req, res, 200, { releases: store.state.ota_releases, otaPublicKeyPem: secrets.ota.publicKeyPem });
      }
      if (req.method === "POST" && pathname === "/api/v1/ota/releases") {
        const r = licensing.publishOtaRelease(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/ota/pin") {
        const uids = Array.isArray(body.deviceUids) ? body.deviceUids : (body.deviceUid ? [body.deviceUid] : []);
        const r = licensing.pinOtaReleaseToDevices(actor, {
          releaseId: body.releaseId || "",
          deviceUids: uids,
          clear: Boolean(body.clear || !body.releaseId),
        }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/ota/push") {
        if (!["super_admin", "partner_admin"].includes(actor.role)) {
          return sendJson(req, res, 403, { error: "Admin or Partner role required to push OTA updates." });
        }
        const reqRelId = String(body.releaseId || "").trim();
        const rel = reqRelId
          ? store.state.ota_releases.find((x) => x.id === reqRelId)
          : store.state.ota_releases.find((x) => String(x.component || "") !== "mobile");
        if (!rel) return sendJson(req, res, 404, { error: "OTA release not found." });

        const reqUids = Array.isArray(body.deviceUids)
          ? body.deviceUids.map((u) => String(u || "").trim().toUpperCase()).filter(Boolean)
          : (body.deviceUid ? [String(body.deviceUid).trim().toUpperCase()] : []);
        const targetDevs = store.state.devices.filter((d) => {
          if (d.device_category !== "nvr" || !store.assertRecordScope(d, actor)) return false;
          if (reqUids.length) return reqUids.includes(d.device_uid);
          if (body.allOnline) return Boolean(d.online || p2p.isNvrUplinkConnected(d.device_uid));
          return false;
        });
        if (!targetDevs.length) {
          return sendJson(req, res, 404, { error: "No matching online/selected NVR devices found in authorized scope." });
        }

        const results = [];
        for (const dev of targetDevs) {
          if (body.pinRelease !== false) {
            dev.telemetry_json = {
              ...(dev.telemetry_json || {}),
              target_ota_release_id: rel.id,
              target_ota_pinned_at: new Date().toISOString(),
              ota_last_status: "queued",
              ota_last_result: `Queued ${rel.version}`,
            };
          }
          const nvrDlUrl = rel.download_url?.startsWith("/api/v1/ota/download/")
            ? `/api/nvr/software/bundle?release_id=${encodeURIComponent(rel.id)}&device_uid=${encodeURIComponent(dev.device_uid)}`
            : rel.download_url;
          const cmdRes = deviceFleet.dispatchDeviceCommand(actor, {
            deviceId: dev.id,
            commandType: "pull_update",
            payload: {
              release_id: rel.id,
              channel: rel.channel || "all",
              component: rel.component,
              version: rel.version,
              commit: rel.commit || rel.version,
              branch: rel.branch || "main",
              sha256: rel.sha256,
              signature: rel.bundle_signature || rel.signature,
              download_url: nvrDlUrl,
            },
          }, ip);
          if (cmdRes.status === 201) {
            results.push({ deviceUid: dev.device_uid, commandId: cmdRes.data.command.id, status: "queued" });
          }
        }
        store.markDirty("devices");
        return sendJson(req, res, 200, {
          ok: true,
          releaseId: rel.id,
          version: rel.version,
          queuedCount: results.length,
          targets: results,
        });
      }

      // P2P Zero-VPN Stream Tickets
      if (req.method === "POST" && pathname === "/api/v1/p2p/stream-ticket") {
        const r = p2p.mintStreamTicket(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Access Control, Doors, Anti-Passback, Linkage, Attendance, VDP Calls
      if (req.method === "GET" && pathname === "/api/v1/acs/persons") {
        return sendJson(req, res, 200, { persons: store.filterByScope(store.state.persons, actor, actingOrgHdr) });
      }
      if (req.method === "POST" && pathname === "/api/v1/acs/persons") {
        const r = accessControl.createPersonWithCredential(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/acs/doors") {
        return sendJson(req, res, 200, { doors: store.filterByScope(store.state.access_doors, actor, actingOrgHdr) });
      }
      if (req.method === "POST" && pathname === "/api/v1/acs/doors") {
        const r = accessControl.createDoor(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname.startsWith("/api/v1/acs/doors/") && pathname.endsWith("/unlock")) {
        const doorId = decodeURIComponent(pathname.slice("/api/v1/acs/doors/".length, -"/unlock".length));
        const r = accessControl.remoteUnlockDoor(actor, doorId, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/acs/sync-queue/flush") {
        return sendJson(req, res, 200, accessControl.flushSyncQueue(actingOrgHdr || actor.org_id));
      }
      if (req.method === "POST" && pathname === "/api/v1/acs/anti-passback-zones") {
        const r = accessControl.configureAntiPassbackZone(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/acs/anti-passback/forgive") {
        const r = accessControl.forgiveAntiPassback(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/acs/linkage-rules") {
        return sendJson(req, res, 200, { rules: store.filterByScope(store.state.event_linkage_rules, actor, actingOrgHdr) });
      }
      if (req.method === "POST" && pathname === "/api/v1/acs/linkage-rules") {
        const r = accessControl.createLinkageRule(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/vdp/calls") {
        return sendJson(req, res, 200, { calls: store.filterByScope(store.state.vdp_calls, actor, actingOrgHdr) });
      }
      if (req.method === "POST" && pathname.startsWith("/api/v1/vdp/calls/") && pathname.endsWith("/unlock")) {
        const callId = decodeURIComponent(pathname.slice("/api/v1/vdp/calls/".length, -"/unlock".length));
        const r = vdpSip.unlockFromActiveCall(actor, { callId }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/attendance/shifts") {
        return sendJson(req, res, 200, { shifts: store.filterByScope(store.state.attendance_shifts, actor, actingOrgHdr) });
      }
      if (req.method === "POST" && pathname === "/api/v1/attendance/shifts") {
        const r = attendance.createShift(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/attendance/daily") {
        const targetOrg = actingOrgHdr || actor.org_id;
        if (!store.assertRecordScope({ org_id: targetOrg }, actor)) return sendJson(req, res, 403, { error: "Forbidden." });
        return sendJson(req, res, 200, attendance.computeDailyReport(targetOrg, { dateStr: reqUrl.searchParams.get("date") || undefined }));
      }
      if (req.method === "GET" && pathname === "/api/v1/attendance/daily.csv") {
        const targetOrg = actingOrgHdr || actor.org_id;
        if (!store.assertRecordScope({ org_id: targetOrg }, actor)) return sendJson(req, res, 403, { error: "Forbidden." });
        const csv = attendance.exportDailyCsv(targetOrg, { dateStr: reqUrl.searchParams.get("date") || undefined });
        res.writeHead(200, {
          ...buildSecurityHeaders(req),
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="vigil-attendance-daily.csv"',
          "Cache-Control": "no-store",
        });
        res.end(csv);
        return;
      }
      if (req.method === "GET" && pathname === "/api/v1/events") {
        const events = store.filterByScope(store.state.acs_attendance_events, actor, actingOrgHdr).slice(0, 200);
        return sendJson(req, res, 200, { events });
      }

      // OpenAPI Clients
      if (req.method === "GET" && pathname === "/api/v1/openapi/clients") {
        const list = store.filterByScope(store.state.api_clients, actor, actingOrgHdr).map(({ app_secret_enc: _s, ...c }) => c);
        return sendJson(req, res, 200, { clients: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/openapi/clients") {
        const r = artemis.createApiClient(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Tamper-Evident Audit Log
      if (req.method === "GET" && pathname === "/api/v1/audit-logs") {
        const logs = actor.role === "super_admin"
          ? store.state.audit_logs.slice(-200).reverse()
          : store.filterByScope(store.state.audit_logs, actor, actingOrgHdr).slice(-200).reverse();
        return sendJson(req, res, 200, { logs });
      }
      if (req.method === "POST" && pathname === "/api/v1/audit-logs/verify") {
        if (!["super_admin", "partner_admin", "org_owner"].includes(actor.role)) {
          return sendJson(req, res, 403, { error: "Forbidden." });
        }
        return sendJson(req, res, 200, verifyAuditChain(store.state.audit_logs));
      }

      return sendJson(req, res, 404, { error: `Route '${pathname}' not found` });
    } catch (err) {
      return sendJson(req, res, err.message === "Payload too large" ? 413 : 400, { error: err.message });
    }
  }

  const httpServer = http.createServer(requestHandler);
  const httpsServer = https.createServer({ key: secrets.tls.key, cert: secrets.tls.cert, minVersion: "TLSv1.2" }, requestHandler);

  const attachUpgrade = (srv) => {
    srv.on("upgrade", (req, socket) => {
      const u = new URL(req.url, "http://localhost");
      if (u.pathname === "/ws/p2p") {
        return p2p.handleWebSocketUpgrade(req, socket, u);
      }
      socket.destroy();
    });
  };
  attachUpgrade(httpServer);
  attachUpgrade(httpsServer);

  let monitorTimer = null;

  async function start() {
    await Promise.all([
      new Promise((r) => httpServer.listen(httpPort, host, r)),
      new Promise((r) => httpsServer.listen(httpsPort, host, r)),
    ]);
    let gwPorts = { isupCmsPort: null, isupAmsPort: null, stunPort: null, sipPort: null };
    if (enableGateways) {
      const [isupRes, stunBound, sipBound] = await Promise.all([
        isupGateway.start({ cmsPort: isupCmsPort, amsPort: isupAmsPort, host: gatewayHost }),
        p2p.startStunServer(stunPort, gatewayHost),
        vdpSip.start(sipPort, gatewayHost),
      ]);
      gwPorts = { isupCmsPort: isupRes.cmsPort, isupAmsPort: isupRes.amsPort, stunPort: stunBound, sipPort: sipBound };
    }
    const boundHttpsPort = httpsServer.address().port;
    const publicHost = String(process.env.VIGIL_PUBLIC_HOST || "").trim();
    const publicBase = String(process.env.VIGIL_PUBLIC_URL || "").trim()
      || (publicHost ? `https://${publicHost}` : `https://${gatewayHost === "0.0.0.0" ? "localhost" : gatewayHost}:${boundHttpsPort}`);
    if (!monitorTimer) {
      monitorTimer = setInterval(() => {
        monitor.runAllChecks({ originUrl: publicBase }).catch(() => {});
      }, 15 * 60_000);
      monitorTimer.unref?.();
    }
    return {
      httpPort: httpServer.address().port,
      httpsPort: boundHttpsPort,
      ...gwPorts,
    };
  }

  async function stop() {
    if (monitorTimer) {
      clearInterval(monitorTimer);
      monitorTimer = null;
    }
    p2p.stopStunServer();
    vdpSip.stop();
    isupGateway.stop();
    httpServer.closeAllConnections?.();
    httpsServer.closeAllConnections?.();
    await new Promise((r) => httpServer.close(r));
    await new Promise((r) => httpsServer.close(r));
    if (mysql) await mysql.close();
  }

  return {
    start,
    stop,
    services: { store, secrets, vault, iam, licensing, billing, mailer, monitor, deviceFleet, accessControl, attendance, p2p, isupGateway, vdpSip, artemis, mysql },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const app = await createVigilPortalApp();
  const ports = await app.start();
  console.log(`[Vigil Portal] HTTPS=:${ports.httpsPort} HTTP=:${ports.httpPort} ISUP_CMS=:${ports.isupCmsPort} ISUP_AMS=:${ports.isupAmsPort} STUN=:${ports.stunPort} SIP=:${ports.sipPort}`);
}
