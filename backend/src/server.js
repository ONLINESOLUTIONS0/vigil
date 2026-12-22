import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createMysqlAdapter } from "./db/mysql-adapter.js";
import { createPortalStore, DEFAULT_PRICING_PLANS } from "./db/store.js";
import { verifyIsapiWebhookSignature } from "./gateways/isapi-onvif-adapter.js";
import { createIsup5Gateway } from "./gateways/isup5-gateway.js";
import { createVdpSipGateway } from "./gateways/vdp-sip-gateway.js";
import { createAccessControlService } from "./modules/control/access-control-service.js";
import { createAttendanceService } from "./modules/control/attendance-service.js";
import { createDeviceFleetService } from "./modules/devices/device-fleet-service.js";
import { createIamService } from "./modules/iam/iam-service.js";
import { createBillingService } from "./modules/licensing/billing-service.js";
import { createLicensingService, isLicenseEffectiveActive } from "./modules/licensing/licensing-service.js";
import { createMailerService } from "./modules/notifications/mailer-service.js";
import { createNotificationMonitorService } from "./modules/notifications/monitor-service.js";
import { createPushService } from "./modules/notifications/push-service.js";
import { createArtemisOpenApiGateway } from "./modules/openapi/artemis-gateway.js";
import { createP2pService } from "./modules/p2p/p2p-service.js";
import { createMeshBridge } from "./modules/p2p/mesh-bridge.js";
import { appendAuditEntry, verifyAuditChain } from "./security/audit-chain.js";
import { createCryptoVault } from "./security/crypto-vault.js";
import { buildSecurityHeaders, createRateLimiter, getClientIp, isSameOriginRequest, neutralizeCsvCell } from "./security/http-security.js";
import { exportRsaJwk, signEd25519Data } from "./security/jwt-authority.js";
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
    "Cache-Control": ext === ".html" ? "no-store" : "no-cache, must-revalidate",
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
  pushFcmSender = null,
  pushFetchImpl = globalThis.fetch,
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
  const pushService = createPushService({ store, fetchImpl: pushFetchImpl, fcmSender: pushFcmSender });
  const iam = createIamService({ store, secrets, sendOtpHook, mailerHook: sendOtpHook ? null : mailer, pushService });
  const licensing = createLicensingService({ store, secrets });
  let p2p;
  const deviceFleet = createDeviceFleetService({
    store,
    licensing,
    secrets,
    mailer,
    pushService,
    onDeviceEvent: (uid, ev) => p2p?.pushEventToNvr(uid, ev),
  });
  const billing = createBillingService({
    store,
    licensing,
    deviceFleet,
    iam,
    mailer,
    pushService,
    onDeviceEvent: (uid, ev) => p2p?.pushEventToNvr(uid, ev),
  });
  const monitor = createNotificationMonitorService({ store, mailer, pushService });

  let accessControl;
  const isupGateway = createIsup5Gateway({
    store,
    secrets,
    onEdgeAlarm: (dev, payload) => {
      const maxEvId = store.state.acs_attendance_events.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0);
      const ev = {
        id: maxEvId + 1,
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
      pushService.dispatchDeviceAlert(dev, { eventType: payload.event_category === "vdp_call" ? "vdp_ring" : "motion", title: `Vigil ${payload.event_category || "Alarm"}`, body: `${dev.telemetry_json?.site_name || dev.device_uid}` }).catch(() => {});
    },
  });

  accessControl = createAccessControlService({ store, deviceFleet, isupGateway });
  const attendance = createAttendanceService({ store });
  p2p = createP2pService({ store, secrets, deviceFleet, stunPort });
  const meshBridge = createMeshBridge();
  const vdpSip = createVdpSipGateway({
    store,
    onDoorUnlockRequest: (actor, doorId, meta, ip) => accessControl.remoteUnlockDoor(actor, doorId, meta, ip),
  });
  const artemis = createArtemisOpenApiGateway({ store, accessControl, attendance, getClientIpFn: getClientIp });

  const authRateLimit = createRateLimiter({ windowMs: 60_000, max: 30 });
  const billingRateLimit = createRateLimiter({ windowMs: 60_000, max: 60 });
  const OTA_DIR = path.join(dataDir, "ota-bundles");
  const OTA_META_FILE = path.join(OTA_DIR, "nvr_version.json");
  let ghOtaCache = { at: 0, meta: null, assets: {} };
  let ghMobileCache = { at: 0, entry: null };

  function parseMobileVersionInfo(rawVer = "", fallbackBuild = 0) {
    const clean = String(rawVer || "").trim().replace(/^v/i, "");
    const m = clean.match(/^(\d+\.\d+\.\d+)(?:\+(\d+))?/);
    if (m) {
      return {
        version: m[1],
        build: m[2] ? Number(m[2]) : Number(fallbackBuild || 0),
      };
    }
    return { version: clean || "0.0.0", build: Number(fallbackBuild || 0) };
  }

  async function fetchGithubMobileApkEntry() {
    const token = String(process.env.VIGIL_GITHUB_OTA_TOKEN || process.env.GITHUB_OTA_TOKEN || "").trim();
    const repo = String(process.env.VIGIL_GITHUB_MOBILE_REPO || process.env.VIGIL_GITHUB_OTA_REPO || "aiefbspl/nvr").trim();
    const tag = String(process.env.VIGIL_GITHUB_MOBILE_TAG || "mobile-flutter").trim();
    const now = Date.now();
    if (ghMobileCache.at > 0 && now - ghMobileCache.at < (ghMobileCache.entry ? 120_000 : 60_000)) {
      return ghMobileCache.entry;
    }
    try {
      const ghHdrs = {
        Accept: "application/vnd.github+json",
        "User-Agent": "vigil-portal-mobile-ota",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      };
      const relRes = await fetch(`https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`, {
        headers: ghHdrs,
        signal: AbortSignal.timeout(10_000),
      });
      if (!relRes.ok) {
        ghMobileCache = { at: now, entry: null };
        return null;
      }
      const rel = await relRes.json();
      const assets = Array.isArray(rel.assets) ? rel.assets : [];
      const apkAsset = assets.find((a) => String(a?.name || "").toLowerCase().endsWith(".apk"));
      if (!apkAsset) {
        ghMobileCache = { at: now, entry: null };
        return null;
      }
      const bodyTxt = String(rel.body || "");
      const m = bodyTxt.match(/version[:\s]+v?(\d+\.\d+\.\d+)(?:\+(\d+))?/i);
      const parsed = m ? { version: m[1], build: m[2] ? Number(m[2]) : 0 } : parseMobileVersionInfo(rel.tag_name || "0.0.0", 0);
      const entry = {
        source: "github-proxy",
        version: parsed.version,
        build: parsed.build,
        notes: `Android App v${parsed.version}${parsed.build ? ` (build ${parsed.build})` : ""} from ${tag}`,
        forceUpdate: bodyTxt.toUpperCase().includes("FORCE_UPDATE"),
        fileName: String(apkAsset.name || "ABSNet-NVR-Android.apk"),
        sizeBytes: Number(apkAsset.size || 0),
        ghAssetUrl: String(apkAsset.url || ""),
        ghBrowserUrl: String(apkAsset.browser_download_url || ""),
        ghToken: token,
      };
      ghMobileCache = { at: now, entry };
      return entry;
    } catch {
      ghMobileCache = { at: now, entry: null };
      return null;
    }
  }

  async function resolveActiveMobileApk() {
    const rel = store.state.ota_releases.find((x) => String(x.component || "").toLowerCase() === "mobile");
    if (rel) {
      const parsed = parseMobileVersionInfo(rel.version, Number(rel.build_number || 0));
      const dl = String(rel.download_url || "").trim();
      const fileName = rel.file_name || (dl.startsWith("/api/v1/ota/download/") ? decodeURIComponent(dl.slice("/api/v1/ota/download/".length)) : "");
      const localPath = fileName ? path.resolve(OTA_DIR, path.basename(fileName)) : "";
      const hasLocalFile = Boolean(localPath && localPath.startsWith(path.resolve(OTA_DIR) + path.sep) && fs.existsSync(localPath));
      if (hasLocalFile || /^https:\/\//i.test(dl)) {
        return {
          source: hasLocalFile ? "local-release" : "external-release",
          version: parsed.version,
          build: parsed.build || 1,
          notes: String(rel.notes || "ABSNet NVR Android App Update"),
          forceUpdate: String(rel.notes || "").toUpperCase().includes("FORCE_UPDATE"),
          fileName: fileName || "ABSNet-NVR-Android.apk",
          localPath: hasLocalFile ? localPath : "",
          externalUrl: hasLocalFile ? "" : dl,
        };
      }
    }
    const directApk = path.join(OTA_DIR, "ABSNet-NVR-Android.apk");
    if (fs.existsSync(directApk)) {
      let meta = {};
      try {
        const metaFile = path.join(OTA_DIR, "mobile_version.json");
        if (fs.existsSync(metaFile)) meta = JSON.parse(fs.readFileSync(metaFile, "utf8"));
      } catch {}
      const parsed = parseMobileVersionInfo(meta.version || "1.0.53+54", Number(meta.build_number || 54));
      return {
        source: "local-file",
        version: parsed.version,
        build: parsed.build,
        notes: String(meta.release_notes || "ABSNet NVR Android App Update"),
        forceUpdate: Boolean(meta.force_update),
        fileName: "ABSNet-NVR-Android.apk",
        localPath: directApk,
        externalUrl: "",
      };
    }
    return fetchGithubMobileApkEntry();
  }

  function normalizeOtaChannel(raw) {
    return String(raw || "").trim().toLowerCase() === "windows" ? "windows" : "linux";
  }

  function otaFilenameForChannel(channel) {
    return normalizeOtaChannel(channel) === "windows" ? "nvr-bundle-windows.tar.gz" : "nvr-bundle.tar.gz";
  }

  function readLocalOtaMeta() {
    try {
      if (!fs.existsSync(OTA_META_FILE)) return null;
      return JSON.parse(fs.readFileSync(OTA_META_FILE, "utf8"));
    } catch {
      return null;
    }
  }

  function saveLocalOtaMeta(meta) {
    fs.mkdirSync(OTA_DIR, { recursive: true });
    const tmp = `${OTA_META_FILE}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(meta, null, 2) + "\n", "utf8");
    fs.renameSync(tmp, OTA_META_FILE);
  }

  function getLocalOtaEntry(channel) {
    const ch = normalizeOtaChannel(channel);
    const meta = readLocalOtaMeta();
    const bundlePath = path.join(OTA_DIR, otaFilenameForChannel(ch));
    if (!meta || !meta.commit || !fs.existsSync(bundlePath)) return null;
    const sha256 = ch === "windows" ? (meta.windows_sha256 || "") : (meta.sha256 || "");
    if (!sha256) return null;
    const stat = fs.statSync(bundlePath);
    return {
      source: "vigil-portal",
      channel: ch,
      commit: String(meta.commit),
      branch: String(meta.branch || "main"),
      message: String(meta.message || "ABSNet NVR OTA Release"),
      updated_at: String(meta.updated_at || stat.mtime.toISOString()),
      sha256,
      signature: ch === "windows" ? (meta.windows_signature || meta.signature || "") : (meta.signature || ""),
      size_bytes: stat.size,
      filePath: bundlePath,
    };
  }

  async function fetchGithubOtaProxyEntry(channel) {
    const ch = normalizeOtaChannel(channel);
    const token = String(process.env.VIGIL_GITHUB_OTA_TOKEN || process.env.GITHUB_OTA_TOKEN || "").trim();
    if (!token) return null;
    const repo = String(process.env.VIGIL_GITHUB_OTA_REPO || "ONLINESOLUTIONS0/nvr").trim();
    const tag = String(process.env.VIGIL_GITHUB_OTA_TAG || "ota-latest").trim();
    const now = Date.now();
    if (ghOtaCache.meta && now - ghOtaCache.at < 120_000) {
      const asset = ghOtaCache.assets[ch];
      const sha256 = ch === "windows" ? (ghOtaCache.meta.windows_sha256 || "") : (ghOtaCache.meta.sha256 || "");
      if (asset && sha256) {
        return {
          source: "vigil-github-proxy",
          channel: ch,
          commit: String(ghOtaCache.meta.commit || ""),
          branch: String(ghOtaCache.meta.branch || "main"),
          message: String(ghOtaCache.meta.message || "ABSNet NVR Release"),
          updated_at: String(ghOtaCache.meta.updated_at || ""),
          sha256,
          signature: ch === "windows" ? (ghOtaCache.meta.windows_signature || ghOtaCache.meta.signature || "") : (ghOtaCache.meta.signature || ""),
          size_bytes: Number(asset.size || 0),
          ghAssetUrl: asset.url,
          ghToken: token,
        };
      }
    }
    try {
      const ghHdrs = {
        Accept: "application/vnd.github+json",
        "User-Agent": "vigil-portal-ota-proxy",
        "X-GitHub-Api-Version": "2022-11-28",
        Authorization: `Bearer ${token}`,
      };
      const relRes = await fetch(`https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`, {
        headers: ghHdrs,
        signal: AbortSignal.timeout(10_000),
      });
      if (!relRes.ok) return null;
      const rel = await relRes.json();
      const assets = Array.isArray(rel.assets) ? rel.assets : [];
      const metaAsset = assets.find((a) => a.name === "nvr_version.json");
      const winAsset = assets.find((a) => a.name === "nvr-bundle-windows.tar.gz");
      const linAsset = assets.find((a) => a.name === "nvr-bundle.tar.gz");
      if (!metaAsset) return null;
      const metaRes = await fetch(metaAsset.url, {
        headers: { ...ghHdrs, Accept: "application/octet-stream" },
        redirect: "follow",
        signal: AbortSignal.timeout(12_000),
      });
      if (!metaRes.ok) return null;
      const meta = await metaRes.json();
      ghOtaCache = { at: now, meta, assets: { windows: winAsset || null, linux: linAsset || null } };
      const asset = ghOtaCache.assets[ch];
      const sha256 = ch === "windows" ? (meta.windows_sha256 || "") : (meta.sha256 || "");
      if (!asset || !sha256 || !meta.commit) return null;
      return {
        source: "vigil-github-proxy",
        channel: ch,
        commit: String(meta.commit),
        branch: String(meta.branch || "main"),
        message: String(meta.message || "ABSNet NVR Release"),
        updated_at: String(meta.updated_at || ""),
        sha256,
        signature: ch === "windows" ? (meta.windows_signature || meta.signature || "") : (meta.signature || ""),
        size_bytes: Number(asset.size || 0),
        ghAssetUrl: asset.url,
        ghToken: token,
      };
    } catch {
      return null;
    }
  }

  async function resolveActiveOtaForChannel(channel) {
    const localEntry = getLocalOtaEntry(channel);
    const ghEntry = await fetchGithubOtaProxyEntry(channel);
    if (localEntry && ghEntry) {
      const localTs = Date.parse(localEntry.updated_at || "") || 0;
      const ghTs = Date.parse(ghEntry.updated_at || "") || 0;
      return ghTs > localTs ? ghEntry : localEntry;
    }
    return localEntry || ghEntry || null;
  }

  function buildOtaSummarySnapshot() {
    const mapEntry = (e) => e ? ({
      bundle_ready: true,
      channel: e.channel,
      commit: e.commit,
      branch: e.branch,
      message: e.message,
      updated_at: e.updated_at,
      sha256: e.sha256,
      size_bytes: e.size_bytes,
      source: e.source,
    }) : { bundle_ready: false };
    return {
      windows: mapEntry(getLocalOtaEntry("windows")),
      linux: mapEntry(getLocalOtaEntry("linux")),
      githubProxyConfigured: Boolean(String(process.env.VIGIL_GITHUB_OTA_TOKEN || process.env.GITHUB_OTA_TOKEN || "").trim()),
      ciDeployKeyConfigured: Boolean(String(process.env.VIGIL_OTA_DEPLOY_KEY || "").trim()),
    };
  }

  function buildPublicCompanyProfile() {
    const cp = store.state.company_profile || {};
    const plans = Array.isArray(cp.pricingPlans) && cp.pricingPlans.length ? cp.pricingPlans : DEFAULT_PRICING_PLANS;
    return {
      company_name: cp.name || "Aief Business Solutions Private Limited",
      brand_name: cp.brandName || "ABSNet Vigil",
      tagline: cp.tagline || "Enterprise AI Surveillance, Cloud NVR Relay & Unified Physical Security",
      about_text:
        cp.aboutText ||
        "Centralized multi-site VMS, Face Recognition, ANPR, Access Control, VDP Intercom, and Biometric Attendance — built for Zero-VPN remote monitoring and air-gapped deployments.",
      support_phone: cp.supportPhone || "",
      whatsapp_number: cp.whatsappNumber || "",
      support_email: cp.supportEmail || "",
      website: cp.website || "https://vigil.absnet.in",
      address: cp.address || "Enterprise Security & AI Surveillance Solutions · India",
      support_hours: cp.supportHours || "Mon–Sat · 9:30 AM – 6:30 PM IST",
      pricing_plans: plans,
    };
  }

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

  function checkRelayShareAcl(rawSubPath, acl) {
    if (!acl) return { ok: true };
    const clean = String(rawSubPath || "/").split("?")[0].toLowerCase();
    if (acl.can_live === false && (clean.startsWith("/mtx/") || clean.startsWith("/api/streams/") || clean.endsWith("/thumb"))) {
      return { ok: false, error: "Share does not permit live viewing." };
    }
    if (!acl.can_playback && clean.startsWith("/api/recordings/stream")) {
      return { ok: false, error: "Share does not permit playback." };
    }
    if (!acl.can_export && clean.startsWith("/api/recordings/download")) {
      return { ok: false, error: "Share does not permit clip export/download." };
    }
    if (!acl.can_ptz && clean.includes("/ptz")) {
      return { ok: false, error: "Share does not permit PTZ control." };
    }
    if (!acl.can_talk && (clean.includes("/talk") || clean.includes("/two-way") || clean.includes("/audio"))) {
      return { ok: false, error: "Share does not permit two-way audio." };
    }
    const allowed = Array.isArray(acl.allowed_channels) ? acl.allowed_channels.map((x) => String(x)) : ["*"];
    if (allowed.length && !allowed.includes("*")) {
      const mCam = clean.match(/^\/api\/cameras\/([^/]+)/);
      if (mCam && !allowed.includes(mCam[1]) && !allowed.includes(decodeURIComponent(mCam[1]))) {
        return { ok: false, error: "Share does not permit access to this camera channel." };
      }
    }
    return { ok: true };
  }

  async function forwardOverNvrRelay(req, res, devUid, subPath, bodyBuf, userObj, aclObj = null, { relayPrefix = "" } = {}) {
    const dev = store.state.devices.find((d) => d.device_uid === String(devUid || "").toUpperCase());
    if (!dev || dev.telemetry_json?.claim_status === "unclaimed") {
      return sendJson(req, res, 404, { error: "Device not found or unclaimed." });
    }
    const lic = store.state.licenses.find((l) => l.device_id === dev.id && l.license_mode === "online_jwt");
    if (lic && !isLicenseEffectiveActive(lic)) {
      const st = String(lic.status || "").toLowerCase() === "active" ? "expired" : lic.status;
      return sendJson(req, res, 403, { error: `Device license is ${st}.`, licenseBlocked: true, licenseStatus: st });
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
      const isImmutableSeg = /\.(mp4|m4s|ts)(\?|$)/i.test(subPath);
      const outHdrs = {
        ...buildSecurityHeaders(req),
        "Cache-Control": isImmutableSeg ? "private, max-age=30" : "no-store",
      };
      for (const [hk, hv] of Object.entries(reply.headers || {})) {
        const lhk = hk.toLowerCase();
        if (["content-type", "content-length", "content-disposition", "accept-ranges", "content-range", "etag", "location"].includes(lhk) && hv !== undefined) {
          if (lhk === "location" && relayPrefix && String(hv).startsWith("/") && !String(hv).startsWith(relayPrefix)) {
            outHdrs[hk] = `${relayPrefix}${String(hv)}`;
          } else {
            outHdrs[hk] = String(hv);
          }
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
        return sendJson(req, res, 200, {
          ok: true,
          profile: buildPublicCompanyProfile(),
        });
      }
      if (req.method === "GET" && (pathname === "/api/public/auth-options" || pathname === "/api/nvr/mobile/auth-options")) {
        return sendJson(req, res, 200, billing.getPublicAuthOptions());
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

      // Allow Vigil media relay fallback by default when direct UDP P2P is blocked; set VIGIL_ALLOW_MEDIA_RELAY=0 to enforce strict zero-cloud-BW mode
      const isMediaRelayAllowed = () => process.env.VIGIL_ALLOW_MEDIA_RELAY !== "0";
      const isMediaStreamingSubpath = (subPath = "") => {
        let decoded;
        try {
          decoded = decodeURIComponent(String(subPath || "/"));
        } catch {
          return true;
        }
        const norm = path.posix.normalize(decoded.split("?")[0]).toLowerCase();
        return (
          norm.startsWith("/mtx/") ||
          norm === "/mtx" ||
          norm.startsWith("/hls/") ||
          norm.startsWith("/api/streams/") ||
          norm.startsWith("/api/recordings/stream") ||
          norm.startsWith("/api/recordings/download") ||
          norm.startsWith("/api/snapshots") ||
          (norm.startsWith("/api/cameras/") && norm.endsWith("/thumb")) ||
          /\.(m3u8|m4s|ts|mp4|mkv|avi|flv)$/.test(norm)
        );
      };

      // Scoped 15-minute HLS/media stream relay endpoint (blocked by default — direct P2P/LAN only)
      if (pathname.startsWith("/api/nvr/r/")) {
        if (!isMediaRelayAllowed()) {
          return sendJson(req, res, 403, {
            error: "Cloud media relay is disabled (zero Vigil bandwidth policy). Stream directly mobile-to-NVR via LAN or UDP P2P.",
            code: "CLOUD_MEDIA_RELAY_DISABLED",
          });
        }
        const rest = pathname.slice("/api/nvr/r/".length);
        const slashIdx = rest.indexOf("/");
        const relaySid = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
        const rawSub = slashIdx === -1 ? "/" : rest.slice(slashIdx);
        const sess = p2p.resolveRelaySession(relaySid);
        if (!sess) return sendJson(req, res, 401, { error: "Relay stream session expired or invalid." });
        if (!["GET", "HEAD"].includes(req.method)) {
          return sendJson(req, res, 405, { error: "Only GET/HEAD allowed on scoped media relay." });
        }
        const dev = store.state.devices.find((d) => d.id === sess.devId);
        if (!dev || !deviceFleet.userHasDevicePermission(sess.user, dev, "can_live")) {
          return sendJson(req, res, 403, { error: "Stream access denied." });
        }
        let decodedSub;
        try {
          decodedSub = decodeURIComponent(rawSub);
        } catch {
          return sendJson(req, res, 400, { error: "Malformed relay path." });
        }
        if (decodedSub.includes("..") || decodedSub.includes("\\") || decodedSub.includes("\0")) {
          return sendJson(req, res, 403, { error: "Path traversal rejected." });
        }
        const normSub = path.posix.normalize(decodedSub);
        const safeMediaPath =
          normSub.startsWith("/mtx/hls/") ||
          normSub.startsWith("/api/streams/") ||
          normSub === "/api/cameras" ||
          (normSub.startsWith("/api/cameras/") && normSub.endsWith("/thumb")) ||
          normSub.startsWith("/api/recordings/stream") ||
          normSub.startsWith("/api/recordings/download") ||
          normSub.startsWith("/api/snapshots");
        if (!safeMediaPath) {
          return sendJson(req, res, 403, { error: "Stream relay path not permitted." });
        }
        const liveShareRec = store.assertRecordScope(dev, sess.user)
          ? null
          : store.state.resource_shares.find((s) => s.device_id === dev.id && s.grantee_user_id === sess.user.id && deviceFleet.isShareActiveNow(s));
        const liveAcl = liveShareRec ? deviceFleet.buildEffectiveShareAcl(liveShareRec) : sess.acl;
        const aclChk = checkRelayShareAcl(normSub, liveAcl);
        if (!aclChk.ok) return sendJson(req, res, 403, { error: aclChk.error });
        return forwardOverNvrRelay(req, res, sess.deviceUid, `${normSub}${reqUrl.search}`, Buffer.alloc(0), sess.user, liveAcl, {
          relayPrefix: `/api/nvr/r/${encodeURIComponent(relaySid)}`,
        });
      }

      // Authenticated full NVR reverse relay over WSS uplink (/api/nvr/relay/:deviceUid/*)
      if (pathname.startsWith("/api/nvr/relay/")) {
        const auth = authenticateRequest(req);
        if (!auth) return sendJson(req, res, 401, { error: "Authentication required." });
        if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method) && !auth.viaBearer && !isSameOriginRequest(req)) {
          return sendJson(req, res, 403, { error: "Cross-origin state-changing request rejected by CSRF guard." });
        }
        if (auth.user.must_change_password) {
          return sendJson(req, res, 403, { error: "Initial administrator password must be rotated first.", mustChangePassword: true });
        }
        const rest = pathname.slice("/api/nvr/relay/".length);
        const slashIdx = rest.indexOf("/");
        const targetUid = decodeURIComponent(slashIdx === -1 ? rest : rest.slice(0, slashIdx)).toUpperCase();
        const rawSub = slashIdx === -1 ? "/api/health" : rest.slice(slashIdx);
        if (rawSub.includes("..") || rawSub.includes("\\") || rawSub.includes("\0")) {
          return sendJson(req, res, 403, { error: "Path traversal rejected." });
        }
        if (!isMediaRelayAllowed() && isMediaStreamingSubpath(rawSub)) {
          return sendJson(req, res, 403, {
            error: "Cloud media relay is disabled on NVR proxy (zero Vigil bandwidth policy).",
            code: "CLOUD_MEDIA_RELAY_DISABLED",
          });
        }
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
          : store.state.resource_shares.find((s) => s.device_id === dev.id && s.grantee_user_id === auth.user.id && deviceFleet.isShareActiveNow(s, nowMs));
        const acl = shareRec ? deviceFleet.buildEffectiveShareAcl(shareRec) : null;
        const aclChk = checkRelayShareAcl(rawSub, acl);
        if (!aclChk.ok) return sendJson(req, res, 403, { error: aclChk.error });
        const rawBuf = ["POST", "PUT", "PATCH"].includes(req.method) ? await readRawBody(req) : Buffer.alloc(0);
        return forwardOverNvrRelay(req, res, targetUid, `${rawSub}${reqUrl.search}`, rawBuf, auth.user, acl, {
          relayPrefix: `/api/nvr/relay/${encodeURIComponent(targetUid)}`,
        });
      }

      function streamOtaBundleFile(req, res, rawName, fallbackSize = null) {
        const cleanName = String(rawName || "").trim();
        const safeName = path.basename(cleanName);
        if (!safeName || safeName !== cleanName || !/^[a-zA-Z0-9._-]+$/.test(safeName)) {
          return sendJson(req, res, 400, { error: "Invalid OTA bundle filename." });
        }
        const otaBundlesDir = path.resolve(OTA_DIR);
        const fullPath = path.resolve(otaBundlesDir, safeName);
        if (!fullPath.startsWith(otaBundlesDir + path.sep) || !fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
          return sendJson(req, res, 404, { error: "OTA bundle not found." });
        }
        const stat = fs.statSync(fullPath);
        res.writeHead(200, {
          ...buildSecurityHeaders(req),
          "Content-Type": "application/gzip",
          "Content-Length": fallbackSize || stat.size,
          "Content-Disposition": `attachment; filename="${safeName}"`,
          "Cache-Control": "no-store",
        });
        fs.createReadStream(fullPath).pipe(res);
      }

      // Unified Binary CI or Console OTA bundle upload & authenticated/per-NVR download (handled before JSON body parsing)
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
        const rawBuf = await readRawBody(req, 120 * 1024 * 1024);
        if (!rawBuf.length) {
          return sendJson(req, res, 400, { error: "Empty OTA bundle payload." });
        }
        const rawChannel = String(reqUrl.searchParams.get("channel") || "linux").toLowerCase();
        const cleanChannel = rawChannel.replace(/[^a-z0-9._-]/g, "") || "linux";
        const commit = String(reqUrl.searchParams.get("commit") || "").trim().slice(0, 40);
        const version = String(reqUrl.searchParams.get("version") || "").trim();
        const branch = String(reqUrl.searchParams.get("branch") || "main").trim().slice(0, 64) || "main";
        const message = String(reqUrl.searchParams.get("message") || "ABSNet NVR OTA Release").trim().slice(0, 200);
        const ciSignature = String(reqUrl.searchParams.get("signature") || "").trim().slice(0, 512);
        const component = String(reqUrl.searchParams.get("component") || "").trim();
        const targetDeviceUids = String(reqUrl.searchParams.get("target_device_uids") || "")
          .split(",")
          .map((u) => u.trim().toUpperCase())
          .filter(Boolean);
        const cleanTag = String(version || commit || Date.now()).toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 32) || String(Date.now());
        const isApkUpload = cleanChannel === "mobile" || String(component || "").toLowerCase() === "mobile";
        const safeFilename = isApkUpload
          ? `absnet-nvr-mobile-${cleanTag}-${crypto.randomBytes(4).toString("hex")}.apk`
          : `nvr-${cleanChannel}-${cleanTag}-${crypto.randomBytes(4).toString("hex")}.tar.gz`;
        const otaBundlesDir = path.resolve(OTA_DIR);
        fs.mkdirSync(otaBundlesDir, { recursive: true });
        const destVersioned = path.resolve(otaBundlesDir, safeFilename);
        const tmpVersioned = `${destVersioned}.tmp.${process.pid}`;
        fs.writeFileSync(tmpVersioned, rawBuf);
        fs.renameSync(tmpVersioned, destVersioned);
        const sha256 = crypto.createHash("sha256").update(rawBuf).digest("hex");
        const bundleSignature = signEd25519Data(rawBuf, secrets.ota.privateKeyPem);
        let nextMeta = null;
        if (!targetDeviceUids.length && (cleanChannel === "linux" || cleanChannel === "windows") && (!component || component === "nvr" || component.startsWith("nvr-"))) {
          const fleetPath = path.join(otaBundlesDir, otaFilenameForChannel(cleanChannel));
          const tmpFleet = `${fleetPath}.tmp.${process.pid}`;
          fs.writeFileSync(tmpFleet, rawBuf);
          fs.renameSync(tmpFleet, fleetPath);
          const effSig = ciSignature || bundleSignature;
          const prevMeta = readLocalOtaMeta() || {};
          nextMeta = {
            ...prevMeta,
            commit: commit || version || `ota-${Date.now().toString(36)}`,
            branch,
            message,
            updated_at: new Date().toISOString(),
            ...(cleanChannel === "windows"
              ? { windows_sha256: sha256, ...(effSig ? { windows_signature: effSig } : {}) }
              : { sha256, ...(effSig ? { signature: effSig } : {}) }),
          };
          saveLocalOtaMeta(nextMeta);
        }
        if (isApkUpload) {
          const parsedMob = parseMobileVersionInfo(version, 0);
          const apkFleetPath = path.join(otaBundlesDir, "ABSNet-NVR-Android.apk");
          const tmpApk = `${apkFleetPath}.tmp.${process.pid}`;
          fs.writeFileSync(tmpApk, rawBuf);
          fs.renameSync(tmpApk, apkFleetPath);
          const mobMetaTmp = path.join(otaBundlesDir, `mobile_version.json.tmp.${process.pid}`);
          fs.writeFileSync(
            mobMetaTmp,
            JSON.stringify({
              version: version || parsedMob.version,
              build_number: parsedMob.build,
              release_notes: message,
              updated_at: new Date().toISOString(),
            }, null, 2) + "\n",
            "utf8"
          );
          fs.renameSync(mobMetaTmp, path.join(otaBundlesDir, "mobile_version.json"));
          ghMobileCache = { at: 0, entry: null };
        }
        const downloadUrl = `/api/v1/ota/download/${encodeURIComponent(safeFilename)}`;
        const r = licensing.recordUploadedOtaBundle({
          channel: cleanChannel,
          component,
          version,
          commit: commit || nextMeta?.commit || "",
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
        return sendJson(req, res, r.status === 201 ? 200 : r.status, {
          ...(r.data || { error: r.error }),
          channel: cleanChannel,
          commit: commit || r.data?.release?.commit || "",
          sha256,
          sizeBytes: rawBuf.length,
          size_bytes: rawBuf.length,
          ...(nextMeta ? { meta: nextMeta } : {}),
        });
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
      if (req.method === "GET" && pathname === "/api/nvr/licenses/crl") {
        return sendJson(req, res, 200, licensing.buildSignedLicenseCrl());
      }
      if (req.method === "GET" && pathname === "/api/nvr/software/version") {
        const channel = String(reqUrl.searchParams.get("channel") || req.headers["x-absnet-channel"] || "linux").toLowerCase();
        const deviceUid = String(reqUrl.searchParams.get("device_uid") || req.headers["x-device-uid"] || "").trim().toUpperCase();
        const releaseId = String(reqUrl.searchParams.get("release_id") || "").trim();
        const rel = licensing.resolveOtaReleaseForNvr({ deviceUid, channel, releaseId });
        const ghOrLocal = (!releaseId && !deviceUid) ? await resolveActiveOtaForChannel(channel) : null;
        if (rel && !(ghOrLocal?.source === "vigil-github-proxy" && (Date.parse(ghOrLocal.updated_at || "") || 0) > (Date.parse(rel.created_at || "") || 0))) {
          const isTargeted = Boolean(releaseId || deviceUid || (rel.target_device_uids && rel.target_device_uids.length));
          const nvrDlUrl = rel.download_url?.startsWith("/api/v1/ota/download/")
            ? (isTargeted
              ? `/api/nvr/software/bundle?release_id=${encodeURIComponent(rel.id)}&channel=${encodeURIComponent(channel)}${deviceUid ? `&device_uid=${encodeURIComponent(deviceUid)}` : ""}`
              : `/api/nvr/software/bundle?channel=${encodeURIComponent(normalizeOtaChannel(rel.channel || channel))}`)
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
            signature: rel.bundle_signature || rel.signature || "",
            download_url: nvrDlUrl,
            updated_at: rel.created_at,
          });
        }
        if (ghOrLocal) {
          return sendJson(req, res, 200, {
            ok: true,
            bundle_ready: true,
            source: ghOrLocal.source,
            channel: ghOrLocal.channel,
            commit: ghOrLocal.commit,
            branch: ghOrLocal.branch,
            message: ghOrLocal.message,
            updated_at: ghOrLocal.updated_at,
            sha256: ghOrLocal.sha256,
            signature: ghOrLocal.signature || "",
            size_bytes: ghOrLocal.size_bytes || 0,
            download_url: `/api/nvr/software/bundle?channel=${encodeURIComponent(ghOrLocal.channel)}`,
          });
        }
        return sendJson(req, res, 200, {
          ok: true,
          bundle_ready: false,
          channel: normalizeOtaChannel(channel),
          commit: "",
          message: "No OTA bundle published on Vigil Portal yet.",
        });
      }
      if (req.method === "GET" && pathname === "/api/nvr/software/bundle") {
        const clientHdr = String(req.headers["x-absnet-client"] || "").trim();
        const devUid = String(reqUrl.searchParams.get("device_uid") || req.headers["x-device-uid"] || "").trim().toUpperCase();
        const releaseId = String(reqUrl.searchParams.get("release_id") || "").trim();
        const channel = String(reqUrl.searchParams.get("channel") || req.headers["x-absnet-channel"] || "linux").toLowerCase();
        const rel = licensing.resolveOtaReleaseForNvr({ deviceUid: devUid, channel, releaseId });
        if (rel) {
          const isTargeted = Boolean(rel.target_device_uids?.length);
          if (isTargeted) {
            const knownDev = devUid ? store.state.devices.some((d) => d.device_uid === devUid) : false;
            const dlAuth = (!clientHdr && !knownDev) ? authenticateRequest(req) : null;
            if (!clientHdr && !knownDev && !dlAuth) {
              return sendJson(req, res, 401, { error: "NVR client header, device UID, or portal authentication required." });
            }
          }
          const targetFile = rel.file_name || (String(rel.download_url || "").startsWith("/api/v1/ota/download/") ? decodeURIComponent(String(rel.download_url).slice("/api/v1/ota/download/".length)) : "");
          if (targetFile) {
            return streamOtaBundleFile(req, res, targetFile);
          }
        }
        const active = await resolveActiveOtaForChannel(channel);
        if (!active) {
          return sendJson(req, res, 404, { error: `No OTA bundle published for channel '${normalizeOtaChannel(channel)}'.` });
        }
        const dlName = otaFilenameForChannel(channel);
        if (active.filePath && fs.existsSync(active.filePath)) {
          return streamOtaBundleFile(req, res, path.basename(active.filePath), active.size_bytes);
        }
        if (active.ghAssetUrl && active.ghToken) {
          const upstream = await fetch(active.ghAssetUrl, {
            headers: {
              Accept: "application/octet-stream",
              "User-Agent": "vigil-portal-ota-proxy",
              "X-GitHub-Api-Version": "2022-11-28",
              Authorization: `Bearer ${active.ghToken}`,
            },
            redirect: "follow",
            signal: AbortSignal.timeout(120_000),
          });
          if (!upstream.ok) {
            return sendJson(req, res, 502, { error: `Upstream GitHub OTA proxy HTTP ${upstream.status}` });
          }
          const buf = Buffer.from(await upstream.arrayBuffer());
          res.writeHead(200, {
            ...buildSecurityHeaders(req),
            "Content-Type": "application/gzip",
            "Content-Length": buf.length,
            "Content-Disposition": `attachment; filename="${dlName}"`,
            "Cache-Control": "no-store",
          });
          res.end(buf);
          return;
        }
        return sendJson(req, res, 404, { error: "OTA bundle asset missing." });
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
      // Dual-mode HMAC verification: enforced whenever VIGIL_ENFORCE_DEVICE_HMAC=1 or device has rotated device_hmac_secret_enc.
      function verifyDeviceHmacIfConfigured(req, rawPayloadStr, devUidRaw) {
        const uid = String(devUidRaw || "").trim().toUpperCase();
        const dev = uid ? store.state.devices.find((d) => d.device_uid === uid) : null;
        if (!dev) return { ok: true };
        const encSecret = dev.telemetry_json?.device_hmac_secret_enc || "";
        const mustVerify = process.env.VIGIL_ENFORCE_DEVICE_HMAC === "1" || Boolean(encSecret);
        if (!mustVerify) return { ok: true };
        const sig = String(req.headers["x-vigil-device-sig"] || "").trim();
        const tsStr = String(req.headers["x-vigil-timestamp"] || "").trim();
        const tsSec = Number(tsStr);
        if (!encSecret || !sig || !Number.isFinite(tsSec) || Math.abs(Math.floor(Date.now() / 1000) - tsSec) > 300) {
          return { ok: false, error: "Valid X-Vigil-Device-Sig and X-Vigil-Timestamp (<=300s) required." };
        }
        const secret = vault.decryptSecret(encSecret);
        const expected = crypto.createHmac("sha256", secret).update(`${tsStr}.${rawPayloadStr}`).digest("hex");
        if (!timingSafeKeyMatch(sig, expected)) {
          return { ok: false, error: "Device HMAC signature verification failed." };
        }
        return { ok: true };
      }

      if (req.method === "POST" && pathname === "/api/nvr/activate") {
        const rl = authRateLimit(ip);
        if (!rl.allowed) return sendJson(req, res, 429, { detail: "Too many activation attempts. Try again shortly." });
        const r = deviceFleet.activateNvrCompat(body, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/auto-register") {
        const r = deviceFleet.autoRegisterNvr(body, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error, error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/unbind") {
        const hmacChk = verifyDeviceHmacIfConfigured(req, rawBody, body.device_uid);
        if (!hmacChk.ok) return sendJson(req, res, 401, { detail: hmacChk.error, error: hmacChk.error });
        const r = deviceFleet.unbindDevice(body, null, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error, error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mesh-join") {
        // NVR asks for a hidden mesh join key (direct-path transport only). Auth = registered device_uid + hardware_id.
        const meshDev = store.state.devices.find((d) => d.device_uid === String(body.device_uid || "").trim().toUpperCase());
        if (!meshDev) return sendJson(req, res, 404, { detail: "Unknown NVR" });
        if (!meshDev.hardware_id || meshDev.hardware_id !== String(body.hardware_id || "").trim()) {
          return sendJson(req, res, 403, { detail: "Hardware ID verification failed." });
        }
        if (!meshBridge.isEnabled()) return sendJson(req, res, 200, { ok: true, enabled: false });
        const r = await meshBridge.requestNvrKey({
          deviceUid: meshDev.device_uid,
          hostname: String(body.hostname || ""),
          vpnIp: String(body.vpn_ip || ""),
          reportOnly: Boolean(body.report_only),
        });
        if (!r.ok) return sendJson(req, res, 502, { ok: false, enabled: true, detail: r.error });
        if (body.vpn_ip && /^100\./.test(String(body.vpn_ip))) {
          meshDev.vpn_ip = String(body.vpn_ip);
          store.markDirty("devices");
        }
        return sendJson(req, res, 200, { ok: true, enabled: true, ...r.data });
      }
      if (req.method === "POST" && pathname === "/api/nvr/heartbeat") {
        const hmacChk = verifyDeviceHmacIfConfigured(req, rawBody, body.device_uid);
        if (!hmacChk.ok) return sendJson(req, res, 401, { detail: hmacChk.error, error: hmacChk.error });
        const r = deviceFleet.heartbeatNvrCompat(body);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/device/forgot-password") {
        const hmacChk = verifyDeviceHmacIfConfigured(req, rawBody, body.device_uid);
        if (!hmacChk.ok) return sendJson(req, res, 401, { ok: false, error: hmacChk.error, detail: hmacChk.error });
        const r = await deviceFleet.requestDevicePasswordResetOtp(body, ip);
        return sendJson(req, res, r.status, r.status === 200 ? r.data : { ok: false, error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/device/verify-reset-code") {
        const hmacChk = verifyDeviceHmacIfConfigured(req, rawBody, body.device_uid);
        if (!hmacChk.ok) return sendJson(req, res, 401, { ok: false, verified: false, error: hmacChk.error, detail: hmacChk.error });
        const r = deviceFleet.verifyDevicePasswordResetOtp(body, ip);
        return sendJson(req, res, r.status, r.data || { ok: false, verified: false, error: r.error, detail: r.error });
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
        const active = await resolveActiveMobileApk();
        if (!active) {
          return sendJson(req, res, 200, {
            ok: true,
            channel: "app",
            latest_version: "0.0.0",
            build_number: 0,
            force_update: false,
            download_url: "",
            release_notes: "No mobile APK update is published yet.",
          });
        }
        const proto = String(req.headers["x-forwarded-proto"] || (req.socket?.encrypted ? "https" : "http")).split(",")[0].trim();
        const hostHdr = String(req.headers["x-forwarded-host"] || req.headers.host || process.env.VIGIL_PUBLIC_HOST || "vigil.absnet.in").split(",")[0].trim();
        const downloadUrl = active.externalUrl || `${proto}://${hostHdr}/api/nvr/mobile/download`;
        return sendJson(req, res, 200, {
          ok: true,
          channel: "app",
          latest_version: active.version,
          build_number: Number(active.build || 0),
          force_update: Boolean(active.forceUpdate),
          download_url: downloadUrl,
          release_notes: active.notes || "ABSNet NVR Android App Update",
        });
      }
      if (req.method === "GET" && (pathname === "/api/nvr/mobile/download" || pathname === "/api/public/mobile/download")) {
        const active = await resolveActiveMobileApk();
        if (!active) {
          return sendJson(req, res, 404, { error: "No mobile APK release published yet." });
        }
        if (active.localPath && fs.existsSync(active.localPath)) {
          const stat = fs.statSync(active.localPath);
          res.writeHead(200, {
            ...buildSecurityHeaders(req),
            "Content-Type": "application/vnd.android.package-archive",
            "Content-Disposition": 'attachment; filename="ABSNet-NVR-Android.apk"',
            "Content-Length": stat.size,
            "Cache-Control": "no-store",
          });
          fs.createReadStream(active.localPath).pipe(res);
          return;
        }
        if (active.ghAssetUrl) {
          const upstream = await fetch(active.ghAssetUrl, {
            headers: {
              Accept: "application/octet-stream",
              "User-Agent": "vigil-portal-mobile-ota",
              ...(active.ghToken ? { Authorization: `Bearer ${active.ghToken}` } : {}),
            },
            redirect: "follow",
            signal: AbortSignal.timeout(120_000),
          });
          if (!upstream.ok) {
            return sendJson(req, res, 502, { error: `Upstream GitHub APK proxy HTTP ${upstream.status}` });
          }
          const buf = Buffer.from(await upstream.arrayBuffer());
          res.writeHead(200, {
            ...buildSecurityHeaders(req),
            "Content-Type": "application/vnd.android.package-archive",
            "Content-Disposition": 'attachment; filename="ABSNet-NVR-Android.apk"',
            "Content-Length": buf.length,
            "Cache-Control": "no-store",
          });
          res.end(buf);
          return;
        }
        if (active.externalUrl) {
          res.writeHead(302, { ...buildSecurityHeaders(req), Location: active.externalUrl, "Cache-Control": "no-store" });
          res.end();
          return;
        }
        return sendJson(req, res, 404, { error: "APK download URL unavailable." });
      }
      if (req.method === "POST" && pathname === "/api/nvr/command-result") {
        const cmd = store.state.device_commands.find((c) => c.id === body.command_id);
        if (cmd) {
          const cmdDev = store.state.devices.find((d) => d.id === cmd.device_id);
          if (cmdDev?.hardware_id && body.hardware_id && cmdDev.hardware_id !== body.hardware_id) {
            return sendJson(req, res, 403, { detail: "Hardware ID mismatch." });
          }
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
        const hmacChk = verifyDeviceHmacIfConfigured(req, rawBody, body.device_uid);
        if (!hmacChk.ok) return sendJson(req, res, 401, { detail: hmacChk.error, error: hmacChk.error });
        const dev = store.state.devices.find((d) => d.device_uid === String(body.device_uid || "").toUpperCase());
        if (!dev) return sendJson(req, res, 404, { detail: "Unknown NVR" });
        if (dev.hardware_id && dev.hardware_id !== String(body.hardware_id || "").trim()) {
          return sendJson(req, res, 403, { detail: "Hardware ID verification failed." });
        }
        const maxEvId = store.state.acs_attendance_events.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0);
        const ev = {
          id: maxEvId + 1,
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
        const banner = body.banner || {};
        const evType = /face/i.test(banner.type || "") ? "face_match" : (/anpr|plate/i.test(banner.type || "") ? "anpr_alert" : "motion");
        pushService.dispatchDeviceAlert(dev, {
          eventType: evType,
          title: `${banner.type || "NVR Alert"} · ${dev.telemetry_json?.site_name || dev.device_uid}`,
          body: banner.message || banner.camera || "New security event",
          data: { camera: banner.camera || "", cameraId: banner.cameraId || "" },
        }).catch(() => {});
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
        const r = iam.requestPasswordReset({ email: body.email, identifier: body.identifier, phone: body.phone, channel: body.channel || "email" }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/reset-password") {
        const r = iam.resetPasswordWithOtp({ email: body.email, identifier: body.identifier, phone: body.phone, otp: body.otp, newPassword: body.new_password || body.newPassword }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/register") {
        const r = iam.startRegistration(body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/forgot-password") {
        const r = iam.requestPasswordReset({ email: body.email, identifier: body.identifier, phone: body.phone, channel: body.channel || "email" }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/auth/reset-password") {
        const r = iam.resetPasswordWithOtp({ email: body.email, identifier: body.identifier, phone: body.phone, otp: body.otp, newPassword: body.newPassword || body.new_password }, ip);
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
      const mOrgBrand = pathname.match(/^\/api\/v1\/orgs\/([^/]+)\/branding$/);
      if (req.method === "PUT" && mOrgBrand) {
        const r = iam.updateOrgBranding(actor, decodeURIComponent(mOrgBrand[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/users") {
        const orgMap = new Map(store.state.organizations.map((o) => [o.id, o]));
        const list = store.filterByScope(store.state.portal_users, actor, actingOrgHdr).map((u) => {
          const safeUser = iam.sanitizeUser(u);
          const org = orgMap.get(u.org_id);
          const linkedDevices = deviceFleet.listLinkedDevicesForUser(u, { iam, isUplinkFn: p2p.isNvrUplinkConnected });
          const linkedNvrs = linkedDevices.filter((d) => d.device_category === "nvr");
          return {
            ...safeUser,
            org_name: org?.name || "",
            org_type: org?.org_type || "",
            linked_devices: linkedDevices,
            linked_nvrs: linkedNvrs,
            nvr_count: linkedNvrs.length,
          };
        });
        return sendJson(req, res, 200, { users: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/users") {
        const r = iam.createUserInOrg(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mUserContacts = pathname.match(/^\/api\/v1\/users\/([^/]+)\/contacts$/);
      if (req.method === "PUT" && mUserContacts) {
        const r = iam.updateUserContacts(actor, decodeURIComponent(mUserContacts[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/partner-grants") {
        const r = iam.listSupportGrants(actor, actingOrgHdr);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/partner-grants") {
        const r = iam.createSupportGrant(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/v1/partner-grants/")) {
        const gid = decodeURIComponent(pathname.slice("/api/v1/partner-grants/".length));
        const r = iam.revokeSupportGrant(actor, gid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Devices, Onboarding & Shares
      if (req.method === "GET" && pathname === "/api/v1/devices/export.csv") {
        const list = store.filterByScope(store.state.devices, actor, actingOrgHdr).map((d) =>
          deviceFleet.sanitizeDevice(d, { isUplinkFn: p2p.isNvrUplinkConnected })
        );
        const header = ["Device UID", "Site Name", "Category", "Online", "Claim Status", "Owner Email", "Reported Email", "License Status", "Channels", "Expiry", "Commit", "LAN IP", "VPN IP", "CPU %", "RAM %", "Disk %"];
        const rows = list.map((d) => [
          d.device_uid, d.site_name, d.device_category, d.online ? "online" : "offline", d.claim_status,
          d.owner_email, d.reported_owner_email, d.license_status, d.channel_limit, d.license_expires_at,
          d.nvr_commit, d.lan_ip, d.vpn_ip, d.cpu_pct ?? "", d.ram_pct ?? "", d.disk_used_pct ?? "",
        ].map((v) => neutralizeCsvCell(v)).join(","));
        res.writeHead(200, {
          ...buildSecurityHeaders(req),
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="vigil-devices-fleet.csv"',
          "Cache-Control": "no-store",
        });
        res.end([header.join(","), ...rows].join("\n"));
        return;
      }
      if (req.method === "GET" && pathname === "/api/v1/devices") {
        const list = store.filterByScope(store.state.devices, actor, actingOrgHdr).map((d) =>
          deviceFleet.sanitizeDevice(d, { isUplinkFn: p2p.isNvrUplinkConnected })
        );
        const nvrs = list.filter((d) => d.device_category === "nvr");
        return sendJson(req, res, 200, {
          devices: list,
          summary: {
            total: list.length,
            nvrs: nvrs.length,
            nvrs_online: nvrs.filter((d) => d.online).length,
            other_devices: list.length - nvrs.length,
            unclaimed: list.filter((d) => d.claim_status === "unclaimed").length,
          },
        });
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
      if (req.method === "GET" && pathname.startsWith("/api/v1/devices/") && pathname.endsWith("/settings")) {
        const idOrUid = decodeURIComponent(pathname.slice("/api/v1/devices/".length, -"/settings".length));
        const r = deviceFleet.getDeviceSettings(actor, idOrUid, { isUplinkFn: p2p.isNvrUplinkConnected });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "PUT" && pathname.startsWith("/api/v1/devices/") && pathname.endsWith("/settings")) {
        const idOrUid = decodeURIComponent(pathname.slice("/api/v1/devices/".length, -"/settings".length));
        const r = deviceFleet.updateDeviceSettings(actor, idOrUid, body, ip);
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
        const r = deviceFleet.claimOrPairDeviceForUser(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip, { iam, isUplinkFn: p2p.isNvrUplinkConnected });
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/unbind") {
        const r = deviceFleet.unbindDevice(body, actor, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/devices/handovers") {
        const r = deviceFleet.listSiteHandovers(actor);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/handovers") {
        const r = deviceFleet.createSiteHandover(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/handovers/accept") {
        const r = deviceFleet.acceptSiteHandover(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/transfer-ownership") {
        const r = deviceFleet.transferDeviceOwnership(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/devices/unbind-requests") {
        const r = deviceFleet.listUnbindRequests(actor);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/devices/unbind-requests") {
        const r = deviceFleet.createUnbindRequest(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mUbRes = pathname.match(/^\/api\/v1\/devices\/unbind-requests\/([^/]+)\/resolve$/);
      if (req.method === "POST" && mUbRes) {
        const r = deviceFleet.resolveUnbindRequest(actor, decodeURIComponent(mUbRes[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Mobile App Authenticated Control Plane Routes (/api/nvr/mobile/*)
      if (req.method === "POST" && pathname === "/api/nvr/mobile/push-token") {
        const r = pushService.registerToken(actor, body);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "DELETE" && pathname === "/api/nvr/mobile/push-token") {
        const r = pushService.revokeToken(actor, body.token || reqUrl.searchParams.get("token") || "");
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "PUT" && pathname === "/api/nvr/mobile/alert-prefs") {
        const r = pushService.updatePrefs(actor, body);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "GET" && pathname === "/api/nvr/mobile/live-alerts") {
        const devMap = new Map(
          deviceFleet.listMobileDevices(actor, iam.getMobileProfile(actor), p2p.isNvrUplinkConnected).map((d) => [d.id, d])
        );
        const sinceMs = reqUrl.searchParams.get("since") ? Date.parse(reqUrl.searchParams.get("since")) : 0;
        const alerts = [];
        for (const ev of store.state.acs_attendance_events) {
          if (ev.verify_mode !== "nvr_push") continue;
          const dev = devMap.get(ev.device_id);
          if (!dev) continue;
          const tsMs = Date.parse(ev.occurred_at || 0);
          if (sinceMs && Number.isFinite(tsMs) && tsMs <= sinceMs) continue;
          const b = ev.payload_json?.banner || {};
          alerts.push({
            id: b.id || String(ev.id),
            device_uid: dev.device_uid,
            site_name: dev.site_name,
            type: b.type || "Alert",
            camera: b.camera || "",
            cameraId: b.cameraId || "",
            severity: b.severity || "warning",
            personName: b.personName || "",
            message: b.message || "",
            timestamp: b.timestamp || ev.occurred_at,
          });
          if (alerts.length >= 40) break;
        }
        return sendJson(req, res, 200, { ok: true, alerts });
      }
      if (req.method === "GET" && pathname === "/api/nvr/mobile/devices") {
        const userConfig = iam.getMobileProfile(actor);
        const devices = deviceFleet.listMobileDevices(actor, userConfig, p2p.isNvrUplinkConnected);
        const pending_devices = deviceFleet.listPendingEmailMatchedDevices(actor, p2p.isNvrUplinkConnected);
        return sendJson(req, res, 200, { ok: true, devices, pending_devices, user_config: userConfig });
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
      if (req.method === "PATCH" && pathname.startsWith("/api/nvr/mobile/shares/")) {
        const sid = decodeURIComponent(pathname.slice("/api/nvr/mobile/shares/".length));
        const r = deviceFleet.updateResourceShare(actor, sid, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/shares/invite") {
        const r = deviceFleet.createShareInvite(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "GET" && pathname === "/api/nvr/mobile/shares/inbox") {
        return sendJson(req, res, 200, { ok: true, invites: deviceFleet.listShareInboxForUser(actor) });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/shares/accept-qr") {
        const r = deviceFleet.respondShareInvite(actor, { inviteToken: body.invite_token || body.inviteToken || body.token || "", action: "accept" }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      const mMobInvResp = pathname.match(/^\/api\/nvr\/mobile\/shares\/invites\/([^/]+)\/respond$/);
      if (req.method === "POST" && mMobInvResp) {
        const r = deviceFleet.respondShareInvite(actor, { inviteId: decodeURIComponent(mMobInvResp[1]), action: body.action || "accept" }, ip);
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
        if (r.status === 200 && r.data && meshBridge.isEnabled() && r.data.vpn_ip) {
          // Hidden direct-path mesh: app uses it only when WireGuard finds a direct (non-DERP) path.
          const mk = await meshBridge.requestMobileKey({ deviceUid: r.data.device_uid });
          if (mk.ok && mk.data?.auth_key) {
            r.data.mesh_control_url = String(mk.data.control_url || "");
            r.data.mesh_auth_key = String(mk.data.auth_key);
            r.data.mesh_ip = String(mk.data.mesh_ip || r.data.vpn_ip);
            r.data.mesh_tenant = String(mk.data.tenant || "");
            r.data.mesh_direct_only = true;
          }
        }
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "POST" && pathname === "/api/nvr/mobile/p2p-punch") {
        const r = await p2p.punchMobileP2p(
          actor,
          {
            deviceUid: body.device_uid,
            verificationCode: body.verification_code || "",
            peerCandidates: body.peer_candidates || body.candidates || [],
            natType: body.nat_type || "unknown",
            natDelta: body.nat_delta || 0,
          },
          ip
        );
        return sendJson(req, res, r.status, r.data || { error: r.error, detail: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/shares") {
        const list = store.filterByScope(store.state.resource_shares, actor, actingOrgHdr);
        return sendJson(req, res, 200, { shares: list });
      }
      if (req.method === "GET" && pathname === "/api/v1/shares/invites") {
        const r = deviceFleet.listShareInvites(actor, actingOrgHdr);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/shares/invite") {
        const r = deviceFleet.createShareInvite(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mInvResp = pathname.match(/^\/api\/v1\/shares\/invites\/([^/]+)\/respond$/);
      if (req.method === "POST" && mInvResp) {
        const r = deviceFleet.respondShareInvite(actor, { inviteId: decodeURIComponent(mInvResp[1]), inviteToken: body.inviteToken || "", action: body.action || "accept" }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/v1/shares/invites/")) {
        const iid = decodeURIComponent(pathname.slice("/api/v1/shares/invites/".length));
        const r = deviceFleet.revokeShareInvite(actor, iid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/shares") {
        const r = deviceFleet.createResourceShare(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "PATCH" && pathname.startsWith("/api/v1/shares/")) {
        const sid = decodeURIComponent(pathname.slice("/api/v1/shares/".length));
        const r = deviceFleet.updateResourceShare(actor, sid, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "DELETE" && pathname.startsWith("/api/v1/shares/")) {
        const sid = decodeURIComponent(pathname.slice("/api/v1/shares/".length));
        const r = deviceFleet.revokeResourceShare(actor, sid, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }

      // Licensing & OTA
      if (req.method === "GET" && pathname === "/api/v1/licenses") {
        const list = store.filterByScope(store.state.licenses, actor, actingOrgHdr).map((l) => {
          const dev = store.state.devices.find((d) => d.id === l.device_id);
          const org = store.state.organizations.find((o) => o.id === (dev?.org_id || l.org_id));
          const isLifetime = l.plan_code === "lifetime" || Boolean(l.expires_at && String(l.expires_at).startsWith("2099"));
          const expMs = Date.parse(l.expires_at || "");
          const effectiveStatus = (l.status === "active" && !isLifetime && Number.isFinite(expMs) && expMs < Date.now())
            ? "expired"
            : l.status;
          return {
            ...l,
            device_uid: dev?.device_uid || l.device_id,
            site_name: dev?.site_name || "",
            device_category: dev?.device_category || "nvr",
            hardware_id: dev?.hardware_id || l.hardware_id_lock || "",
            online: Boolean(dev?.online || (dev && p2p.isNvrUplinkConnected(dev.device_uid))),
            relay_connected: dev ? p2p.isNvrUplinkConnected(dev.device_uid) : false,
            org_name: org?.name || "",
            vms_channels: Number(l.entitlements_json?.vms_channels || 32),
            is_lifetime: isLifetime,
            effective_status: effectiveStatus,
          };
        });
        return sendJson(req, res, 200, { licenses: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/licenses/grant") {
        const entIn = (body.entitlements && typeof body.entitlements === "object") ? { ...body.entitlements } : {};
        const chRaw = body.vmsChannels ?? body.vms_channels ?? entIn.vms_channels;
        if (chRaw !== undefined && chRaw !== null && chRaw !== "") entIn.vms_channels = Number(chRaw);
        const r = licensing.grantOrUpdateLicense(
          actor,
          {
            orgId: body.orgId || body.org_id || actingOrgHdr,
            deviceId: body.deviceId || body.device_id,
            deviceUid: body.deviceUid || body.device_uid,
            hardwareId: body.hardwareId || body.hardware_id,
            planCode: body.planCode || body.plan_code,
            durationDays: body.durationDays ?? body.duration_days,
            expiresAt: body.expiresAt || body.expires_at,
            extendFromExisting: Boolean(body.extendFromExisting ?? body.extend_from_existing),
            deploymentMode: body.deploymentMode || body.deployment_mode,
            hardwareBinding: body.hardwareBinding || body.hardware_binding,
            entitlements: entIn,
            status: body.status,
            force: Boolean(body.force),
          },
          ip
        );
        if (r.status === 200 && r.data?.license) {
          const dev = store.state.devices.find((d) => d.id === r.data.license.device_id);
          const pushed = dev
            ? p2p.pushEventToNvr(dev.device_uid, {
                type: "command",
                command_type: "license_refresh",
                plan_code: r.data.license.plan_code,
                status: r.data.license.status,
                channel_limit: Number(r.data.license.entitlements_json?.vms_channels || 32),
              })
            : false;
          r.data.pushed_to_nvr = pushed;
        }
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
        const list = store.filterByScope(store.state.offline_keys, actor, actingOrgHdr).map((k) => {
          const org = store.state.organizations.find((o) => o.id === k.org_id);
          return {
            ...k,
            org_name: org?.name || "",
            vms_channels: Number(k.entitlements_json?.vms_channels || 32),
          };
        });
        return sendJson(req, res, 200, { keys: list });
      }
      if (req.method === "POST" && pathname === "/api/v1/licenses/offline-keys") {
        const r = licensing.issueOfflineKey(actor, { ...body, orgId: body.orgId || actingOrgHdr }, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mOffRevoke = pathname.match(/^\/api\/v1\/licenses\/offline-keys\/([^/]+)\/revoke$/);
      if (req.method === "POST" && mOffRevoke) {
        const r = licensing.revokeOfflineKey(actor, decodeURIComponent(mOffRevoke[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/partners/credits") {
        const r = licensing.getPartnerWallet(actor, reqUrl.searchParams.get("partnerOrgId") || actingOrgHdr || "");
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/partners/credits/topup") {
        const r = licensing.topUpPartnerCredits(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/partners/credits/redeem") {
        const r = licensing.redeemPartnerCreditsForDevice(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "GET" && pathname === "/api/v1/licenses/migrations") {
        const list = store.filterByScope(store.state.hardware_migrations || [], actor, actingOrgHdr);
        return sendJson(req, res, 200, { ok: true, migrations: list });
      }
      const mMigReq = pathname.match(/^\/api\/v1\/licenses\/([^/]+)\/migrate-hardware$/);
      if (req.method === "POST" && mMigReq) {
        const r = licensing.migrateLicenseHardware(actor, decodeURIComponent(mMigReq[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      const mMigRes = pathname.match(/^\/api\/v1\/licenses\/migrations\/([^/]+)\/resolve$/);
      if (req.method === "POST" && mMigRes) {
        const r = licensing.resolveHardwareMigration(actor, decodeURIComponent(mMigRes[1]), body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/licenses/verify") {
        try {
          return sendJson(req, res, 200, { valid: true, payload: licensing.verifyLicenseToken(body.token) });
        } catch (err) {
          return sendJson(req, res, 400, { valid: false, error: err.message });
        }
      }
      if (req.method === "GET" && (pathname === "/api/v1/billing/config" || pathname === "/api/v1/notifications/config")) {
        const r = billing.getAdminConfig(actor);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "PUT" && (pathname === "/api/v1/billing/config" || pathname === "/api/v1/notifications/config")) {
        const r = billing.updateAdminConfig(actor, body, ip);
        return sendJson(req, res, r.status, r.data || { error: r.error });
      }
      if (req.method === "POST" && pathname === "/api/v1/notifications/test") {
        if (!["super_admin", "partner_admin"].includes(actor.role)) {
          return sendJson(req, res, 403, { error: "Admin role required to send test notifications." });
        }
        const ch = String(body.channel || "").trim().toLowerCase();
        const to = String(body.to || "").trim();
        if (!["email", "sms", "whatsapp", "telegram", "webhook"].includes(ch)) {
          return sendJson(req, res, 400, { error: "Invalid channel. Use email, sms, whatsapp, telegram, or webhook." });
        }
        const testMsg = String(body.text || `Vigil Portal ${ch.toUpperCase()} test notification triggered by ${actor.email} at ${new Date().toISOString()}.`).slice(0, 800);
        try {
          let result;
          if (ch === "email") {
            const targetTo = to || actor.email || "";
            if (!targetTo || !targetTo.includes("@")) return sendJson(req, res, 400, { error: "Valid recipient email address is required." });
            result = await mailer.sendMail({ to: targetTo, subject: String(body.subject || "Vigil Portal Test Email").slice(0, 140), text: testMsg });
          } else if (ch === "sms") {
            result = await pushService.dispatchSmsMessage({ to, text: testMsg, purpose: "test" });
          } else if (ch === "whatsapp") {
            result = await pushService.dispatchWhatsappMessage({ to, text: testMsg, purpose: "test" });
          } else if (ch === "telegram") {
            result = await pushService.dispatchTelegramAlert(`🧪 ${testMsg}`, { chatIdOverride: to });
          } else {
            result = await pushService.dispatchSignedWebhook({ event: "notification_test", channel: "webhook", actor: actor.email, message: testMsg });
          }
          if (!result?.sent) {
            return sendJson(req, res, 400, { error: result?.error || result?.reason || `Test delivery failed (HTTP ${result?.status || 0}). Check channel configuration and enable toggle.` });
          }
          appendAuditEntry(store, {
            orgId: actor.org_id,
            actorUserId: actor.id,
            actorEmail: actor.email,
            actorIp: ip,
            action: `notification_test_${ch}`,
            targetRef: to || ch,
            outcome: "success",
          });
          return sendJson(req, res, 200, { ok: true, channel: ch, to: to || result.chatId || ch, messageId: result.messageId || "", mode: result.mode || "live", status: result.status || 200 });
        } catch (err) {
          return sendJson(req, res, 502, { error: `${ch.toUpperCase()} test failed: ${err.message}` });
        }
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
        return sendJson(req, res, 200, {
          releases: store.state.ota_releases,
          otaPublicKeyPem: secrets.ota.publicKeyPem,
          nvrOta: buildOtaSummarySnapshot(),
        });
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
      if (req.method === "GET" && pathname === "/api/v1/company-profile") {
        return sendJson(req, res, 200, { ok: true, profile: buildPublicCompanyProfile() });
      }
      if (req.method === "PUT" && pathname === "/api/v1/company-profile") {
        if (actor.role !== "super_admin") {
          return sendJson(req, res, 403, { error: "Only super_admin can update public company profile." });
        }
        const cp = store.state.company_profile || {};
        const pick = (a, b, fb = "") => {
          const val = a !== undefined ? a : b;
          return val !== undefined ? String(val).trim().slice(0, 500) : fb;
        };
        cp.name = pick(body.companyName, body.company_name, cp.name);
        cp.brandName = pick(body.brandName, body.brand_name, cp.brandName);
        cp.tagline = pick(body.tagline, body.tagline, cp.tagline);
        cp.aboutText = pick(body.aboutText, body.about_text, cp.aboutText);
        cp.supportPhone = pick(body.supportPhone, body.support_phone, cp.supportPhone);
        cp.whatsappNumber = pick(body.whatsappNumber, body.whatsapp_number, cp.whatsappNumber);
        cp.supportEmail = pick(body.supportEmail, body.support_email, cp.supportEmail);
        const nextSite = pick(body.website, body.website, cp.website);
        cp.website = /^https?:\/\//i.test(String(nextSite || "").trim()) ? String(nextSite).trim() : (nextSite ? "" : cp.website);
        cp.address = pick(body.address, body.address, cp.address);
        cp.supportHours = pick(body.supportHours, body.support_hours, cp.supportHours);
        if (Array.isArray(body.pricingPlans || body.pricing_plans)) {
          const rawPlans = body.pricingPlans || body.pricing_plans;
          if (rawPlans.length > 0 && rawPlans.length <= 8) {
            cp.pricingPlans = rawPlans.map((p) => ({
              id: String(p.id || "plan").slice(0, 32),
              name: String(p.name || "Plan").slice(0, 64),
              badge: String(p.badge || "").slice(0, 32),
              channels: String(p.channels || "").slice(0, 32),
              monthlyPrice: String(p.monthlyPrice || "").slice(0, 32),
              yearlyPrice: String(p.yearlyPrice || "").slice(0, 32),
              monthlyPeriod: String(p.monthlyPeriod || "/ month").slice(0, 32),
              yearlyPeriod: String(p.yearlyPeriod || "/ year").slice(0, 32),
              featured: Boolean(p.featured),
              description: String(p.description || "").slice(0, 220),
              features: Array.isArray(p.features) ? p.features.slice(0, 8).map((f) => String(f).slice(0, 120)) : [],
            }));
          }
        }
        store.state.company_profile = cp;
        store.markDirty("company_profile");
        appendAuditEntry(store, {
          orgId: actor.org_id,
          actorUserId: actor.id,
          actorEmail: actor.email,
          actorIp: ip,
          action: "company_profile_update",
          targetRef: "company_profile",
          outcome: "success",
        });
        return sendJson(req, res, 200, { ok: true, profile: buildPublicCompanyProfile() });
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
        if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
          return sendJson(req, res, 403, { error: "Insufficient permissions to flush sync queue." });
        }
        const targetOrg = actingOrgHdr || actor.org_id;
        if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
          return sendJson(req, res, 403, { error: "Cross-tenant sync flush denied." });
        }
        return sendJson(req, res, 200, accessControl.flushSyncQueue(targetOrg));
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
          : store.filterByScope(store.state.audit_logs, actor, actingOrgHdr)
              .filter((l) => !l.org_id || store.hasPartnerScope(actor, l.org_id, "read_audit"))
              .slice(-200).reverse();
        return sendJson(req, res, 200, { logs });
      }
      if (req.method === "POST" && pathname === "/api/v1/audit-logs/verify") {
        if (actor.role !== "super_admin") {
          return sendJson(req, res, 403, { error: "Platform super_admin required to verify global audit chain." });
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
      try {
        const u = new URL(req.url || "/", "http://localhost");
        if (u.pathname === "/ws/p2p") {
          return p2p.handleWebSocketUpgrade(req, socket, u);
        }
      } catch {}
      try { socket.destroy(); } catch {}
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
    services: { store, secrets, vault, iam, licensing, billing, mailer, pushService, monitor, deviceFleet, accessControl, attendance, p2p, isupGateway, vdpSip, artemis, mysql },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const app = await createVigilPortalApp();
  const ports = await app.start();
  console.log(`[Vigil Portal] HTTPS=:${ports.httpsPort} HTTP=:${ports.httpPort} ISUP_CMS=:${ports.isupCmsPort} ISUP_AMS=:${ports.isupAmsPort} STUN=:${ports.stunPort} SIP=:${ports.sipPort}`);
}
