export function buildSecurityHeaders(req, { allowRazorpayCheckout = false } = {}) {
  const proto = req?.socket?.encrypted || req?.headers?.["x-forwarded-proto"] === "https";
  const scriptSrc = allowRazorpayCheckout ? "'self' https://checkout.razorpay.com" : "'self'";
  const connectSrc = allowRazorpayCheckout
    ? "'self' https://api.razorpay.com https://lumberjack.razorpay.com wss: ws:"
    : "'self' wss: ws:";
  const frameDirective = allowRazorpayCheckout
    ? "frame-src https://api.razorpay.com https://checkout.razorpay.com; "
    : "";
  return {
    "Content-Security-Policy":
      `default-src 'self'; script-src ${scriptSrc}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src ${connectSrc}; font-src 'self'; ${frameDirective}object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(self)",
    ...(proto ? { "Strict-Transport-Security": "max-age=31536000; includeSubDomains" } : {}),
  };
}

export function isSameOriginRequest(req) {
  const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (fetchSite === "cross-site") return false;
  const origin = String(req.headers.origin || "").trim();
  if (!origin) return true;
  const host = String(req.headers.host || "").trim().toLowerCase();
  try {
    const u = new URL(origin);
    return u.host.toLowerCase() === host;
  } catch {
    return false;
  }
}

const TRUSTED_PROXIES = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

export function getClientIp(req) {
  const rawRemote = String(req.socket?.remoteAddress || "127.0.0.1").trim();
  const remote = rawRemote.replace(/^::ffff:/, "");
  const trustProxy = process.env.VIGIL_TRUST_PROXY === "1" || TRUSTED_PROXIES.has(rawRemote) || TRUSTED_PROXIES.has(remote);
  if (trustProxy) {
    const xff = String(req.headers?.["x-forwarded-for"] || "").split(",")[0].trim();
    const xReal = String(req.headers?.["x-real-ip"] || "").trim();
    const cand = (xff || xReal).replace(/^::ffff:/, "");
    if (cand && /^[0-9a-fA-F:.]{3,45}$/.test(cand)) return cand;
  }
  return remote;
}

export function neutralizeCsvCell(val) {
  let s = String(val ?? "");
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

export function createRateLimiter({ windowMs = 60_000, max = 60 } = {}) {
  const buckets = new Map();
  return function checkRate(key) {
    const now = Date.now();
    let b = buckets.get(key);
    if (!b || now >= b.resetAt) {
      b = { count: 0, resetAt: now + windowMs };
      buckets.set(key, b);
    }
    b.count += 1;
    if (buckets.size > 10_000) {
      for (const [k, v] of buckets) {
        if (now >= v.resetAt) buckets.delete(k);
      }
    }
    return { allowed: b.count <= max, remaining: Math.max(0, max - b.count), resetAt: b.resetAt };
  };
}
