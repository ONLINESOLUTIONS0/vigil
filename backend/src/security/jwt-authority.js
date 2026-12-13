import crypto from "node:crypto";

/**
 * RS256 JWT Authority (Access tokens + Licensing tokens) and Ed25519 OTA signing/verifying.
 */
export function signRs256Jwt(payload, privateKeyPem, { kid = "", expiresInSec = null } = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const fullPayload = {
    ...payload,
    iat: payload.iat || nowSec,
    ...(expiresInSec !== null && !payload.exp ? { exp: nowSec + Number(expiresInSec) } : {}),
  };
  const header = { alg: "RS256", typ: "JWT", ...(kid ? { kid } : {}) };
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(fullPayload)).toString("base64url");
  const sig = crypto.createSign("RSA-SHA256").update(`${h}.${p}`).sign(privateKeyPem, "base64url");
  return `${h}.${p}.${sig}`;
}

export function verifyRs256Jwt(rawToken, publicKeyPem, { nowSec = Math.floor(Date.now() / 1000), expectedTyp = "" } = {}) {
  const clean = String(rawToken || "").trim();
  const parts = clean.split(".");
  if (parts.length !== 3) throw new Error("Malformed JWT");
  const [h, p, s] = parts;
  const header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
  if (String(header?.alg || "").toUpperCase() !== "RS256") {
    throw new Error(`Unsupported JWT algorithm '${header?.alg || "none"}'`);
  }
  const sigBuf = Buffer.from(s, "base64url");
  const ok = crypto.createVerify("RSA-SHA256").update(`${h}.${p}`).verify(publicKeyPem, sigBuf);
  if (!ok) throw new Error("Invalid RS256 signature");
  const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  if (payload.exp && nowSec > Number(payload.exp)) {
    throw new Error("Token expired");
  }
  if (expectedTyp && payload.typ !== expectedTyp) {
    throw new Error(`Unexpected token typ '${payload.typ || ""}'`);
  }
  return payload;
}

export function signEd25519Data(bufferOrText, privateKeyPem) {
  const buf = Buffer.isBuffer(bufferOrText) ? bufferOrText : Buffer.from(String(bufferOrText), "utf8");
  return crypto.sign(null, buf, privateKeyPem).toString("base64");
}

export function verifyEd25519Data(bufferOrText, signatureB64, publicKeyPem) {
  const buf = Buffer.isBuffer(bufferOrText) ? bufferOrText : Buffer.from(String(bufferOrText), "utf8");
  return crypto.verify(null, buf, publicKeyPem, Buffer.from(String(signatureB64 || ""), "base64"));
}

export function exportRsaJwk(publicKeyPem, kid = "vigil-jwt-1") {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const jwk = keyObj.export({ format: "jwk" });
  return { ...jwk, use: "sig", alg: "RS256", kid };
}
