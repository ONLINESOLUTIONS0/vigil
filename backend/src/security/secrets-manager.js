import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function atomicWriteSecret(filePath, content, encoding = "utf8") {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, content, { mode: 0o600, encoding });
  fs.renameSync(tmp, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {}
}

function encodeDerLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(buf.length), buf]);
}

const derSeq = (items) => derTag(0x30, Buffer.concat(items));
const derSet = (items) => derTag(0x31, Buffer.concat(items));

function derOid(oidStr) {
  const parts = oidStr.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    if (val === 0) { out.push(0); continue; }
    const enc = [];
    while (val > 0) {
      enc.unshift((val & 0x7f) | (enc.length > 0 ? 0x80 : 0));
      val >>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derInt(bufOrNum) {
  let buf = typeof bufOrNum === "number" ? Buffer.from([bufOrNum]) : Buffer.from(bufOrNum);
  while (buf.length > 1 && buf[0] === 0 && (buf[1] & 0x80) === 0) buf = buf.subarray(1);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derTime(date) {
  const p = (n) => String(n).padStart(2, "0");
  const yr = date.getUTCFullYear();
  const body = `${p(yr % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(body, "ascii"));
}

function generateSelfSignedCert(certPath, keyPath, cn = "vigil-portal.local") {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x01;
  const now = new Date();
  const notBefore = new Date(now.getTime() - 5 * 60_000);
  const notAfter = new Date(now.getTime() + 825 * 86400_000);
  const alg = derSeq([derOid("1.2.840.10045.4.3.2")]); // ecdsa-with-SHA256
  const subj = derSeq([derSet([derSeq([derOid("2.5.4.3"), derTag(0x0c, Buffer.from(cn, "utf8"))])])]);

  const dnsNames = new Set(["localhost", cn]);
  const hn = String(os.hostname() || "").trim();
  if (hn && /^[a-zA-Z0-9._-]+$/.test(hn)) dnsNames.add(hn);
  const sanEntries = [
    ...[...dnsNames].map((d) => derTag(0x82, Buffer.from(d, "ascii"))),
    derTag(0x87, Buffer.from([127, 0, 0, 1])),
  ];

  const exts = derTag(0xa3, derSeq([
    derSeq([derOid("2.5.29.19"), Buffer.from([0x01, 0x01, 0xff]), derTag(0x04, derSeq([]))]),
    derSeq([derOid("2.5.29.15"), Buffer.from([0x01, 0x01, 0xff]), derTag(0x04, derTag(0x03, Buffer.from([7, 0x80])))]),
    derSeq([derOid("2.5.29.37"), derTag(0x04, derSeq([derOid("1.3.6.1.5.5.7.3.1")]))]),
    derSeq([derOid("2.5.29.17"), derTag(0x04, derSeq(sanEntries))]),
  ]));

  const tbs = derSeq([derTag(0xa0, derInt(2)), derInt(serial), alg, subj, derSeq([derTime(notBefore), derTime(notAfter)]), subj, spkiDer, exts]);
  const sig = crypto.sign("sha256", tbs, privateKey);
  const der = derSeq([tbs, alg, derTag(0x03, Buffer.concat([Buffer.from([0]), sig]))]);
  const certPem = `-----BEGIN CERTIFICATE-----\n${der.toString("base64").match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;
  atomicWriteSecret(keyPath, keyPem);
  atomicWriteSecret(certPath, certPem);
}

/**
 * Fail-closed secrets & asymmetric key authority.
 * Never uses hardcoded fallback secret strings.
 */
export function loadPortalSecrets({ dataDir, autoBootstrap = process.env.VIGIL_AUTO_BOOTSTRAP === "1" || process.env.NODE_ENV !== "production" } = {}) {
  const secretsDir = path.join(dataDir, "secrets");
  fs.mkdirSync(secretsDir, { recursive: true });

  const readEnvOrFile = (envName, fileName) => {
    const fromEnv = String(process.env[envName] || "").trim().replace(/\\n/g, "\n");
    if (fromEnv) return fromEnv;
    const fp = path.join(secretsDir, fileName);
    return fs.existsSync(fp) ? fs.readFileSync(fp, "utf8").trim() : "";
  };

  let masterKeyHex = readEnvOrFile("VIGIL_MASTER_KEY", "master.key");
  if (!masterKeyHex) {
    if (!autoBootstrap) throw new Error("FATAL: VIGIL_MASTER_KEY is required in production mode.");
    masterKeyHex = crypto.randomBytes(32).toString("hex");
    atomicWriteSecret(path.join(secretsDir, "master.key"), `${masterKeyHex}\n`);
  }
  const masterKey = Buffer.from(masterKeyHex, "hex");
  if (masterKey.length !== 32) {
    throw new Error("FATAL: VIGIL_MASTER_KEY must be a 64-character hex string (32 bytes).");
  }

  let jwtPriv = readEnvOrFile("VIGIL_JWT_PRIVATE_KEY", "jwt-private.pem");
  let jwtPub = readEnvOrFile("VIGIL_JWT_PUBLIC_KEY", "jwt-public.pem");
  if (!jwtPriv || !jwtPub) {
    if (!autoBootstrap) throw new Error("FATAL: VIGIL_JWT_PRIVATE_KEY and VIGIL_JWT_PUBLIC_KEY are required.");
    const pair = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    jwtPriv = pair.privateKey.trim();
    jwtPub = pair.publicKey.trim();
    atomicWriteSecret(path.join(secretsDir, "jwt-private.pem"), `${jwtPriv}\n`);
    atomicWriteSecret(path.join(secretsDir, "jwt-public.pem"), `${jwtPub}\n`);
  }

  let licPriv = readEnvOrFile("VIGIL_LICENSE_PRIVATE_KEY", "license-private.pem");
  let licPub = readEnvOrFile("VIGIL_LICENSE_PUBLIC_KEY", "license-public.pem");
  if (!licPriv || !licPub) {
    if (!autoBootstrap) throw new Error("FATAL: VIGIL_LICENSE_PRIVATE_KEY and VIGIL_LICENSE_PUBLIC_KEY are required.");
    const pair = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    licPriv = pair.privateKey.trim();
    licPub = pair.publicKey.trim();
    atomicWriteSecret(path.join(secretsDir, "license-private.pem"), `${licPriv}\n`);
    atomicWriteSecret(path.join(secretsDir, "license-public.pem"), `${licPub}\n`);
  }

  let otaPriv = readEnvOrFile("VIGIL_OTA_PRIVATE_KEY", "ota-ed25519-private.pem");
  let otaPub = readEnvOrFile("VIGIL_OTA_PUBLIC_KEY", "ota-ed25519-public.pem");
  if (!otaPriv || !otaPub) {
    if (!autoBootstrap) throw new Error("FATAL: VIGIL_OTA_PRIVATE_KEY and VIGIL_OTA_PUBLIC_KEY are required.");
    const pair = crypto.generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    otaPriv = pair.privateKey.trim();
    otaPub = pair.publicKey.trim();
    atomicWriteSecret(path.join(secretsDir, "ota-ed25519-private.pem"), `${otaPriv}\n`);
    atomicWriteSecret(path.join(secretsDir, "ota-ed25519-public.pem"), `${otaPub}\n`);
  }

  let turnSecret = readEnvOrFile("VIGIL_TURN_SECRET", "turn.secret");
  if (!turnSecret) {
    if (!autoBootstrap) throw new Error("FATAL: VIGIL_TURN_SECRET is required.");
    turnSecret = crypto.randomBytes(32).toString("hex");
    atomicWriteSecret(path.join(secretsDir, "turn.secret"), `${turnSecret}\n`);
  }

  let tlsCert = readEnvOrFile("VIGIL_TLS_CERT_PEM", "server.crt");
  let tlsKey = readEnvOrFile("VIGIL_TLS_KEY_PEM", "server.key");
  if (!tlsCert || !tlsKey) {
    if (!autoBootstrap) throw new Error("FATAL: VIGIL_TLS_CERT_PEM and VIGIL_TLS_KEY_PEM are required.");
    const certPath = path.join(secretsDir, "server.crt");
    const keyPath = path.join(secretsDir, "server.key");
    generateSelfSignedCert(certPath, keyPath, process.env.VIGIL_TLS_CN || "vigil-portal.local");
    tlsCert = fs.readFileSync(certPath, "utf8").trim();
    tlsKey = fs.readFileSync(keyPath, "utf8").trim();
  }

  return {
    masterKey,
    jwt: { privateKeyPem: jwtPriv, publicKeyPem: jwtPub, kid: crypto.createHash("sha256").update(jwtPub).digest("hex").slice(0, 16) },
    license: { privateKeyPem: licPriv, publicKeyPem: licPub },
    ota: { privateKeyPem: otaPriv, publicKeyPem: otaPub },
    turnSecret,
    tls: { cert: tlsCert, key: tlsKey },
  };
}
