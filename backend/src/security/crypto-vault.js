import crypto from "node:crypto";

/**
 * AES-256-GCM envelope vault with HKDF-SHA256 subkey separation.
 */
export function createCryptoVault(masterKeyBuffer) {
  if (!Buffer.isBuffer(masterKeyBuffer) || masterKeyBuffer.length !== 32) {
    throw new Error("CryptoVault requires a 32-byte master key.");
  }
  const vaultKey = Buffer.from(
    crypto.hkdfSync("sha256", masterKeyBuffer, Buffer.from("vigil-salt-v1"), Buffer.from("vigil-vault-v1"), 32)
  );
  const streamKey = Buffer.from(
    crypto.hkdfSync("sha256", masterKeyBuffer, Buffer.from("vigil-salt-v1"), Buffer.from("vigil-stream-v1"), 32)
  );

  function encryptSecret(plaintext) {
    const val = String(plaintext ?? "");
    if (!val) return "";
    if (val.startsWith("enc:v1:")) return val;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", vaultKey, iv);
    const ct = Buffer.concat([cipher.update(val, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `enc:v1:${iv.toString("base64url")}:${tag.toString("base64url")}:${ct.toString("base64url")}`;
  }

  function decryptSecret(encoded) {
    const val = String(encoded ?? "");
    if (!val) return "";
    if (!val.startsWith("enc:v1:")) return val;
    const parts = val.split(":");
    if (parts.length !== 5) throw new Error("Malformed encrypted vault value");
    const iv = Buffer.from(parts[2], "base64url");
    const tag = Buffer.from(parts[3], "base64url");
    const ct = Buffer.from(parts[4], "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", vaultKey, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  }

  function signStreamTicketPayload(payloadStr) {
    return crypto.createHmac("sha256", streamKey).update(payloadStr).digest("base64url");
  }

  return {
    encryptSecret,
    decryptSecret,
    signStreamTicketPayload,
    streamKey,
  };
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function timingSafeEqualStr(a, b) {
  const ab = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export function hmacSha256Base64(secret, message) {
  return crypto.createHmac("sha256", secret).update(message).digest("base64");
}
