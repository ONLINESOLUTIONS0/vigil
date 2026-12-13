import crypto from "node:crypto";

const COMMON_WEAK = new Set([
  "admin1234567",
  "password1234",
  "vigil1234567",
  "qwerty123456",
  "123456789012",
]);

/**
 * Validate strong password rules (>=12 chars, upper, lower, digit, symbol).
 */
export function validatePasswordStrength(password) {
  const pw = String(password || "");
  if (pw.length < 12) return { ok: false, error: "Password must be at least 12 characters long." };
  if (pw.length > 128) return { ok: false, error: "Password cannot exceed 128 characters." };
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw) || !/[^A-Za-z0-9]/.test(pw)) {
    return { ok: false, error: "Password must contain uppercase, lowercase, digit, and special character." };
  }
  if (COMMON_WEAK.has(pw.toLowerCase())) {
    return { ok: false, error: "Password is too common." };
  }
  return { ok: true };
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return `scrypt$16384$8$1$${salt}$${derived}`;
}

export function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];
  if (!salt || !expectedHex || !Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p)) return false;
  const actual = crypto.scryptSync(String(password || ""), salt, 64, { N, r, p });
  const expected = Buffer.from(expectedHex, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}
