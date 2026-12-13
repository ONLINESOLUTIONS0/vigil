import { sha256Hex } from "./crypto-vault.js";

const GENESIS_HASH = "0".repeat(64);

/**
 * Append-only SHA-256 hash-chained audit ledger.
 */
export function appendAuditEntry(store, {
  orgId = null,
  actorUserId = null,
  actorEmail = "",
  actorIp = "",
  action,
  targetRef = "",
  outcome = "success",
  details = {},
}) {
  const rows = store.state.audit_logs;
  const seqId = rows.length ? Number(rows[rows.length - 1].seq_id) + 1 : 1;
  const prevHash = rows.length ? rows[rows.length - 1].entry_hash : GENESIS_HASH;
  const createdAt = new Date().toISOString();
  const canonical = JSON.stringify({
    seq_id: seqId,
    org_id: orgId,
    actor_user_id: actorUserId,
    actor_email: actorEmail,
    actor_ip: actorIp,
    action,
    target_ref: targetRef,
    outcome,
    details,
    prev_hash: prevHash,
    created_at: createdAt,
  });
  const entryHash = sha256Hex(canonical);
  const rec = {
    seq_id: seqId,
    org_id: orgId,
    actor_user_id: actorUserId,
    actor_email: actorEmail,
    actor_ip: actorIp,
    action,
    target_ref: targetRef,
    outcome,
    details_json: details,
    prev_hash: prevHash,
    entry_hash: entryHash,
    created_at: createdAt,
  };
  rows.push(rec);
  store.markDirty("audit_logs");
  return rec;
}

export function verifyAuditChain(rows) {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (r.prev_hash !== expectedPrev) {
      return { valid: false, brokenAtSeq: r.seq_id, reason: "prev_hash mismatch" };
    }
    const canonical = JSON.stringify({
      seq_id: r.seq_id,
      org_id: r.org_id ?? null,
      actor_user_id: r.actor_user_id ?? null,
      actor_email: r.actor_email || "",
      actor_ip: r.actor_ip || "",
      action: r.action,
      target_ref: r.target_ref || "",
      outcome: r.outcome,
      details: r.details_json || {},
      prev_hash: r.prev_hash,
      created_at: r.created_at,
    });
    const computed = sha256Hex(canonical);
    if (computed !== r.entry_hash) {
      return { valid: false, brokenAtSeq: r.seq_id, reason: "entry_hash tampered" };
    }
    expectedPrev = r.entry_hash;
  }
  return { valid: true, totalEntries: rows.length, headHash: expectedPrev };
}
