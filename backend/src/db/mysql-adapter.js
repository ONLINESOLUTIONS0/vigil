import fs from "node:fs";

function toMysqlDt(val) {
  if (!val) return null;
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString().replace("T", " ").replace("Z", "");
}

function toIso(val) {
  if (!val) return null;
  const s = String(val).trim();
  if (s.includes("T") && s.endsWith("Z")) return s;
  const d = new Date(s.replace(" ", "T") + "Z");
  return Number.isNaN(d.getTime()) ? s : d.toISOString();
}

function parseJsonCol(val, fallback) {
  if (val && typeof val === "object") return val;
  if (typeof val === "string") {
    try { return JSON.parse(val); } catch {}
  }
  return fallback;
}

const SYNC_ORDER = [
  "organizations",
  "sites",
  "portal_users",
  "refresh_tokens",
  "otp_challenges",
  "partner_support_grants",
  "devices",
  "pairing_tokens",
  "device_sync_queue",
  "device_commands",
  "backups",
  "licenses",
  "offline_keys",
  "ota_releases",
  "resource_shares",
  "persons",
  "person_credentials",
  "access_doors",
  "anti_passback_zones",
  "anti_passback_states",
  "attendance_shifts",
  "event_linkage_rules",
  "vdp_calls",
  "api_clients",
  "acs_attendance_events",
  "audit_logs",
];

/**
 * Production MySQL 5.7.44 / 8.0 / MariaDB (aaPanel-compatible) Pool & Persistence Engine.
 * Enforces mandatory org_id tenant helper and write-through SQL persistence across all tables.
 */
export async function createMysqlAdapter({
  host = process.env.MYSQL_HOST || "127.0.0.1",
  port = Number(process.env.MYSQL_PORT || 3306),
  socketPath = process.env.MYSQL_SOCKET || (fs.existsSync("/tmp/mysql.sock") ? "/tmp/mysql.sock" : ""),
  user = process.env.MYSQL_USER || "",
  password = process.env.MYSQL_PASSWORD || "",
  database = process.env.MYSQL_DATABASE || "vigil",
} = {}) {
  if (!user || !database) return null;
  let mysql;
  try {
    mysql = await import("mysql2/promise");
  } catch {
    throw new Error("MYSQL_USER/MYSQL_DATABASE set, but `mysql2` package is not installed. Run `npm install mysql2`.");
  }

  const createPool = mysql.createPool || mysql.default?.createPool;
  const pool = createPool({
    ...(socketPath && host === "127.0.0.1" ? { socketPath } : { host, port }),
    user,
    password,
    database,
    charset: "utf8mb4",
    dateStrings: true,
    waitForConnections: true,
    connectionLimit: Number(process.env.MYSQL_POOL_MAX || 25),
    timezone: "Z",
    ...(process.env.MYSQL_SSL === "1" ? { ssl: { rejectUnauthorized: true } } : {}),
  });

  let syncTail = Promise.resolve();
  const pendingTables = new Set();

  async function healthCheck() {
    const [rows] = await pool.query("SELECT 1 AS ok");
    return rows?.[0]?.ok === 1;
  }

  async function withTenantTx(orgId, fn) {
    if (!orgId) throw new Error("Tenant orgId is mandatory for scoped database transactions.");
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.execute("SET @vigil_current_org_id = ?", [String(orgId)]);
      const res = await fn({ query: (sql, params = []) => conn.execute(sql, params), orgId: String(orgId) });
      await conn.commit();
      return res;
    } catch (err) {
      try { await conn.rollback(); } catch {}
      throw err;
    } finally {
      conn.release();
    }
  }

  async function loadAllTables() {
    const q = async (sql) => (await pool.query(sql))[0];
    const [
      organizations,
      sites,
      portal_users,
      refresh_tokens,
      otp_challenges,
      partner_support_grants,
      devices,
      pairing_tokens,
      device_sync_queue,
      device_commands,
      backups,
      licenses,
      offline_keys,
      ota_releases,
      resource_shares,
      persons,
      person_credentials,
      access_doors,
      anti_passback_zones,
      anti_passback_states,
      attendance_shifts,
      event_linkage_rules,
      acs_attendance_events,
      vdp_calls,
      api_clients,
      audit_logs,
    ] = await Promise.all([
      q("SELECT * FROM organizations ORDER BY created_at ASC"),
      q("SELECT * FROM sites ORDER BY created_at ASC"),
      q("SELECT * FROM portal_users ORDER BY created_at ASC"),
      q("SELECT * FROM refresh_tokens ORDER BY created_at ASC"),
      q("SELECT * FROM otp_challenges"),
      q("SELECT * FROM partner_support_grants ORDER BY created_at ASC"),
      q("SELECT * FROM devices ORDER BY created_at ASC"),
      q("SELECT * FROM pairing_tokens ORDER BY created_at ASC"),
      q("SELECT * FROM device_sync_queue ORDER BY id ASC"),
      q("SELECT * FROM device_commands ORDER BY created_at ASC"),
      q("SELECT * FROM backups ORDER BY id ASC"),
      q("SELECT * FROM licenses ORDER BY created_at ASC"),
      q("SELECT * FROM offline_keys ORDER BY created_at ASC"),
      q("SELECT * FROM ota_releases ORDER BY created_at DESC"),
      q("SELECT * FROM resource_shares ORDER BY created_at ASC"),
      q("SELECT * FROM persons ORDER BY created_at ASC"),
      q("SELECT * FROM person_credentials ORDER BY created_at ASC"),
      q("SELECT * FROM access_doors"),
      q("SELECT * FROM anti_passback_zones"),
      q("SELECT * FROM anti_passback_states"),
      q("SELECT * FROM attendance_shifts"),
      q("SELECT * FROM event_linkage_rules ORDER BY created_at ASC"),
      q("SELECT * FROM acs_attendance_events ORDER BY id DESC LIMIT 1000"),
      q("SELECT * FROM vdp_calls ORDER BY started_at DESC LIMIT 500"),
      q("SELECT * FROM api_clients ORDER BY created_at ASC"),
      q("SELECT * FROM audit_logs ORDER BY seq_id ASC"),
    ]);

    return {
      organizations: organizations.map((r) => ({ ...r, branding_json: parseJsonCol(r.branding_json, {}), created_at: toIso(r.created_at) })),
      sites: sites.map((r) => ({ ...r, created_at: toIso(r.created_at) })),
      portal_users: portal_users.map((r) => ({
        ...r,
        mfa_enabled: Boolean(r.mfa_enabled),
        must_change_password: Boolean(r.must_change_password),
        locked_until: toIso(r.locked_until),
        created_at: toIso(r.created_at),
      })),
      refresh_tokens: refresh_tokens.map((r) => ({ ...r, expires_at: toIso(r.expires_at), revoked_at: toIso(r.revoked_at), created_at: toIso(r.created_at) })),
      otp_challenges: otp_challenges.map((r) => ({ ...r, expires_at: toIso(r.expires_at) })),
      partner_support_grants: partner_support_grants.map((r) => ({ ...r, expires_at: toIso(r.expires_at), revoked_at: toIso(r.revoked_at), created_at: toIso(r.created_at) })),
      devices: devices.map((r) => ({ ...r, online: Boolean(r.online), telemetry_json: parseJsonCol(r.telemetry_json, {}), last_heartbeat_at: toIso(r.last_heartbeat_at), created_at: toIso(r.created_at) })),
      pairing_tokens: pairing_tokens.map((r) => ({ ...r, expires_at: toIso(r.expires_at), used_at: toIso(r.used_at), created_at: toIso(r.created_at) })),
      device_sync_queue: device_sync_queue.map((r) => ({ ...r, payload_json: parseJsonCol(r.payload_json, {}), next_retry_at: toIso(r.next_retry_at), created_at: toIso(r.created_at) })),
      device_commands: device_commands.map((r) => ({ ...r, payload_json: parseJsonCol(r.payload_json, {}), created_at: toIso(r.created_at) })),
      backups: backups.map((r) => ({ ...r, created_at: toIso(r.created_at) })),
      licenses: licenses.map((r) => ({ ...r, entitlements_json: parseJsonCol(r.entitlements_json, {}), expires_at: toIso(r.expires_at), created_at: toIso(r.created_at) })),
      offline_keys: offline_keys.map((r) => ({ ...r, entitlements_json: parseJsonCol(r.entitlements_json, {}), created_at: toIso(r.created_at) })),
      ota_releases: ota_releases.map((r) => ({ ...r, commit: r.commit_hash || "", created_at: toIso(r.created_at) })),
      resource_shares: resource_shares.map((r) => ({
        ...r,
        allowed_channels: parseJsonCol(r.allowed_channels, ["*"]),
        can_live: Boolean(r.can_live),
        can_playback: Boolean(r.can_playback),
        can_ptz: Boolean(r.can_ptz),
        can_talk: Boolean(r.can_talk),
        can_unlock_door: Boolean(r.can_unlock_door),
        can_manage_config: Boolean(r.can_manage_config),
        expires_at: toIso(r.expires_at),
        revoked_at: toIso(r.revoked_at),
        created_at: toIso(r.created_at),
      })),
      persons: persons.map((r) => ({ ...r, is_supervisor: Boolean(r.is_supervisor), valid_from: toIso(r.valid_from), valid_until: toIso(r.valid_until), created_at: toIso(r.created_at) })),
      person_credentials: person_credentials.map((r) => ({ ...r, created_at: toIso(r.created_at) })),
      access_doors: access_doors.map((r) => ({ ...r, first_card_enabled: Boolean(r.first_card_enabled) })),
      anti_passback_zones: anti_passback_zones.map((r) => ({ ...r, rules_json: parseJsonCol(r.rules_json, {}) })),
      anti_passback_states: anti_passback_states.map((r) => ({ ...r, updated_at: toIso(r.updated_at) })),
      attendance_shifts,
      event_linkage_rules: event_linkage_rules.map((r) => ({
        ...r,
        event_match_json: parseJsonCol(r.event_match_json, {}),
        actions_json: parseJsonCol(r.actions_json, []),
        enabled: Boolean(r.enabled),
        created_at: toIso(r.created_at),
      })),
      acs_attendance_events: acs_attendance_events.map((r) => ({ ...r, payload_json: parseJsonCol(r.payload_json, {}), occurred_at: toIso(r.occurred_at) })),
      vdp_calls: vdp_calls.map((r) => ({ ...r, started_at: toIso(r.started_at) })),
      api_clients: api_clients.map((r) => ({
        ...r,
        scopes_json: parseJsonCol(r.scopes_json, []),
        ip_allowlist: parseJsonCol(r.ip_allowlist, []),
        created_at: toIso(r.created_at),
      })),
      audit_logs: audit_logs.map((r) => ({ ...r, details_json: parseJsonCol(r.details_json, {}), created_at: toIso(r.created_at) })),
    };
  }

  async function syncSingleTable(conn, tableName, rows) {
    if (!Array.isArray(rows)) return;
    if (tableName === "otp_challenges" || tableName === "anti_passback_states") {
      await conn.execute(`DELETE FROM ${tableName}`);
    }
    for (const r of rows) {
      if (tableName === "organizations") {
        await conn.execute(
          `INSERT INTO organizations (id, parent_org_id, org_type, slug, name, branding_json, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE parent_org_id=VALUES(parent_org_id), name=VALUES(name), branding_json=VALUES(branding_json), status=VALUES(status)`,
          [r.id, r.parent_org_id ?? null, r.org_type, r.slug, r.name, JSON.stringify(r.branding_json || {}), r.status || "active", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "sites") {
        await conn.execute(
          `INSERT INTO sites (id, org_id, parent_site_id, name, timezone, address, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE name=VALUES(name), timezone=VALUES(timezone), address=VALUES(address)`,
          [r.id, r.org_id, r.parent_site_id ?? null, r.name, r.timezone || "UTC", r.address || "", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "portal_users") {
        await conn.execute(
          `INSERT INTO portal_users (id, org_id, email, full_name, password_hash, role, mfa_enabled, mfa_secret_enc, mfa_pending_secret_enc, mfa_last_step, must_change_password, failed_attempts, locked_until, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE org_id=VALUES(org_id), password_hash=VALUES(password_hash), role=VALUES(role), mfa_enabled=VALUES(mfa_enabled), mfa_secret_enc=VALUES(mfa_secret_enc), mfa_pending_secret_enc=VALUES(mfa_pending_secret_enc), mfa_last_step=VALUES(mfa_last_step), must_change_password=VALUES(must_change_password), failed_attempts=VALUES(failed_attempts), locked_until=VALUES(locked_until), status=VALUES(status)`,
          [
            r.id, r.org_id, r.email, r.full_name, r.password_hash, r.role,
            r.mfa_enabled ? 1 : 0, r.mfa_secret_enc || "", r.mfa_pending_secret_enc || "", Number(r.mfa_last_step ?? -1),
            r.must_change_password ? 1 : 0, Number(r.failed_attempts || 0), toMysqlDt(r.locked_until), r.status || "active", toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "refresh_tokens") {
        await conn.execute(
          `INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, device_label, expires_at, revoked_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE revoked_at=VALUES(revoked_at)`,
          [r.id, r.user_id, r.token_hash, r.family_id, r.device_label || "", toMysqlDt(r.expires_at), toMysqlDt(r.revoked_at), toMysqlDt(r.created_at)]
        );
      } else if (tableName === "otp_challenges") {
        await conn.execute(
          `INSERT INTO otp_challenges (id, email, user_id, otp_hash, attempts, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
          [r.id, r.email, r.user_id, r.otp_hash, Number(r.attempts || 0), toMysqlDt(r.expires_at)]
        );
      } else if (tableName === "partner_support_grants") {
        await conn.execute(
          `INSERT INTO partner_support_grants (id, customer_org_id, partner_org_id, scope, expires_at, revoked_at, approved_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE revoked_at=VALUES(revoked_at)`,
          [r.id, r.customer_org_id, r.partner_org_id, r.scope, toMysqlDt(r.expires_at), toMysqlDt(r.revoked_at), r.approved_by, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "devices") {
        await conn.execute(
          `INSERT INTO devices (id, org_id, site_id, parent_device_id, device_uid, hardware_id, device_category, protocol, firmware_version, uplink_mode, stream_enc_hash, isup_key_hash, online, lan_ip, vpn_ip, web_port, last_heartbeat_at, telemetry_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE org_id=VALUES(org_id), site_id=VALUES(site_id), uplink_mode=VALUES(uplink_mode), firmware_version=VALUES(firmware_version), stream_enc_hash=VALUES(stream_enc_hash), online=VALUES(online), lan_ip=VALUES(lan_ip), vpn_ip=VALUES(vpn_ip), web_port=VALUES(web_port), last_heartbeat_at=VALUES(last_heartbeat_at), telemetry_json=VALUES(telemetry_json), hardware_id=VALUES(hardware_id)`,
          [
            r.id, r.org_id, r.site_id ?? null, r.parent_device_id ?? null, r.device_uid, r.hardware_id || "",
            r.device_category, r.protocol, r.firmware_version || "1.0.0", r.uplink_mode || "p2p",
            r.stream_enc_hash || "", r.isup_key_hash || "", r.online ? 1 : 0, r.lan_ip || "", r.vpn_ip || "",
            Number(r.web_port || 3443), toMysqlDt(r.last_heartbeat_at), JSON.stringify(r.telemetry_json || {}), toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "pairing_tokens") {
        await conn.execute(
          `INSERT INTO pairing_tokens (id, org_id, site_id, category, pairing_code, claim_token_hash, expires_at, used_at, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE used_at=VALUES(used_at)`,
          [r.id, r.org_id, r.site_id ?? null, r.category, r.pairing_code, r.claim_token_hash, toMysqlDt(r.expires_at), toMysqlDt(r.used_at), r.created_by ?? null, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "device_sync_queue") {
        await conn.execute(
          `INSERT INTO device_sync_queue (id, org_id, device_id, operation, payload_json, attempts, next_retry_at, status, last_error, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE attempts=VALUES(attempts), status=VALUES(status), last_error=VALUES(last_error)`,
          [r.id, r.org_id, r.device_id, r.operation, JSON.stringify(r.payload_json || {}), Number(r.attempts || 0), toMysqlDt(r.next_retry_at), r.status, r.last_error || "", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "device_commands") {
        await conn.execute(
          `INSERT INTO device_commands (id, org_id, device_id, command_type, payload_json, status, result, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE status=VALUES(status), result=VALUES(result)`,
          [r.id, r.org_id, r.device_id, r.command_type, JSON.stringify(r.payload_json || {}), r.status, r.result || "", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "backups") {
        await conn.execute(
          `INSERT IGNORE INTO backups (id, org_id, device_id, payload_enc, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
          [r.id, r.org_id, r.device_id, r.payload_enc, Number(r.size_bytes || 0), toMysqlDt(r.created_at)]
        );
      } else if (tableName === "licenses") {
        await conn.execute(
          `INSERT INTO licenses (id, org_id, device_id, license_mode, plan_code, entitlements_json, hardware_id_lock, status, expires_at, issued_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE org_id=VALUES(org_id), plan_code=VALUES(plan_code), entitlements_json=VALUES(entitlements_json), hardware_id_lock=VALUES(hardware_id_lock), status=VALUES(status), expires_at=VALUES(expires_at)`,
          [r.id, r.org_id, r.device_id ?? null, r.license_mode, r.plan_code, JSON.stringify(r.entitlements_json || {}), r.hardware_id_lock || "", r.status, toMysqlDt(r.expires_at), r.issued_by ?? null, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "offline_keys") {
        await conn.execute(
          `INSERT INTO offline_keys (id, jti, org_id, device_uid, hardware_id, plan_code, entitlements_json, expires_at, status, key_preview, issued_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE status=VALUES(status)`,
          [r.id, r.jti, r.org_id, r.device_uid || "", r.hardware_id, r.plan_code, JSON.stringify(r.entitlements_json || {}), String(r.expires_at || ""), r.status, r.key_preview || "", r.issued_by ?? null, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "ota_releases") {
        await conn.execute(
          `INSERT IGNORE INTO ota_releases (id, component, version, commit_hash, sha256, download_url, signature, notes, published_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [r.id, r.component, r.version, r.commit || "", r.sha256, r.download_url, r.signature, r.notes || "", r.published_by ?? null, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "resource_shares") {
        await conn.execute(
          `INSERT INTO resource_shares (id, org_id, device_id, grantee_user_id, allowed_channels, can_live, can_playback, can_ptz, can_talk, can_unlock_door, can_manage_config, expires_at, revoked_at, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE revoked_at=VALUES(revoked_at)`,
          [
            r.id, r.org_id, r.device_id, r.grantee_user_id, JSON.stringify(r.allowed_channels || ["*"]),
            r.can_live ? 1 : 0, r.can_playback ? 1 : 0, r.can_ptz ? 1 : 0, r.can_talk ? 1 : 0, r.can_unlock_door ? 1 : 0, r.can_manage_config ? 1 : 0,
            toMysqlDt(r.expires_at), toMysqlDt(r.revoked_at), r.created_by ?? null, toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "persons") {
        await conn.execute(
          `INSERT INTO persons (id, org_id, employee_no, full_name, department, person_type, is_supervisor, valid_from, valid_until, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE full_name=VALUES(full_name), department=VALUES(department), status=VALUES(status)`,
          [r.id, r.org_id, r.employee_no, r.full_name, r.department || "", r.person_type || "employee", r.is_supervisor ? 1 : 0, toMysqlDt(r.valid_from), toMysqlDt(r.valid_until), r.status || "active", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "person_credentials") {
        await conn.execute(
          `INSERT INTO person_credentials (id, org_id, person_id, cred_type, cred_identifier, secret_payload_enc, sync_status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE sync_status=VALUES(sync_status)`,
          [r.id, r.org_id, r.person_id, r.cred_type, r.cred_identifier || "", r.secret_payload_enc, r.sync_status || "pending", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "access_doors") {
        await conn.execute(
          `INSERT INTO access_doors (id, org_id, device_id, door_index, door_name, door_mode, multi_card_count, first_card_enabled, sip_extension)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE door_name=VALUES(door_name), door_mode=VALUES(door_mode), multi_card_count=VALUES(multi_card_count)`,
          [r.id, r.org_id, r.device_id, Number(r.door_index || 1), r.door_name, r.door_mode || "normal", Number(r.multi_card_count || 1), r.first_card_enabled ? 1 : 0, r.sip_extension || ""]
        );
      } else if (tableName === "anti_passback_zones") {
        await conn.execute(
          `INSERT IGNORE INTO anti_passback_zones (id, org_id, site_id, zone_mode, rules_json, forgive_cron) VALUES (?, ?, ?, ?, ?, ?)`,
          [r.id, r.org_id, r.site_id ?? null, r.zone_mode, JSON.stringify(r.rules_json || {}), r.forgive_cron || "0 3 * * *"]
        );
      } else if (tableName === "anti_passback_states") {
        await conn.execute(
          `INSERT INTO anti_passback_states (zone_id, person_id, org_id, last_direction, route_step, last_door_id, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE last_direction=VALUES(last_direction), route_step=VALUES(route_step), last_door_id=VALUES(last_door_id), updated_at=VALUES(updated_at)`,
          [r.zone_id, r.person_id, r.org_id, r.last_direction ?? null, Number(r.route_step || 0), r.last_door_id ?? null, toMysqlDt(r.updated_at)]
        );
      } else if (tableName === "attendance_shifts") {
        await conn.execute(
          `INSERT IGNORE INTO attendance_shifts (id, org_id, shift_name, start_time, end_time, grace_late_mins, early_leave_mins, break_mins, work_days_mask)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [r.id, r.org_id, r.shift_name, r.start_time, r.end_time, Number(r.grace_late_mins || 15), Number(r.early_leave_mins || 10), Number(r.break_mins || 60), Number(r.work_days_mask || 62)]
        );
      } else if (tableName === "event_linkage_rules") {
        await conn.execute(
          `INSERT INTO event_linkage_rules (id, org_id, rule_name, source_device_id, event_match_json, actions_json, enabled, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE enabled=VALUES(enabled)`,
          [r.id, r.org_id, r.rule_name, r.source_device_id ?? null, JSON.stringify(r.event_match_json || {}), JSON.stringify(r.actions_json || []), r.enabled ? 1 : 0, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "acs_attendance_events") {
        await conn.execute(
          `INSERT IGNORE INTO acs_attendance_events (id, org_id, device_id, door_id, person_id, event_category, major_code, minor_code, verify_mode, outcome, occurred_at, payload_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [r.id, r.org_id, r.device_id, r.door_id ?? null, r.person_id ?? null, r.event_category, Number(r.major_code || 0), Number(r.minor_code || 0), r.verify_mode || "", r.outcome, toMysqlDt(r.occurred_at), JSON.stringify(r.payload_json || {})]
        );
      } else if (tableName === "vdp_calls") {
        await conn.execute(
          `INSERT INTO vdp_calls (id, org_id, device_id, door_id, caller_ext, callee_ext, status, started_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE status=VALUES(status)`,
          [r.id, r.org_id, r.device_id, r.door_id ?? null, r.caller_ext || "", r.callee_ext || "", r.status || "ring", toMysqlDt(r.started_at)]
        );
      } else if (tableName === "api_clients") {
        await conn.execute(
          `INSERT INTO api_clients (id, org_id, app_name, app_key, app_secret_enc, scopes_json, ip_allowlist, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE status=VALUES(status)`,
          [r.id, r.org_id, r.app_name, r.app_key, r.app_secret_enc, JSON.stringify(r.scopes_json || []), JSON.stringify(r.ip_allowlist || []), r.status || "active", toMysqlDt(r.created_at)]
        );
      } else if (tableName === "audit_logs") {
        await conn.execute(
          `INSERT IGNORE INTO audit_logs (seq_id, org_id, actor_user_id, actor_email, actor_ip, action, target_ref, outcome, details_json, prev_hash, entry_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [r.seq_id, r.org_id ?? null, r.actor_user_id ?? null, r.actor_email || "", r.actor_ip || "", r.action, r.target_ref || "", r.outcome, JSON.stringify(r.details_json || {}), r.prev_hash, r.entry_hash, toMysqlDt(r.created_at)]
        );
      }
    }
  }

  function scheduleSync(tableName, stateSnapshot) {
    if (tableName) pendingTables.add(tableName);
    syncTail = syncTail.then(async () => {
      if (pendingTables.size === 0) return;
      const toFlush = SYNC_ORDER.filter((t) => pendingTables.has(t));
      pendingTables.clear();
      if (toFlush.length === 0) return;
      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        for (const t of toFlush) {
          await syncSingleTable(conn, t, stateSnapshot[t]);
        }
        await conn.commit();
      } catch (err) {
        try { await conn.rollback(); } catch {}
        for (const t of toFlush) pendingTables.add(t);
        console.error("[Vigil MySQL Sync Error]", err.message);
      } finally {
        conn.release();
      }
    });
    return syncTail;
  }

  return {
    pool,
    withTenantTx,
    healthCheck,
    loadAllTables,
    scheduleSync,
    flushSync: () => syncTail,
    close: async () => { await syncTail; await pool.end(); },
  };
}
