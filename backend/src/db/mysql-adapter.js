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
  "license_plans",
  "channel_slabs",
  "customer_registrations",
  "billing_orders",
  "ota_releases",
  "resource_shares",
  "share_invites",
  "site_handovers",
  "unbind_requests",
  "partner_credit_wallets",
  "partner_credit_ledger",
  "hardware_migrations",
  "persons",
  "person_credentials",
  "access_doors",
  "anti_passback_zones",
  "anti_passback_states",
  "attendance_shifts",
  "event_linkage_rules",
  "vdp_calls",
  "api_clients",
  "push_tokens",
  "acs_attendance_events",
  "audit_logs",
  "billing_settings",
  "company_profile",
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

  // Wait gracefully for MySQL/MariaDB on cold VPS boot (prevents systemd boot-race exit status=1)
  const maxBootAttempts = Math.max(1, Math.min(30, Number(process.env.MYSQL_CONNECT_RETRIES || 10)));
  for (let attempt = 1; attempt <= maxBootAttempts; attempt++) {
    try {
      await healthCheck();
      break;
    } catch (err) {
      if (attempt === maxBootAttempts) throw err;
      console.warn(`[Vigil MySQL] Waiting for database (${attempt}/${maxBootAttempts}): ${err.message}`);
      await new Promise((r) => setTimeout(r, 2000));
    }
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

  async function safeAddCol(table, colDef) {
    try {
      await pool.query(`ALTER TABLE ${table} ADD COLUMN ${colDef}`);
    } catch (err) {
      if (err?.code !== "ER_DUP_FIELDNAME" && !String(err?.message || "").includes("Duplicate column")) {
        throw err;
      }
    }
  }

  async function ensureBillingTables() {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS license_plans (
        id CHAR(36) PRIMARY KEY,
        org_id CHAR(36) NOT NULL,
        plan_code VARCHAR(32) NOT NULL UNIQUE,
        name VARCHAR(120) NOT NULL,
        description TEXT NULL,
        duration_days INT NOT NULL DEFAULT 365,
        is_lifetime TINYINT(1) NOT NULL DEFAULT 0,
        vms_channels INT NOT NULL DEFAULT 32,
        acs_doors INT NOT NULL DEFAULT 4,
        vdp_stations INT NOT NULL DEFAULT 2,
        attendance_terminals INT NOT NULL DEFAULT 2,
        currency VARCHAR(8) NOT NULL DEFAULT 'INR',
        price_minor INT NOT NULL DEFAULT 0,
        pricing_model VARCHAR(24) NOT NULL DEFAULT 'fixed',
        include_base_fee TINYINT(1) NOT NULL DEFAULT 1,
        rate_multiplier_pct INT NOT NULL DEFAULT 100,
        features_json JSON NOT NULL,
        badge VARCHAR(48) NOT NULL DEFAULT '',
        sort_order INT NOT NULL DEFAULT 10,
        active TINYINT(1) NOT NULL DEFAULT 1,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_plan_active (active, sort_order)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await safeAddCol("license_plans", "pricing_model VARCHAR(24) NOT NULL DEFAULT 'fixed'");
    await safeAddCol("license_plans", "include_base_fee TINYINT(1) NOT NULL DEFAULT 1");
    await safeAddCol("license_plans", "rate_multiplier_pct INT NOT NULL DEFAULT 100");

    await pool.query(`
      CREATE TABLE IF NOT EXISTS channel_slabs (
        id CHAR(36) PRIMARY KEY,
        org_id CHAR(36) NOT NULL,
        label VARCHAR(120) NOT NULL,
        min_channels INT NOT NULL DEFAULT 1,
        max_channels INT NOT NULL DEFAULT 8,
        per_channel_minor INT NOT NULL DEFAULT 0,
        flat_slab_minor INT NOT NULL DEFAULT 0,
        currency VARCHAR(8) NOT NULL DEFAULT 'INR',
        sort_order INT NOT NULL DEFAULT 10,
        active TINYINT(1) NOT NULL DEFAULT 1,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_slab_range (active, min_channels, max_channels)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS customer_registrations (
        id CHAR(36) PRIMARY KEY,
        org_id CHAR(36) NOT NULL,
        device_id CHAR(36) NULL,
        device_uid VARCHAR(64) NOT NULL DEFAULT '',
        hardware_id VARCHAR(128) NOT NULL DEFAULT '',
        full_name VARCHAR(160) NOT NULL,
        company_name VARCHAR(160) NOT NULL DEFAULT '',
        email VARCHAR(190) NOT NULL,
        phone VARCHAR(32) NOT NULL DEFAULT '',
        city VARCHAR(120) NOT NULL DEFAULT '',
        site_address VARCHAR(300) NOT NULL DEFAULT '',
        tax_id VARCHAR(64) NOT NULL DEFAULT '',
        system_type VARCHAR(48) NOT NULL DEFAULT 'ivms',
        camera_count INT NOT NULL DEFAULT 8,
        plan_id CHAR(36) NULL,
        plan_code VARCHAR(32) NOT NULL DEFAULT '',
        plan_name VARCHAR(120) NOT NULL DEFAULT '',
        quoted_amount_minor INT NOT NULL DEFAULT 0,
        currency VARCHAR(8) NOT NULL DEFAULT 'INR',
        status VARCHAR(24) NOT NULL DEFAULT 'registered',
        order_id CHAR(36) NULL,
        notes TEXT NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_custreg_dev (device_uid, email)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS billing_orders (
        id CHAR(36) PRIMARY KEY,
        order_number VARCHAR(48) NOT NULL UNIQUE,
        org_id CHAR(36) NOT NULL,
        device_id CHAR(36) NULL,
        device_uid VARCHAR(64) NOT NULL,
        hardware_id VARCHAR(128) NOT NULL DEFAULT '',
        registration_id CHAR(36) NULL,
        plan_id CHAR(36) NULL,
        plan_code VARCHAR(32) NOT NULL,
        plan_name VARCHAR(120) NOT NULL,
        duration_days INT NOT NULL DEFAULT 365,
        is_lifetime TINYINT(1) NOT NULL DEFAULT 0,
        channel_count INT NOT NULL DEFAULT 32,
        base_installation_minor INT NOT NULL DEFAULT 0,
        channel_charge_minor INT NOT NULL DEFAULT 0,
        subtotal_minor INT NOT NULL DEFAULT 0,
        tax_rate_pct DECIMAL(5,2) NOT NULL DEFAULT 0,
        tax_label VARCHAR(32) NOT NULL DEFAULT 'GST',
        tax_minor INT NOT NULL DEFAULT 0,
        slab_breakdown_json JSON NULL,
        entitlements_json JSON NOT NULL,
        currency VARCHAR(8) NOT NULL DEFAULT 'INR',
        amount_minor INT NOT NULL DEFAULT 0,
        gateway VARCHAR(24) NOT NULL DEFAULT 'razorpay',
        gateway_order_id VARCHAR(128) NOT NULL DEFAULT '',
        gateway_payment_id VARCHAR(128) NOT NULL DEFAULT '',
        gateway_session_id VARCHAR(128) NOT NULL DEFAULT '',
        customer_name VARCHAR(160) NOT NULL DEFAULT '',
        customer_email VARCHAR(190) NOT NULL DEFAULT '',
        customer_phone VARCHAR(32) NOT NULL DEFAULT '',
        company_name VARCHAR(160) NOT NULL DEFAULT '',
        tax_id VARCHAR(64) NOT NULL DEFAULT '',
        status VARCHAR(24) NOT NULL DEFAULT 'created',
        license_expires_at VARCHAR(32) NOT NULL DEFAULT '',
        paid_at DATETIME(3) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_order_dev (device_uid, status),
        INDEX idx_order_gw (gateway_order_id, gateway_session_id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await safeAddCol("billing_orders", "registration_id CHAR(36) NULL");
    await safeAddCol("billing_orders", "channel_count INT NOT NULL DEFAULT 32");
    await safeAddCol("billing_orders", "base_installation_minor INT NOT NULL DEFAULT 0");
    await safeAddCol("billing_orders", "channel_charge_minor INT NOT NULL DEFAULT 0");
    await safeAddCol("billing_orders", "subtotal_minor INT NOT NULL DEFAULT 0");
    await safeAddCol("billing_orders", "tax_rate_pct DECIMAL(5,2) NOT NULL DEFAULT 0");
    await safeAddCol("billing_orders", "tax_label VARCHAR(32) NOT NULL DEFAULT 'GST'");
    await safeAddCol("billing_orders", "tax_minor INT NOT NULL DEFAULT 0");
    await safeAddCol("ota_releases", "channel VARCHAR(32) NOT NULL DEFAULT 'all'");
    await safeAddCol("ota_releases", "branch VARCHAR(64) NOT NULL DEFAULT 'main'");
    await safeAddCol("ota_releases", "file_name VARCHAR(255) NOT NULL DEFAULT ''");
    await safeAddCol("ota_releases", "bundle_signature TEXT NULL");
    await safeAddCol("ota_releases", "target_device_uids JSON NULL");
    await safeAddCol("billing_orders", "slab_breakdown_json JSON NULL");
    await safeAddCol("licenses", "deployment_mode VARCHAR(32) NOT NULL DEFAULT 'commercial_vms'");
    await safeAddCol("licenses", "hardware_binding VARCHAR(32) NOT NULL DEFAULT 'portable'");
    await safeAddCol("licenses", "trial_override TINYINT(1) NOT NULL DEFAULT 0");
    await safeAddCol("licenses", "offline_grace_hours INT NULL");
    await safeAddCol("licenses", "sup_expires_at DATETIME(3) NULL");
    await safeAddCol("licenses", "deactivated_at DATETIME(3) NULL");
    await safeAddCol("licenses", "last_reminder_bucket VARCHAR(16) NOT NULL DEFAULT ''");
    await safeAddCol("licenses", "last_reminder_exp VARCHAR(40) NOT NULL DEFAULT ''");
    await safeAddCol("licenses", "last_reminder_sent_at DATETIME(3) NULL");
    await safeAddCol("licenses", "updated_by CHAR(36) NULL");
    await safeAddCol("licenses", "updated_at DATETIME(3) NULL");
    await safeAddCol("offline_keys", "deployment_mode VARCHAR(32) NOT NULL DEFAULT 'commercial_vms'");
    await safeAddCol("offline_keys", "hardware_binding VARCHAR(32) NOT NULL DEFAULT 'hardware_locked'");
    await safeAddCol("offline_keys", "revoked_at DATETIME(3) NULL");
    await safeAddCol("offline_keys", "revoke_reason VARCHAR(240) NOT NULL DEFAULT ''");
    await safeAddCol("offline_keys", "updated_at DATETIME(3) NULL");
    await safeAddCol("resource_shares", "can_export TINYINT(1) NOT NULL DEFAULT 0");
    await safeAddCol("resource_shares", "can_receive_alerts TINYINT(1) NOT NULL DEFAULT 0");
    await safeAddCol("resource_shares", "schedule_json JSON NULL");
    await safeAddCol("resource_shares", "paused_at DATETIME(3) NULL");
    await safeAddCol("resource_shares", "updated_at DATETIME(3) NULL");
    await safeAddCol("portal_users", "phone VARCHAR(32) NOT NULL DEFAULT ''");
    await safeAddCol("portal_users", "telegram_chat_id VARCHAR(64) NOT NULL DEFAULT ''");
    try {
      await pool.query(
        "ALTER TABLE partner_support_grants MODIFY COLUMN scope ENUM('health_only','config_read','config_write','firmware_ota','audit_read','live_debug') NOT NULL"
      );
    } catch {}
    await pool.query(`
      CREATE TABLE IF NOT EXISTS share_invites (
        id CHAR(36) PRIMARY KEY,
        org_id CHAR(36) NOT NULL,
        device_id CHAR(36) NOT NULL,
        inviter_user_id CHAR(36) NOT NULL,
        recipient_email VARCHAR(190) NOT NULL DEFAULT '',
        recipient_phone VARCHAR(32) NOT NULL DEFAULT '',
        delivery_channel ENUM('email', 'qr', 'direct') NOT NULL DEFAULT 'email',
        invite_token_hash CHAR(64) NOT NULL,
        permissions_json JSON NOT NULL,
        valid_hours INT NOT NULL DEFAULT 24,
        status ENUM('pending', 'accepted', 'declined', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
        accepted_by_user_id CHAR(36) NULL,
        expires_at DATETIME(3) NOT NULL,
        responded_at DATETIME(3) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_share_inv_email (recipient_email, status),
        INDEX idx_share_inv_org (org_id, status),
        CONSTRAINT fk_sinv_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS site_handovers (
        id CHAR(36) PRIMARY KEY,
        partner_org_id CHAR(36) NOT NULL,
        site_id CHAR(36) NULL,
        device_ids_json JSON NOT NULL,
        customer_email VARCHAR(190) NOT NULL,
        customer_phone VARCHAR(32) NOT NULL DEFAULT '',
        requested_grant_scope VARCHAR(32) NOT NULL DEFAULT '',
        requested_grant_hours INT NOT NULL DEFAULT 0,
        handover_token_hash CHAR(64) NOT NULL,
        status ENUM('pending', 'accepted', 'declined', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
        accepted_by_user_id CHAR(36) NULL,
        expires_at DATETIME(3) NOT NULL,
        responded_at DATETIME(3) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_handover_cust (customer_email, status)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS unbind_requests (
        id CHAR(36) PRIMARY KEY,
        org_id CHAR(36) NOT NULL,
        device_id CHAR(36) NOT NULL,
        device_uid VARCHAR(64) NOT NULL,
        requester_user_id CHAR(36) NOT NULL,
        requester_email VARCHAR(190) NOT NULL,
        reason VARCHAR(300) NOT NULL DEFAULT '',
        status ENUM('pending', 'approved', 'rejected', 'expired') NOT NULL DEFAULT 'pending',
        resolved_by CHAR(36) NULL,
        resolved_at DATETIME(3) NULL,
        expires_at DATETIME(3) NOT NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_unbind_org (org_id, status)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS partner_credit_wallets (
        id CHAR(36) PRIMARY KEY,
        partner_org_id CHAR(36) NOT NULL UNIQUE,
        channel_credits INT NOT NULL DEFAULT 0,
        door_credits INT NOT NULL DEFAULT 0,
        ai_credits INT NOT NULL DEFAULT 0,
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS partner_credit_ledger (
        id CHAR(36) PRIMARY KEY,
        partner_org_id CHAR(36) NOT NULL,
        entry_type ENUM('topup', 'debit', 'refund') NOT NULL,
        channel_delta INT NOT NULL DEFAULT 0,
        door_delta INT NOT NULL DEFAULT 0,
        ai_delta INT NOT NULL DEFAULT 0,
        device_uid VARCHAR(64) NOT NULL DEFAULT '',
        note VARCHAR(300) NOT NULL DEFAULT '',
        actor_user_id CHAR(36) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_pcred_org (partner_org_id, created_at)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS hardware_migrations (
        id CHAR(36) PRIMARY KEY,
        org_id CHAR(36) NOT NULL,
        device_id CHAR(36) NOT NULL,
        device_uid VARCHAR(64) NOT NULL,
        license_id CHAR(36) NULL,
        old_hardware_id VARCHAR(128) NOT NULL DEFAULT '',
        new_hardware_id VARCHAR(128) NOT NULL,
        mode ENUM('online', 'dead_server') NOT NULL DEFAULT 'online',
        status ENUM('completed', 'pending', 'rejected') NOT NULL DEFAULT 'completed',
        reason VARCHAR(300) NOT NULL DEFAULT '',
        requested_by CHAR(36) NULL,
        approved_by CHAR(36) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        resolved_at DATETIME(3) NULL,
        INDEX idx_hwmig_org (org_id, status)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS push_tokens (
        id CHAR(36) PRIMARY KEY,
        user_id CHAR(36) NOT NULL,
        org_id CHAR(36) NOT NULL,
        platform ENUM('android', 'ios', 'web') NOT NULL DEFAULT 'android',
        token VARCHAR(512) NOT NULL UNIQUE,
        device_label VARCHAR(80) NOT NULL DEFAULT '',
        prefs_json JSON NOT NULL,
        last_seen_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        revoked_at DATETIME(3) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_push_user (user_id, revoked_at)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS portal_kv_settings (
        setting_key VARCHAR(64) PRIMARY KEY,
        value_json JSON NOT NULL,
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
  }

  async function loadAllTables() {
    await ensureBillingTables();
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
      license_plans,
      channel_slabs,
      customer_registrations,
      billing_orders,
      ota_releases,
      resource_shares,
      share_invites,
      site_handovers,
      unbind_requests,
      partner_credit_wallets,
      partner_credit_ledger,
      hardware_migrations,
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
      push_tokens,
      audit_logs,
      portal_kv_settings,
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
      q("SELECT * FROM license_plans ORDER BY sort_order ASC, created_at ASC"),
      q("SELECT * FROM channel_slabs ORDER BY sort_order ASC, min_channels ASC"),
      q("SELECT * FROM customer_registrations ORDER BY created_at DESC LIMIT 1000"),
      q("SELECT * FROM billing_orders ORDER BY created_at DESC LIMIT 1000"),
      q("SELECT * FROM ota_releases ORDER BY created_at DESC"),
      q("SELECT * FROM resource_shares ORDER BY created_at ASC"),
      q("SELECT * FROM share_invites ORDER BY created_at DESC"),
      q("SELECT * FROM site_handovers ORDER BY created_at DESC"),
      q("SELECT * FROM unbind_requests ORDER BY created_at DESC"),
      q("SELECT * FROM partner_credit_wallets"),
      q("SELECT * FROM partner_credit_ledger ORDER BY created_at DESC LIMIT 1000"),
      q("SELECT * FROM hardware_migrations ORDER BY created_at DESC"),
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
      q("SELECT * FROM push_tokens"),
      q("SELECT * FROM audit_logs ORDER BY seq_id ASC"),
      q("SELECT * FROM portal_kv_settings"),
    ]);
    const kvMap = new Map(portal_kv_settings.map((r) => [r.setting_key, parseJsonCol(r.value_json, {})]));

    return {
      organizations: organizations.map((r) => ({ ...r, branding_json: parseJsonCol(r.branding_json, {}), created_at: toIso(r.created_at) })),
      sites: sites.map((r) => ({ ...r, created_at: toIso(r.created_at) })),
      portal_users: portal_users.map((r) => ({
        ...r,
        phone: r.phone || "",
        telegram_chat_id: r.telegram_chat_id || "",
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
      licenses: licenses.map((r) => ({
        ...r,
        deployment_mode: r.deployment_mode || "commercial_vms",
        hardware_binding: r.hardware_binding || "portable",
        trial_override: Boolean(r.trial_override),
        entitlements_json: parseJsonCol(r.entitlements_json, {}),
        expires_at: toIso(r.expires_at),
        sup_expires_at: toIso(r.sup_expires_at),
        deactivated_at: toIso(r.deactivated_at),
        last_reminder_sent_at: toIso(r.last_reminder_sent_at),
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      offline_keys: offline_keys.map((r) => ({
        ...r,
        deployment_mode: r.deployment_mode || "commercial_vms",
        hardware_binding: r.hardware_binding || "hardware_locked",
        entitlements_json: parseJsonCol(r.entitlements_json, {}),
        revoked_at: toIso(r.revoked_at),
        revoke_reason: r.revoke_reason || "",
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      license_plans: license_plans.map((r) => ({
        ...r,
        is_lifetime: Boolean(r.is_lifetime),
        include_base_fee: r.include_base_fee !== 0,
        active: Boolean(r.active),
        features_json: parseJsonCol(r.features_json, []),
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      channel_slabs: channel_slabs.map((r) => ({
        ...r,
        active: Boolean(r.active),
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      customer_registrations: customer_registrations.map((r) => ({
        ...r,
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      billing_orders: billing_orders.map((r) => ({
        ...r,
        is_lifetime: Boolean(r.is_lifetime),
        slab_breakdown_json: parseJsonCol(r.slab_breakdown_json, []),
        entitlements_json: parseJsonCol(r.entitlements_json, {}),
        paid_at: toIso(r.paid_at),
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      ota_releases: ota_releases.map((r) => ({
        ...r,
        commit: r.commit_hash || "",
        channel: r.channel || "all",
        branch: r.branch || "main",
        file_name: r.file_name || "",
        bundle_signature: r.bundle_signature || "",
        target_device_uids: parseJsonCol(r.target_device_uids, []),
        created_at: toIso(r.created_at),
      })),
      resource_shares: resource_shares.map((r) => ({
        ...r,
        allowed_channels: parseJsonCol(r.allowed_channels, ["*"]),
        can_live: Boolean(r.can_live),
        can_playback: Boolean(r.can_playback),
        can_ptz: Boolean(r.can_ptz),
        can_talk: Boolean(r.can_talk),
        can_export: Boolean(r.can_export),
        can_unlock_door: Boolean(r.can_unlock_door),
        can_receive_alerts: Boolean(r.can_receive_alerts),
        can_manage_config: Boolean(r.can_manage_config),
        schedule_json: parseJsonCol(r.schedule_json, null),
        expires_at: toIso(r.expires_at),
        paused_at: toIso(r.paused_at),
        revoked_at: toIso(r.revoked_at),
        created_at: toIso(r.created_at),
        updated_at: toIso(r.updated_at),
      })),
      share_invites: share_invites.map((r) => ({
        ...r,
        permissions_json: parseJsonCol(r.permissions_json, {}),
        expires_at: toIso(r.expires_at),
        responded_at: toIso(r.responded_at),
        created_at: toIso(r.created_at),
      })),
      site_handovers: site_handovers.map((r) => ({
        ...r,
        device_ids_json: parseJsonCol(r.device_ids_json, []),
        expires_at: toIso(r.expires_at),
        responded_at: toIso(r.responded_at),
        created_at: toIso(r.created_at),
      })),
      unbind_requests: unbind_requests.map((r) => ({
        ...r,
        expires_at: toIso(r.expires_at),
        resolved_at: toIso(r.resolved_at),
        created_at: toIso(r.created_at),
      })),
      partner_credit_wallets: partner_credit_wallets.map((r) => ({ ...r, updated_at: toIso(r.updated_at) })),
      partner_credit_ledger: partner_credit_ledger.map((r) => ({ ...r, created_at: toIso(r.created_at) })),
      hardware_migrations: hardware_migrations.map((r) => ({ ...r, created_at: toIso(r.created_at), resolved_at: toIso(r.resolved_at) })),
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
      push_tokens: push_tokens.map((r) => ({
        ...r,
        prefs_json: parseJsonCol(r.prefs_json, {}),
        last_seen_at: toIso(r.last_seen_at),
        revoked_at: toIso(r.revoked_at),
        created_at: toIso(r.created_at),
      })),
      audit_logs: audit_logs.map((r) => ({ ...r, details_json: parseJsonCol(r.details_json, {}), created_at: toIso(r.created_at) })),
      ...(kvMap.has("billing_settings") ? { billing_settings: kvMap.get("billing_settings") } : {}),
      ...(kvMap.has("company_profile") ? { company_profile: kvMap.get("company_profile") } : {}),
    };
  }

  async function syncSingleTable(conn, tableName, rows) {
    if (tableName === "billing_settings" || tableName === "company_profile") {
      if (rows && typeof rows === "object") {
        await conn.execute(
          `INSERT INTO portal_kv_settings (setting_key, value_json, updated_at)
           VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value_json=VALUES(value_json), updated_at=VALUES(updated_at)`,
          [tableName, JSON.stringify(rows), toMysqlDt(new Date().toISOString())]
        );
      }
      return;
    }
    if (!Array.isArray(rows)) return;
    if (tableName === "otp_challenges" || tableName === "anti_passback_states") {
      await conn.execute(`DELETE FROM ${tableName}`);
    }
    if (tableName === "license_plans" || tableName === "channel_slabs") {
      if (rows.length === 0) {
        await conn.execute(`DELETE FROM ${tableName}`);
      } else {
        const placeholders = rows.map(() => "?").join(",");
        await conn.execute(`DELETE FROM ${tableName} WHERE id NOT IN (${placeholders})`, rows.map((r) => r.id));
      }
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
          `INSERT INTO portal_users (id, org_id, email, full_name, phone, telegram_chat_id, password_hash, role, mfa_enabled, mfa_secret_enc, mfa_pending_secret_enc, mfa_last_step, must_change_password, failed_attempts, locked_until, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE org_id=VALUES(org_id), phone=VALUES(phone), telegram_chat_id=VALUES(telegram_chat_id), password_hash=VALUES(password_hash), role=VALUES(role), mfa_enabled=VALUES(mfa_enabled), mfa_secret_enc=VALUES(mfa_secret_enc), mfa_pending_secret_enc=VALUES(mfa_pending_secret_enc), mfa_last_step=VALUES(mfa_last_step), must_change_password=VALUES(must_change_password), failed_attempts=VALUES(failed_attempts), locked_until=VALUES(locked_until), status=VALUES(status)`,
          [
            r.id, r.org_id, r.email, r.full_name, r.phone || "", r.telegram_chat_id || "", r.password_hash, r.role,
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
          `INSERT INTO licenses (id, org_id, device_id, license_mode, plan_code, deployment_mode, hardware_binding, entitlements_json, hardware_id_lock, status, trial_override, offline_grace_hours, sup_expires_at, deactivated_at, last_reminder_bucket, last_reminder_exp, last_reminder_sent_at, expires_at, issued_by, updated_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE org_id=VALUES(org_id), plan_code=VALUES(plan_code), deployment_mode=VALUES(deployment_mode), hardware_binding=VALUES(hardware_binding), entitlements_json=VALUES(entitlements_json), hardware_id_lock=VALUES(hardware_id_lock), status=VALUES(status), trial_override=VALUES(trial_override), offline_grace_hours=VALUES(offline_grace_hours), sup_expires_at=VALUES(sup_expires_at), deactivated_at=VALUES(deactivated_at), last_reminder_bucket=VALUES(last_reminder_bucket), last_reminder_exp=VALUES(last_reminder_exp), last_reminder_sent_at=VALUES(last_reminder_sent_at), expires_at=VALUES(expires_at), updated_by=VALUES(updated_by), updated_at=VALUES(updated_at)`,
          [
            r.id, r.org_id, r.device_id ?? null, r.license_mode, r.plan_code,
            r.deployment_mode || r.entitlements_json?.deployment_mode || "commercial_vms",
            r.hardware_binding || r.entitlements_json?.hardware_binding || "portable",
            JSON.stringify(r.entitlements_json || {}), r.hardware_id_lock || "", r.status,
            r.trial_override ? 1 : 0, r.offline_grace_hours ?? null,
            toMysqlDt(r.sup_expires_at), toMysqlDt(r.deactivated_at),
            r.last_reminder_bucket || "", r.last_reminder_exp || "", toMysqlDt(r.last_reminder_sent_at),
            toMysqlDt(r.expires_at), r.issued_by ?? null, r.updated_by ?? null,
            toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "offline_keys") {
        await conn.execute(
          `INSERT INTO offline_keys (id, jti, org_id, device_uid, hardware_id, plan_code, deployment_mode, hardware_binding, entitlements_json, expires_at, status, revoked_at, revoke_reason, key_preview, issued_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE status=VALUES(status), deployment_mode=VALUES(deployment_mode), hardware_binding=VALUES(hardware_binding), revoked_at=VALUES(revoked_at), revoke_reason=VALUES(revoke_reason), updated_at=VALUES(updated_at)`,
          [
            r.id, r.jti, r.org_id, r.device_uid || "", r.hardware_id, r.plan_code,
            r.deployment_mode || r.entitlements_json?.deployment_mode || "commercial_vms",
            r.hardware_binding || r.entitlements_json?.hardware_binding || "hardware_locked",
            JSON.stringify(r.entitlements_json || {}), String(r.expires_at || ""), r.status,
            toMysqlDt(r.revoked_at), r.revoke_reason || "", r.key_preview || "",
            r.issued_by ?? null, toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "license_plans") {
        await conn.execute(
          `INSERT INTO license_plans (id, org_id, plan_code, name, description, duration_days, is_lifetime, vms_channels, acs_doors, vdp_stations, attendance_terminals, currency, price_minor, pricing_model, include_base_fee, rate_multiplier_pct, features_json, badge, sort_order, active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE plan_code=VALUES(plan_code), name=VALUES(name), description=VALUES(description), duration_days=VALUES(duration_days), is_lifetime=VALUES(is_lifetime), vms_channels=VALUES(vms_channels), acs_doors=VALUES(acs_doors), vdp_stations=VALUES(vdp_stations), attendance_terminals=VALUES(attendance_terminals), currency=VALUES(currency), price_minor=VALUES(price_minor), pricing_model=VALUES(pricing_model), include_base_fee=VALUES(include_base_fee), rate_multiplier_pct=VALUES(rate_multiplier_pct), features_json=VALUES(features_json), badge=VALUES(badge), sort_order=VALUES(sort_order), active=VALUES(active), updated_at=VALUES(updated_at)`,
          [
            r.id, r.org_id, r.plan_code, r.name, r.description || "", Number(r.duration_days || 0), r.is_lifetime ? 1 : 0,
            Number(r.vms_channels || 32), Number(r.acs_doors || 4), Number(r.vdp_stations || 2), Number(r.attendance_terminals || 2),
            r.currency || "INR", Number(r.price_minor || 0), r.pricing_model || "fixed", r.include_base_fee !== false ? 1 : 0,
            Number(r.rate_multiplier_pct ?? 100), JSON.stringify(r.features_json || []), r.badge || "",
            Number(r.sort_order || 10), r.active !== false ? 1 : 0, toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "channel_slabs") {
        await conn.execute(
          `INSERT INTO channel_slabs (id, org_id, label, min_channels, max_channels, per_channel_minor, flat_slab_minor, currency, sort_order, active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE label=VALUES(label), min_channels=VALUES(min_channels), max_channels=VALUES(max_channels), per_channel_minor=VALUES(per_channel_minor), flat_slab_minor=VALUES(flat_slab_minor), currency=VALUES(currency), sort_order=VALUES(sort_order), active=VALUES(active), updated_at=VALUES(updated_at)`,
          [
            r.id, r.org_id, r.label, Number(r.min_channels || 1), Number(r.max_channels || 8),
            Number(r.per_channel_minor || 0), Number(r.flat_slab_minor || 0), r.currency || "INR",
            Number(r.sort_order || 10), r.active !== false ? 1 : 0, toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "customer_registrations") {
        await conn.execute(
          `INSERT INTO customer_registrations (id, org_id, device_id, device_uid, hardware_id, full_name, company_name, email, phone, city, site_address, tax_id, system_type, camera_count, plan_id, plan_code, plan_name, quoted_amount_minor, currency, status, order_id, notes, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE device_id=VALUES(device_id), full_name=VALUES(full_name), company_name=VALUES(company_name), phone=VALUES(phone), city=VALUES(city), site_address=VALUES(site_address), camera_count=VALUES(camera_count), plan_id=VALUES(plan_id), plan_code=VALUES(plan_code), plan_name=VALUES(plan_name), quoted_amount_minor=VALUES(quoted_amount_minor), status=VALUES(status), order_id=VALUES(order_id), updated_at=VALUES(updated_at)`,
          [
            r.id, r.org_id, r.device_id ?? null, r.device_uid || "", r.hardware_id || "", r.full_name,
            r.company_name || "", r.email, r.phone || "", r.city || "", r.site_address || "", r.tax_id || "",
            r.system_type || "ivms", Number(r.camera_count || 8), r.plan_id ?? null, r.plan_code || "",
            r.plan_name || "", Number(r.quoted_amount_minor || 0), r.currency || "INR", r.status || "registered",
            r.order_id ?? null, r.notes || "", toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "billing_orders") {
        await conn.execute(
          `INSERT INTO billing_orders (id, order_number, org_id, device_id, device_uid, hardware_id, registration_id, plan_id, plan_code, plan_name, duration_days, is_lifetime, channel_count, base_installation_minor, channel_charge_minor, subtotal_minor, tax_rate_pct, tax_label, tax_minor, slab_breakdown_json, entitlements_json, currency, amount_minor, gateway, gateway_order_id, gateway_payment_id, gateway_session_id, customer_name, customer_email, customer_phone, company_name, tax_id, status, license_expires_at, paid_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE device_id=VALUES(device_id), registration_id=VALUES(registration_id), gateway_order_id=VALUES(gateway_order_id), gateway_payment_id=VALUES(gateway_payment_id), gateway_session_id=VALUES(gateway_session_id), status=VALUES(status), license_expires_at=VALUES(license_expires_at), paid_at=VALUES(paid_at), updated_at=VALUES(updated_at)`,
          [
            r.id, r.order_number, r.org_id, r.device_id ?? null, r.device_uid, r.hardware_id || "", r.registration_id ?? null,
            r.plan_id ?? null, r.plan_code, r.plan_name, Number(r.duration_days || 0), r.is_lifetime ? 1 : 0,
            Number(r.channel_count || 32), Number(r.base_installation_minor || 0), Number(r.channel_charge_minor || 0),
            Number(r.subtotal_minor || 0), Number(r.tax_rate_pct || 0), r.tax_label || "GST", Number(r.tax_minor || 0),
            JSON.stringify(r.slab_breakdown_json || []), JSON.stringify(r.entitlements_json || {}),
            r.currency || "INR", Number(r.amount_minor || 0), r.gateway || "razorpay", r.gateway_order_id || "",
            r.gateway_payment_id || "", r.gateway_session_id || "", r.customer_name || "", r.customer_email || "",
            r.customer_phone || "", r.company_name || "", r.tax_id || "", r.status || "created", r.license_expires_at || "",
            toMysqlDt(r.paid_at), toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "ota_releases") {
        await conn.execute(
          `INSERT INTO ota_releases (id, component, channel, version, commit_hash, branch, sha256, file_name, download_url, signature, bundle_signature, target_device_uids, notes, published_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE target_device_uids=VALUES(target_device_uids), notes=VALUES(notes)`,
          [
            r.id, r.component, r.channel || "all", r.version, r.commit || "", r.branch || "main",
            r.sha256, r.file_name || "", r.download_url, r.signature, r.bundle_signature || "",
            JSON.stringify(r.target_device_uids || []), r.notes || "", r.published_by ?? null, toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "resource_shares") {
        await conn.execute(
          `INSERT INTO resource_shares (id, org_id, device_id, grantee_user_id, allowed_channels, can_live, can_playback, can_ptz, can_talk, can_export, can_unlock_door, can_receive_alerts, can_manage_config, schedule_json, expires_at, paused_at, revoked_at, created_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE allowed_channels=VALUES(allowed_channels), can_live=VALUES(can_live), can_playback=VALUES(can_playback), can_ptz=VALUES(can_ptz), can_talk=VALUES(can_talk), can_export=VALUES(can_export), can_unlock_door=VALUES(can_unlock_door), can_receive_alerts=VALUES(can_receive_alerts), can_manage_config=VALUES(can_manage_config), schedule_json=VALUES(schedule_json), expires_at=VALUES(expires_at), paused_at=VALUES(paused_at), revoked_at=VALUES(revoked_at), updated_at=VALUES(updated_at)`,
          [
            r.id, r.org_id, r.device_id, r.grantee_user_id, JSON.stringify(r.allowed_channels || ["*"]),
            r.can_live ? 1 : 0, r.can_playback ? 1 : 0, r.can_ptz ? 1 : 0, r.can_talk ? 1 : 0, r.can_export ? 1 : 0,
            r.can_unlock_door ? 1 : 0, r.can_receive_alerts ? 1 : 0, r.can_manage_config ? 1 : 0,
            r.schedule_json ? JSON.stringify(r.schedule_json) : null,
            toMysqlDt(r.expires_at), toMysqlDt(r.paused_at), toMysqlDt(r.revoked_at),
            r.created_by ?? null, toMysqlDt(r.created_at), toMysqlDt(r.updated_at || r.created_at),
          ]
        );
      } else if (tableName === "share_invites") {
        await conn.execute(
          `INSERT INTO share_invites (id, org_id, device_id, inviter_user_id, recipient_email, recipient_phone, delivery_channel, invite_token_hash, permissions_json, valid_hours, status, accepted_by_user_id, expires_at, responded_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE status=VALUES(status), accepted_by_user_id=VALUES(accepted_by_user_id), responded_at=VALUES(responded_at)`,
          [
            r.id, r.org_id, r.device_id, r.inviter_user_id, r.recipient_email || "", r.recipient_phone || "",
            r.delivery_channel || "email", r.invite_token_hash, JSON.stringify(r.permissions_json || {}),
            Number(r.valid_hours || 24), r.status || "pending", r.accepted_by_user_id ?? null,
            toMysqlDt(r.expires_at), toMysqlDt(r.responded_at), toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "site_handovers") {
        await conn.execute(
          `INSERT INTO site_handovers (id, partner_org_id, site_id, device_ids_json, customer_email, customer_phone, requested_grant_scope, requested_grant_hours, handover_token_hash, status, accepted_by_user_id, expires_at, responded_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE status=VALUES(status), accepted_by_user_id=VALUES(accepted_by_user_id), responded_at=VALUES(responded_at)`,
          [
            r.id, r.partner_org_id, r.site_id ?? null, JSON.stringify(r.device_ids_json || []),
            r.customer_email, r.customer_phone || "", r.requested_grant_scope || "", Number(r.requested_grant_hours || 0),
            r.handover_token_hash, r.status || "pending", r.accepted_by_user_id ?? null,
            toMysqlDt(r.expires_at), toMysqlDt(r.responded_at), toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "unbind_requests") {
        await conn.execute(
          `INSERT INTO unbind_requests (id, org_id, device_id, device_uid, requester_user_id, requester_email, reason, status, resolved_by, resolved_at, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE status=VALUES(status), resolved_by=VALUES(resolved_by), resolved_at=VALUES(resolved_at)`,
          [
            r.id, r.org_id, r.device_id, r.device_uid, r.requester_user_id, r.requester_email,
            r.reason || "", r.status || "pending", r.resolved_by ?? null, toMysqlDt(r.resolved_at),
            toMysqlDt(r.expires_at), toMysqlDt(r.created_at),
          ]
        );
      } else if (tableName === "partner_credit_wallets") {
        await conn.execute(
          `INSERT INTO partner_credit_wallets (id, partner_org_id, channel_credits, door_credits, ai_credits, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE channel_credits=VALUES(channel_credits), door_credits=VALUES(door_credits), ai_credits=VALUES(ai_credits), updated_at=VALUES(updated_at)`,
          [r.id, r.partner_org_id, Number(r.channel_credits || 0), Number(r.door_credits || 0), Number(r.ai_credits || 0), toMysqlDt(r.updated_at || new Date().toISOString())]
        );
      } else if (tableName === "partner_credit_ledger") {
        await conn.execute(
          `INSERT IGNORE INTO partner_credit_ledger (id, partner_org_id, entry_type, channel_delta, door_delta, ai_delta, device_uid, note, actor_user_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [r.id, r.partner_org_id, r.entry_type, Number(r.channel_delta || 0), Number(r.door_delta || 0), Number(r.ai_delta || 0), r.device_uid || "", r.note || "", r.actor_user_id ?? null, toMysqlDt(r.created_at)]
        );
      } else if (tableName === "hardware_migrations") {
        await conn.execute(
          `INSERT INTO hardware_migrations (id, org_id, device_id, device_uid, license_id, old_hardware_id, new_hardware_id, mode, status, reason, requested_by, approved_by, created_at, resolved_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE status=VALUES(status), approved_by=VALUES(approved_by), resolved_at=VALUES(resolved_at)`,
          [
            r.id, r.org_id, r.device_id, r.device_uid, r.license_id ?? null, r.old_hardware_id || "", r.new_hardware_id,
            r.mode || "online", r.status || "completed", r.reason || "", r.requested_by ?? null, r.approved_by ?? null,
            toMysqlDt(r.created_at), toMysqlDt(r.resolved_at),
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
      } else if (tableName === "push_tokens") {
        await conn.execute(
          `INSERT INTO push_tokens (id, user_id, org_id, platform, token, device_label, prefs_json, last_seen_at, revoked_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE user_id=VALUES(user_id), org_id=VALUES(org_id), platform=VALUES(platform), device_label=VALUES(device_label), prefs_json=VALUES(prefs_json), last_seen_at=VALUES(last_seen_at), revoked_at=VALUES(revoked_at)`,
          [
            r.id, r.user_id, r.org_id, r.platform || "android", r.token, r.device_label || "",
            JSON.stringify(r.prefs_json || {}), toMysqlDt(r.last_seen_at || r.created_at), toMysqlDt(r.revoked_at), toMysqlDt(r.created_at),
          ]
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
