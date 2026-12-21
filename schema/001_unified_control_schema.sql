-- Vigil Portal — Unified Multi-Tenant Control Plane Schema (MySQL 5.7.44+ / 8.0+ / MariaDB for aaPanel)
-- Engine: InnoDB, utf8mb4_unicode_ci

SET NAMES utf8mb4;
SET time_zone = '+00:00';

-- 1. TENANCY & PARTNER HIERARCHY (Hik-Partner Pro Model)
CREATE TABLE IF NOT EXISTS organizations (
    id              CHAR(36) PRIMARY KEY,
    parent_org_id   CHAR(36) NULL,
    org_type        ENUM('platform', 'partner', 'customer') NOT NULL,
    slug            VARCHAR(96) NOT NULL UNIQUE,
    name            VARCHAR(180) NOT NULL,
    branding_json   JSON NOT NULL,
    status          ENUM('active', 'suspended', 'archived') NOT NULL DEFAULT 'active',
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_org_parent FOREIGN KEY (parent_org_id) REFERENCES organizations(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sites (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    parent_site_id  CHAR(36) NULL,
    name            VARCHAR(160) NOT NULL,
    timezone        VARCHAR(64) NOT NULL DEFAULT 'UTC',
    address         VARCHAR(300) NOT NULL DEFAULT '',
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_sites_org (org_id),
    CONSTRAINT fk_sites_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT fk_sites_parent FOREIGN KEY (parent_site_id) REFERENCES sites(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. PORTAL USERS, MFA, OTP, PARTNER CONSENT & REVOCABLE REFRESH TOKENS
CREATE TABLE IF NOT EXISTS portal_users (
    id                     CHAR(36) PRIMARY KEY,
    org_id                 CHAR(36) NOT NULL,
    email                  VARCHAR(190) NOT NULL UNIQUE,
    full_name              VARCHAR(160) NOT NULL,
    password_hash          VARCHAR(255) NOT NULL,
    role                   ENUM('super_admin', 'partner_admin', 'org_owner', 'operator', 'viewer') NOT NULL,
    mfa_enabled            TINYINT(1) NOT NULL DEFAULT 0,
    mfa_secret_enc         TEXT NULL,
    mfa_pending_secret_enc TEXT NULL,
    mfa_last_step          BIGINT NOT NULL DEFAULT -1,
    must_change_password   TINYINT(1) NOT NULL DEFAULT 0,
    failed_attempts        INT NOT NULL DEFAULT 0,
    locked_until           DATETIME(3) NULL,
    status                 ENUM('active', 'suspended', 'pending_verification') NOT NULL DEFAULT 'active',
    created_at             DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_users_org (org_id),
    CONSTRAINT fk_users_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id              CHAR(36) PRIMARY KEY,
    user_id         CHAR(36) NOT NULL,
    token_hash      CHAR(64) NOT NULL UNIQUE,
    family_id       CHAR(36) NOT NULL,
    device_label    VARCHAR(64) NOT NULL DEFAULT '',
    expires_at      DATETIME(3) NOT NULL,
    revoked_at      DATETIME(3) NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_rt_user (user_id),
    INDEX idx_rt_family (family_id),
    CONSTRAINT fk_rt_user FOREIGN KEY (user_id) REFERENCES portal_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS otp_challenges (
    id              CHAR(36) PRIMARY KEY,
    email           VARCHAR(190) NOT NULL,
    user_id         CHAR(36) NOT NULL,
    otp_hash        CHAR(64) NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    expires_at      DATETIME(3) NOT NULL,
    INDEX idx_otp_email (email),
    CONSTRAINT fk_otp_user FOREIGN KEY (user_id) REFERENCES portal_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS partner_support_grants (
    id              CHAR(36) PRIMARY KEY,
    customer_org_id CHAR(36) NOT NULL,
    partner_org_id  CHAR(36) NOT NULL,
    scope           ENUM('health_only', 'config_read', 'config_write', 'firmware_ota', 'audit_read', 'live_debug') NOT NULL,
    expires_at      DATETIME(3) NOT NULL,
    revoked_at      DATETIME(3) NULL,
    approved_by     CHAR(36) NOT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_grants_lookup (partner_org_id, customer_org_id, expires_at),
    CONSTRAINT fk_grant_cust FOREIGN KEY (customer_org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT fk_grant_part FOREIGN KEY (partner_org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT fk_grant_user FOREIGN KEY (approved_by) REFERENCES portal_users(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. UNIFIED HARDWARE FLEET (NVR, Camera, Access Control, VDP, Biometric Attendance)
CREATE TABLE IF NOT EXISTS devices (
    id                CHAR(36) PRIMARY KEY,
    org_id            CHAR(36) NOT NULL,
    site_id           CHAR(36) NULL,
    parent_device_id  CHAR(36) NULL,
    device_uid        VARCHAR(64) NOT NULL UNIQUE,
    hardware_id       VARCHAR(128) NOT NULL DEFAULT '',
    device_category   ENUM('nvr', 'camera', 'access_controller', 'vdp_door_station', 'vdp_indoor_monitor', 'attendance_terminal') NOT NULL,
    protocol          ENUM('isup5', 'isapi', 'onvif_sgt', 'onvif_ac', 'sip', 'rtsp') NOT NULL,
    firmware_version  VARCHAR(64) NOT NULL DEFAULT '',
    uplink_mode       ENUM('p2p', 'isup5', 'lan_only', 'offline') NOT NULL DEFAULT 'p2p',
    stream_enc_hash   VARCHAR(128) NOT NULL DEFAULT '',
    isup_key_hash     VARCHAR(128) NOT NULL DEFAULT '',
    online            TINYINT(1) NOT NULL DEFAULT 0,
    lan_ip            VARCHAR(64) NOT NULL DEFAULT '',
    vpn_ip            VARCHAR(64) NOT NULL DEFAULT '',
    web_port          INT NOT NULL DEFAULT 3443,
    last_heartbeat_at DATETIME(3) NULL,
    telemetry_json    JSON NOT NULL,
    created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_devices_org_cat (org_id, device_category),
    CONSTRAINT fk_dev_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT fk_dev_site FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE SET NULL,
    CONSTRAINT fk_dev_parent FOREIGN KEY (parent_device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pairing_tokens (
    id               CHAR(36) PRIMARY KEY,
    org_id           CHAR(36) NOT NULL,
    site_id          CHAR(36) NULL,
    category         VARCHAR(48) NOT NULL,
    pairing_code     VARCHAR(32) NOT NULL UNIQUE,
    claim_token_hash CHAR(64) NOT NULL,
    expires_at       DATETIME(3) NOT NULL,
    used_at          DATETIME(3) NULL,
    created_by       CHAR(36) NULL,
    created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_pair_org (org_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS device_sync_queue (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    operation       ENUM('upsert_user', 'delete_user', 'upsert_face', 'door_rule', 'config_patch') NOT NULL,
    payload_json    JSON NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    next_retry_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    status          ENUM('pending', 'dispatched', 'acked', 'failed') NOT NULL DEFAULT 'pending',
    last_error      TEXT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_sync_pending (device_id, status, next_retry_at),
    CONSTRAINT fk_sync_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS device_commands (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    command_type    VARCHAR(64) NOT NULL,
    payload_json    JSON NOT NULL,
    status          VARCHAR(32) NOT NULL DEFAULT 'pending',
    result          TEXT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_cmd_dev (device_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS backups (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    payload_enc     MEDIUMTEXT NOT NULL,
    size_bytes      INT NOT NULL DEFAULT 0,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_bak_dev (device_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. MODULAR HIKCENTRAL-STYLE LICENSING, OFFLINE KEYS & SIGNED OTA
CREATE TABLE IF NOT EXISTS licenses (
    id                    CHAR(36) PRIMARY KEY,
    org_id                CHAR(36) NOT NULL,
    device_id             CHAR(36) NULL,
    license_mode          ENUM('online_jwt', 'offline_key') NOT NULL,
    plan_code             VARCHAR(32) NOT NULL,
    deployment_mode       VARCHAR(32) NOT NULL DEFAULT 'commercial_vms',
    hardware_binding      VARCHAR(32) NOT NULL DEFAULT 'portable',
    entitlements_json     JSON NOT NULL,
    hardware_id_lock      VARCHAR(128) NOT NULL DEFAULT '',
    status                ENUM('active', 'expired', 'suspended', 'revoked') NOT NULL DEFAULT 'active',
    trial_override        TINYINT(1) NOT NULL DEFAULT 0,
    offline_grace_hours   INT NULL,
    sup_expires_at        DATETIME(3) NULL,
    deactivated_at        DATETIME(3) NULL,
    last_reminder_bucket  VARCHAR(16) NOT NULL DEFAULT '',
    last_reminder_exp     VARCHAR(40) NOT NULL DEFAULT '',
    last_reminder_sent_at DATETIME(3) NULL,
    expires_at            DATETIME(3) NULL,
    issued_by             CHAR(36) NULL,
    updated_by            CHAR(36) NULL,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at            DATETIME(3) NULL,
    INDEX idx_lic_org_dev (org_id, device_id),
    CONSTRAINT fk_lic_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT fk_lic_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS offline_keys (
    id                CHAR(36) PRIMARY KEY,
    jti               CHAR(36) NOT NULL UNIQUE,
    org_id            CHAR(36) NOT NULL,
    device_uid        VARCHAR(64) NOT NULL DEFAULT '',
    hardware_id       VARCHAR(128) NOT NULL,
    plan_code         VARCHAR(32) NOT NULL,
    deployment_mode   VARCHAR(32) NOT NULL DEFAULT 'commercial_vms',
    hardware_binding  VARCHAR(32) NOT NULL DEFAULT 'hardware_locked',
    entitlements_json JSON NOT NULL,
    expires_at        VARCHAR(32) NOT NULL DEFAULT '',
    status            VARCHAR(24) NOT NULL DEFAULT 'active',
    revoked_at        DATETIME(3) NULL,
    revoke_reason     VARCHAR(240) NOT NULL DEFAULT '',
    key_preview       VARCHAR(64) NOT NULL DEFAULT '',
    issued_by         CHAR(36) NULL,
    created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at        DATETIME(3) NULL,
    INDEX idx_offkey_org (org_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ota_releases (
    id                 CHAR(36) PRIMARY KEY,
    component          VARCHAR(32) NOT NULL,
    channel            VARCHAR(32) NOT NULL DEFAULT 'all',
    version            VARCHAR(48) NOT NULL,
    commit_hash        VARCHAR(48) NOT NULL DEFAULT '',
    branch             VARCHAR(64) NOT NULL DEFAULT 'main',
    sha256             CHAR(64) NOT NULL,
    file_name          VARCHAR(255) NOT NULL DEFAULT '',
    download_url       VARCHAR(512) NOT NULL,
    signature          TEXT NOT NULL,
    bundle_signature   TEXT NULL,
    target_device_uids JSON NULL,
    notes              TEXT NULL,
    published_by       CHAR(36) NULL,
    created_at         DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_ota_comp (component, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. GRANULAR DEVICE / CHANNEL / DOOR PERMISSIONS & SHARING
CREATE TABLE IF NOT EXISTS resource_shares (
    id                 CHAR(36) PRIMARY KEY,
    org_id             CHAR(36) NOT NULL,
    device_id          CHAR(36) NOT NULL,
    grantee_user_id    CHAR(36) NOT NULL,
    allowed_channels   JSON NOT NULL,
    can_live           TINYINT(1) NOT NULL DEFAULT 1,
    can_playback       TINYINT(1) NOT NULL DEFAULT 0,
    can_ptz            TINYINT(1) NOT NULL DEFAULT 0,
    can_talk           TINYINT(1) NOT NULL DEFAULT 0,
    can_export         TINYINT(1) NOT NULL DEFAULT 0,
    can_unlock_door    TINYINT(1) NOT NULL DEFAULT 0,
    can_receive_alerts TINYINT(1) NOT NULL DEFAULT 0,
    can_manage_config  TINYINT(1) NOT NULL DEFAULT 0,
    schedule_json      JSON NULL,
    expires_at         DATETIME(3) NULL,
    paused_at          DATETIME(3) NULL,
    revoked_at         DATETIME(3) NULL,
    created_by         CHAR(36) NULL,
    created_at         DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at         DATETIME(3) NULL,
    INDEX idx_shares_grantee (grantee_user_id, device_id),
    CONSTRAINT fk_share_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
    CONSTRAINT fk_share_user FOREIGN KEY (grantee_user_id) REFERENCES portal_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS share_invites (
    id                  CHAR(36) PRIMARY KEY,
    org_id              CHAR(36) NOT NULL,
    device_id           CHAR(36) NOT NULL,
    inviter_user_id     CHAR(36) NOT NULL,
    recipient_email     VARCHAR(190) NOT NULL DEFAULT '',
    recipient_phone     VARCHAR(32) NOT NULL DEFAULT '',
    delivery_channel    ENUM('email', 'qr', 'direct') NOT NULL DEFAULT 'email',
    invite_token_hash   CHAR(64) NOT NULL,
    permissions_json    JSON NOT NULL,
    valid_hours         INT NOT NULL DEFAULT 24,
    status              ENUM('pending', 'accepted', 'declined', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
    accepted_by_user_id CHAR(36) NULL,
    expires_at          DATETIME(3) NOT NULL,
    responded_at        DATETIME(3) NULL,
    created_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_share_inv_email (recipient_email, status),
    INDEX idx_share_inv_org (org_id, status),
    CONSTRAINT fk_sinv_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. ACCESS CONTROL, VDP, LINKAGE RULES & BIOMETRIC ATTENDANCE
CREATE TABLE IF NOT EXISTS persons (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    employee_no     VARCHAR(64) NOT NULL,
    full_name       VARCHAR(160) NOT NULL,
    department      VARCHAR(120) NOT NULL DEFAULT '',
    person_type     ENUM('employee', 'resident', 'visitor', 'contractor') NOT NULL DEFAULT 'employee',
    is_supervisor   TINYINT(1) NOT NULL DEFAULT 0,
    valid_from      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    valid_until     DATETIME(3) NULL,
    status          ENUM('active', 'disabled') NOT NULL DEFAULT 'active',
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    UNIQUE KEY uq_org_emp (org_id, employee_no),
    CONSTRAINT fk_person_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS person_credentials (
    id                  CHAR(36) PRIMARY KEY,
    org_id              CHAR(36) NOT NULL,
    person_id           CHAR(36) NOT NULL,
    cred_type           ENUM('card', 'pin', 'face_template', 'fingerprint_template') NOT NULL,
    cred_identifier     VARCHAR(96) NOT NULL DEFAULT '',
    secret_payload_enc  MEDIUMTEXT NOT NULL,
    sync_status         ENUM('pending', 'synced', 'failed') NOT NULL DEFAULT 'pending',
    created_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_pcred_person (person_id),
    CONSTRAINT fk_pcred_person FOREIGN KEY (person_id) REFERENCES persons(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS access_doors (
    id                  CHAR(36) PRIMARY KEY,
    org_id              CHAR(36) NOT NULL,
    device_id           CHAR(36) NOT NULL,
    door_index          INT NOT NULL DEFAULT 1,
    door_name           VARCHAR(120) NOT NULL,
    door_mode           ENUM('normal', 'always_open', 'always_closed', 'interlock') NOT NULL DEFAULT 'normal',
    multi_card_count    INT NOT NULL DEFAULT 1,
    first_card_enabled  TINYINT(1) NOT NULL DEFAULT 0,
    sip_extension       VARCHAR(32) NOT NULL DEFAULT '',
    UNIQUE KEY uq_dev_door (device_id, door_index),
    CONSTRAINT fk_door_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS anti_passback_zones (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    site_id         CHAR(36) NULL,
    zone_mode       ENUM('area', 'route') NOT NULL,
    rules_json      JSON NOT NULL,
    forgive_cron    VARCHAR(64) NOT NULL DEFAULT '0 3 * * *',
    INDEX idx_apb_org (org_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS anti_passback_states (
    zone_id         CHAR(36) NOT NULL,
    person_id       CHAR(36) NOT NULL,
    org_id          CHAR(36) NOT NULL,
    last_direction  VARCHAR(16) NULL,
    route_step      INT NOT NULL DEFAULT 0,
    last_door_id    CHAR(36) NULL,
    updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (zone_id, person_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS attendance_shifts (
    id               CHAR(36) PRIMARY KEY,
    org_id           CHAR(36) NOT NULL,
    shift_name       VARCHAR(120) NOT NULL,
    start_time       VARCHAR(16) NOT NULL,
    end_time         VARCHAR(16) NOT NULL,
    grace_late_mins  INT NOT NULL DEFAULT 15,
    early_leave_mins INT NOT NULL DEFAULT 10,
    break_mins       INT NOT NULL DEFAULT 60,
    work_days_mask   INT NOT NULL DEFAULT 62,
    INDEX idx_shift_org (org_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS event_linkage_rules (
    id               CHAR(36) PRIMARY KEY,
    org_id           CHAR(36) NOT NULL,
    rule_name        VARCHAR(160) NOT NULL,
    source_device_id CHAR(36) NULL,
    event_match_json JSON NOT NULL,
    actions_json     JSON NOT NULL,
    enabled          TINYINT(1) NOT NULL DEFAULT 1,
    created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_linkage_org (org_id, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS acs_attendance_events (
    id              BIGINT PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    door_id         CHAR(36) NULL,
    person_id       CHAR(36) NULL,
    event_category  ENUM('access', 'attendance', 'vdp_call', 'alarm') NOT NULL,
    major_code      INT NOT NULL DEFAULT 0,
    minor_code      INT NOT NULL DEFAULT 0,
    verify_mode     VARCHAR(32) NOT NULL DEFAULT '',
    outcome         ENUM('granted', 'denied', 'ring', 'missed', 'alert') NOT NULL,
    occurred_at     DATETIME(3) NOT NULL,
    payload_json    JSON NOT NULL,
    INDEX idx_events_org_time (org_id, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS vdp_calls (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    door_id         CHAR(36) NULL,
    caller_ext      VARCHAR(64) NOT NULL DEFAULT '',
    callee_ext      VARCHAR(64) NOT NULL DEFAULT '',
    status          VARCHAR(24) NOT NULL DEFAULT 'ring',
    started_at      DATETIME(3) NOT NULL,
    INDEX idx_vdp_org (org_id, started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. ARTEMIS-STYLE OPENAPI CLIENTS & AUDIT LEDGER
CREATE TABLE IF NOT EXISTS api_clients (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    app_name        VARCHAR(120) NOT NULL,
    app_key         VARCHAR(64) NOT NULL UNIQUE,
    app_secret_enc  TEXT NOT NULL,
    scopes_json     JSON NOT NULL,
    ip_allowlist    JSON NOT NULL,
    status          ENUM('active', 'revoked') NOT NULL DEFAULT 'active',
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_api_org (org_id),
    CONSTRAINT fk_api_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id          BIGINT PRIMARY KEY,
    org_id          CHAR(36) NULL,
    actor_user_id   CHAR(36) NULL,
    actor_email     VARCHAR(190) NOT NULL DEFAULT '',
    actor_ip        VARCHAR(64) NOT NULL DEFAULT '',
    action          VARCHAR(96) NOT NULL,
    target_ref      VARCHAR(160) NOT NULL DEFAULT '',
    outcome         ENUM('success', 'denied', 'error') NOT NULL,
    details_json    JSON NOT NULL,
    prev_hash       CHAR(64) NOT NULL,
    entry_hash      CHAR(64) NOT NULL UNIQUE,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_audit_org_time (org_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. SELF-SERVICE LICENSE PLANS, BILLING ORDERS & PORTAL SETTINGS
CREATE TABLE IF NOT EXISTS license_plans (
    id                    CHAR(36) PRIMARY KEY,
    org_id                CHAR(36) NOT NULL,
    plan_code             VARCHAR(32) NOT NULL UNIQUE,
    name                  VARCHAR(120) NOT NULL,
    description           TEXT NULL,
    duration_days         INT NOT NULL DEFAULT 365,
    is_lifetime           TINYINT(1) NOT NULL DEFAULT 0,
    vms_channels          INT NOT NULL DEFAULT 32,
    acs_doors             INT NOT NULL DEFAULT 4,
    vdp_stations          INT NOT NULL DEFAULT 2,
    attendance_terminals  INT NOT NULL DEFAULT 2,
    currency              VARCHAR(8) NOT NULL DEFAULT 'INR',
    price_minor           INT NOT NULL DEFAULT 0,
    pricing_model         VARCHAR(24) NOT NULL DEFAULT 'fixed',
    include_base_fee      TINYINT(1) NOT NULL DEFAULT 1,
    rate_multiplier_pct   INT NOT NULL DEFAULT 100,
    features_json         JSON NOT NULL,
    badge                 VARCHAR(48) NOT NULL DEFAULT '',
    sort_order            INT NOT NULL DEFAULT 10,
    active                TINYINT(1) NOT NULL DEFAULT 1,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_plan_active (active, sort_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS channel_slabs (
    id                    CHAR(36) PRIMARY KEY,
    org_id                CHAR(36) NOT NULL,
    label                 VARCHAR(120) NOT NULL,
    min_channels          INT NOT NULL DEFAULT 1,
    max_channels          INT NOT NULL DEFAULT 8,
    per_channel_minor     INT NOT NULL DEFAULT 0,
    flat_slab_minor       INT NOT NULL DEFAULT 0,
    currency              VARCHAR(8) NOT NULL DEFAULT 'INR',
    sort_order            INT NOT NULL DEFAULT 10,
    active                TINYINT(1) NOT NULL DEFAULT 1,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_slab_range (active, min_channels, max_channels)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS customer_registrations (
    id                    CHAR(36) PRIMARY KEY,
    org_id                CHAR(36) NOT NULL,
    device_id             CHAR(36) NULL,
    device_uid            VARCHAR(64) NOT NULL DEFAULT '',
    hardware_id           VARCHAR(128) NOT NULL DEFAULT '',
    full_name             VARCHAR(160) NOT NULL,
    company_name          VARCHAR(160) NOT NULL DEFAULT '',
    email                 VARCHAR(190) NOT NULL,
    phone                 VARCHAR(32) NOT NULL DEFAULT '',
    city                  VARCHAR(120) NOT NULL DEFAULT '',
    site_address          VARCHAR(300) NOT NULL DEFAULT '',
    tax_id                VARCHAR(64) NOT NULL DEFAULT '',
    system_type           VARCHAR(48) NOT NULL DEFAULT 'ivms',
    camera_count          INT NOT NULL DEFAULT 8,
    plan_id               CHAR(36) NULL,
    plan_code             VARCHAR(32) NOT NULL DEFAULT '',
    plan_name             VARCHAR(120) NOT NULL DEFAULT '',
    quoted_amount_minor   INT NOT NULL DEFAULT 0,
    currency              VARCHAR(8) NOT NULL DEFAULT 'INR',
    status                VARCHAR(24) NOT NULL DEFAULT 'registered',
    order_id              CHAR(36) NULL,
    notes                 TEXT NULL,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_custreg_dev (device_uid, email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS billing_orders (
    id                    CHAR(36) PRIMARY KEY,
    order_number          VARCHAR(48) NOT NULL UNIQUE,
    org_id                CHAR(36) NOT NULL,
    device_id             CHAR(36) NULL,
    device_uid            VARCHAR(64) NOT NULL,
    hardware_id           VARCHAR(128) NOT NULL DEFAULT '',
    registration_id       CHAR(36) NULL,
    plan_id               CHAR(36) NULL,
    plan_code             VARCHAR(32) NOT NULL,
    plan_name             VARCHAR(120) NOT NULL,
    duration_days         INT NOT NULL DEFAULT 365,
    is_lifetime           TINYINT(1) NOT NULL DEFAULT 0,
    channel_count         INT NOT NULL DEFAULT 32,
    base_installation_minor INT NOT NULL DEFAULT 0,
    channel_charge_minor  INT NOT NULL DEFAULT 0,
    subtotal_minor        INT NOT NULL DEFAULT 0,
    tax_rate_pct          DECIMAL(5,2) NOT NULL DEFAULT 0,
    tax_label             VARCHAR(32) NOT NULL DEFAULT 'GST',
    tax_minor             INT NOT NULL DEFAULT 0,
    slab_breakdown_json   JSON NULL,
    entitlements_json     JSON NOT NULL,
    currency              VARCHAR(8) NOT NULL DEFAULT 'INR',
    amount_minor          INT NOT NULL DEFAULT 0,
    gateway               VARCHAR(24) NOT NULL DEFAULT 'razorpay',
    gateway_order_id      VARCHAR(128) NOT NULL DEFAULT '',
    gateway_payment_id    VARCHAR(128) NOT NULL DEFAULT '',
    gateway_session_id    VARCHAR(128) NOT NULL DEFAULT '',
    customer_name         VARCHAR(160) NOT NULL DEFAULT '',
    customer_email        VARCHAR(190) NOT NULL DEFAULT '',
    customer_phone        VARCHAR(32) NOT NULL DEFAULT '',
    company_name          VARCHAR(160) NOT NULL DEFAULT '',
    tax_id                VARCHAR(64) NOT NULL DEFAULT '',
    status                VARCHAR(24) NOT NULL DEFAULT 'created',
    license_expires_at    VARCHAR(32) NOT NULL DEFAULT '',
    paid_at               DATETIME(3) NULL,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_order_dev (device_uid, status),
    INDEX idx_order_gw (gateway_order_id, gateway_session_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS portal_kv_settings (
    setting_key           VARCHAR(64) PRIMARY KEY,
    value_json            JSON NOT NULL,
    updated_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. HIK-PARTNER PRO HANDOVER, UNBIND REQUESTS, MIGRATION & DEALER CREDIT POOLS
CREATE TABLE IF NOT EXISTS site_handovers (
    id                    CHAR(36) PRIMARY KEY,
    partner_org_id        CHAR(36) NOT NULL,
    site_id               CHAR(36) NULL,
    device_ids_json       JSON NOT NULL,
    customer_email        VARCHAR(190) NOT NULL,
    customer_phone        VARCHAR(32) NOT NULL DEFAULT '',
    requested_grant_scope VARCHAR(32) NOT NULL DEFAULT '',
    requested_grant_hours INT NOT NULL DEFAULT 0,
    handover_token_hash   CHAR(64) NOT NULL,
    status                ENUM('pending', 'accepted', 'declined', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
    accepted_by_user_id   CHAR(36) NULL,
    expires_at            DATETIME(3) NOT NULL,
    responded_at          DATETIME(3) NULL,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_handover_cust (customer_email, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS unbind_requests (
    id                CHAR(36) PRIMARY KEY,
    org_id            CHAR(36) NOT NULL,
    device_id         CHAR(36) NOT NULL,
    device_uid        VARCHAR(64) NOT NULL,
    requester_user_id CHAR(36) NOT NULL,
    requester_email   VARCHAR(190) NOT NULL,
    reason            VARCHAR(300) NOT NULL DEFAULT '',
    status            ENUM('pending', 'approved', 'rejected', 'expired') NOT NULL DEFAULT 'pending',
    resolved_by       CHAR(36) NULL,
    resolved_at       DATETIME(3) NULL,
    expires_at        DATETIME(3) NOT NULL,
    created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_unbind_org (org_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS partner_credit_wallets (
    id              CHAR(36) PRIMARY KEY,
    partner_org_id  CHAR(36) NOT NULL UNIQUE,
    channel_credits INT NOT NULL DEFAULT 0,
    door_credits    INT NOT NULL DEFAULT 0,
    ai_credits      INT NOT NULL DEFAULT 0,
    updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS partner_credit_ledger (
    id             CHAR(36) PRIMARY KEY,
    partner_org_id CHAR(36) NOT NULL,
    entry_type     ENUM('topup', 'debit', 'refund') NOT NULL,
    channel_delta  INT NOT NULL DEFAULT 0,
    door_delta     INT NOT NULL DEFAULT 0,
    ai_delta       INT NOT NULL DEFAULT 0,
    device_uid     VARCHAR(64) NOT NULL DEFAULT '',
    note           VARCHAR(300) NOT NULL DEFAULT '',
    actor_user_id  CHAR(36) NULL,
    created_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_pcred_org (partner_org_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS hardware_migrations (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    device_uid      VARCHAR(64) NOT NULL,
    license_id      CHAR(36) NULL,
    old_hardware_id VARCHAR(128) NOT NULL DEFAULT '',
    new_hardware_id VARCHAR(128) NOT NULL,
    mode            ENUM('online', 'dead_server') NOT NULL DEFAULT 'online',
    status          ENUM('completed', 'pending', 'rejected') NOT NULL DEFAULT 'completed',
    reason          VARCHAR(300) NOT NULL DEFAULT '',
    requested_by    CHAR(36) NULL,
    approved_by     CHAR(36) NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    resolved_at     DATETIME(3) NULL,
    INDEX idx_hwmig_org (org_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. MOBILE INSTANT PUSH TOKENS (FCM / APNs / WebPush)
CREATE TABLE IF NOT EXISTS push_tokens (
    id           CHAR(36) PRIMARY KEY,
    user_id      CHAR(36) NOT NULL,
    org_id       CHAR(36) NOT NULL,
    platform     ENUM('android', 'ios', 'web') NOT NULL DEFAULT 'android',
    token        VARCHAR(512) NOT NULL UNIQUE,
    device_label VARCHAR(80) NOT NULL DEFAULT '',
    prefs_json   JSON NOT NULL,
    last_seen_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    revoked_at   DATETIME(3) NULL,
    created_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_push_user (user_id, revoked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
