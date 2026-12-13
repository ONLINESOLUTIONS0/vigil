-- Vigil Portal — Unified Multi-Tenant Control Plane Schema (MySQL 8.0+ / MariaDB for aaPanel)
-- Engine: InnoDB, utf8mb4_unicode_ci
-- Covers: Partner/Customer Tenancy, IAM/MFA, Devices (VMS/ACS/VDP/Attendance), Outbox Sync Queue,
--         Modular Licensing, Persons & Encrypted Biometrics, Doors, Anti-Passback, Shifts,
--         Linkage Rules, Artemis OpenAPI Clients, Partitioned Events, and Tamper-Evident Audit Chain.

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

-- 2. PORTAL USERS, MFA, PARTNER CONSENT & REVOCABLE REFRESH TOKENS
CREATE TABLE IF NOT EXISTS portal_users (
    id                   CHAR(36) PRIMARY KEY,
    org_id               CHAR(36) NOT NULL,
    email                VARCHAR(190) NOT NULL UNIQUE,
    full_name            VARCHAR(160) NOT NULL,
    password_hash        VARCHAR(255) NOT NULL, -- salted scrypt / Argon2id
    role                 ENUM('super_admin', 'partner_admin', 'org_owner', 'operator', 'viewer') NOT NULL,
    mfa_enabled          TINYINT(1) NOT NULL DEFAULT 0,
    mfa_secret_enc       TEXT NOT NULL,
    mfa_last_step        BIGINT NOT NULL DEFAULT -1,
    must_change_password TINYINT(1) NOT NULL DEFAULT 0,
    failed_attempts      INT NOT NULL DEFAULT 0,
    locked_until         DATETIME(3) NULL,
    status               ENUM('active', 'suspended', 'pending_verification') NOT NULL DEFAULT 'active',
    created_at           DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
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

CREATE TABLE IF NOT EXISTS partner_support_grants (
    id              CHAR(36) PRIMARY KEY,
    customer_org_id CHAR(36) NOT NULL,
    partner_org_id  CHAR(36) NOT NULL,
    scope           ENUM('health_only', 'config_read', 'config_write', 'live_debug') NOT NULL,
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

CREATE TABLE IF NOT EXISTS device_sync_queue (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    device_id       CHAR(36) NOT NULL,
    operation       ENUM('upsert_user', 'delete_user', 'upsert_face', 'door_rule', 'config_patch') NOT NULL,
    payload_json    JSON NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    next_retry_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    status          ENUM('pending', 'dispatched', 'acked', 'failed') NOT NULL DEFAULT 'pending',
    last_error      TEXT NOT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_sync_pending (device_id, status, next_retry_at),
    CONSTRAINT fk_sync_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. MODULAR HIKCENTRAL-STYLE LICENSING & OFFLINE KEYS
CREATE TABLE IF NOT EXISTS licenses (
    id                CHAR(36) PRIMARY KEY,
    org_id            CHAR(36) NOT NULL,
    device_id         CHAR(36) NOT NULL,
    license_mode      ENUM('online_jwt', 'offline_key') NOT NULL,
    plan_code         VARCHAR(32) NOT NULL,
    entitlements_json JSON NOT NULL,
    hardware_id_lock  VARCHAR(128) NOT NULL DEFAULT '',
    status            ENUM('active', 'expired', 'suspended', 'revoked') NOT NULL DEFAULT 'active',
    expires_at        DATETIME(3) NULL,
    issued_by         CHAR(36) NULL,
    created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_lic_org_dev (org_id, device_id),
    CONSTRAINT fk_lic_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT fk_lic_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. GRANULAR DEVICE / CHANNEL / DOOR PERMISSIONS & SHARING
CREATE TABLE IF NOT EXISTS resource_shares (
    id                CHAR(36) PRIMARY KEY,
    org_id            CHAR(36) NOT NULL,
    device_id         CHAR(36) NOT NULL,
    grantee_user_id   CHAR(36) NOT NULL,
    allowed_channels  JSON NOT NULL,
    can_live          TINYINT(1) NOT NULL DEFAULT 1,
    can_playback      TINYINT(1) NOT NULL DEFAULT 0,
    can_ptz           TINYINT(1) NOT NULL DEFAULT 0,
    can_talk          TINYINT(1) NOT NULL DEFAULT 0,
    can_unlock_door   TINYINT(1) NOT NULL DEFAULT 0,
    can_manage_config TINYINT(1) NOT NULL DEFAULT 0,
    expires_at        DATETIME(3) NULL,
    revoked_at        DATETIME(3) NULL,
    created_by        CHAR(36) NULL,
    created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_shares_grantee (grantee_user_id, device_id),
    CONSTRAINT fk_share_dev FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
    CONSTRAINT fk_share_user FOREIGN KEY (grantee_user_id) REFERENCES portal_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. ACCESS CONTROL, VDP, LINKAGE RULES & BIOMETRIC ATTENDANCE
CREATE TABLE IF NOT EXISTS persons (
    id              CHAR(36) PRIMARY KEY,
    org_id          CHAR(36) NOT NULL,
    employee_no     VARCHAR(64) NOT NULL,
    full_name       VARCHAR(160) NOT NULL,
    department      VARCHAR(120) NOT NULL DEFAULT '',
    person_type     ENUM('employee', 'resident', 'visitor', 'contractor') NOT NULL DEFAULT 'employee',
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
    secret_payload_enc  MEDIUMTEXT NOT NULL, -- AES-256-GCM encrypted template/PIN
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

CREATE TABLE IF NOT EXISTS attendance_shifts (
    id               CHAR(36) PRIMARY KEY,
    org_id           CHAR(36) NOT NULL,
    shift_name       VARCHAR(120) NOT NULL,
    start_time       TIME NOT NULL,
    end_time         TIME NOT NULL,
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
    id              BIGINT AUTO_INCREMENT,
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
    PRIMARY KEY (id, occurred_at),
    INDEX idx_events_org_time (org_id, occurred_at)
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
    seq_id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    org_id          CHAR(36) NULL,
    actor_user_id   CHAR(36) NULL,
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
