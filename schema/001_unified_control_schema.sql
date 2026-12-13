-- Vigil Portal — Unified Multi-Tenant Control Plane Schema (PostgreSQL 16+)
-- Hardened design: PostgreSQL Row-Level Security (RLS) by org_id, range partitioning
-- hooks, modular licensing, unified Person/Biometric/Door/Shift/Linkage/OpenAPI tables,
-- offline controller sync queue, and tamper-evident hash-chained audit ledger.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. TENANCY & PARTNER HIERARCHY (Hik-Partner Pro Model)
CREATE TABLE organizations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_org_id   UUID REFERENCES organizations(id) ON DELETE RESTRICT,
    org_type        TEXT NOT NULL CHECK (org_type IN ('platform', 'partner', 'customer')),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    branding_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'archived')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sites (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    parent_site_id  UUID REFERENCES sites(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    timezone        TEXT NOT NULL DEFAULT 'UTC',
    address         TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sites_org ON sites(org_id);

-- 2. PORTAL USERS, MFA & REVOCABLE SESSIONS
CREATE TABLE portal_users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           TEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    password_hash   TEXT NOT NULL, -- Argon2id
    role            TEXT NOT NULL CHECK (role IN ('super_admin', 'partner_admin', 'org_owner', 'operator', 'viewer')),
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret_enc  TEXT NOT NULL DEFAULT '', -- AES-256-GCM
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'pending_verification')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_portal_users_org ON portal_users(org_id);

CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES portal_users(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE, -- SHA-256 of opaque secret
    family_id       UUID NOT NULL,
    device_label    TEXT NOT NULL DEFAULT '',
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_refresh_tokens_user ON refresh_tokens(user_id);

-- Time-boxed customer consent grants allowing Partner/Dealer remote maintenance
CREATE TABLE partner_support_grants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    partner_org_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope           TEXT NOT NULL CHECK (scope IN ('health_only', 'config_read', 'config_write', 'live_debug')),
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    approved_by     UUID NOT NULL REFERENCES portal_users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. UNIFIED HARDWARE FLEET (NVR, Camera, Access Control, VDP, Biometric Attendance)
CREATE TABLE devices (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id             UUID REFERENCES sites(id) ON DELETE SET NULL,
    parent_device_id    UUID REFERENCES devices(id) ON DELETE CASCADE,
    device_uid          TEXT NOT NULL UNIQUE,
    hardware_id         TEXT NOT NULL DEFAULT '',
    device_category     TEXT NOT NULL CHECK (device_category IN (
        'nvr', 'camera', 'access_controller', 'vdp_door_station', 'vdp_indoor_monitor', 'attendance_terminal'
    )),
    protocol            TEXT NOT NULL CHECK (protocol IN ('isup5', 'isapi', 'onvif_sgt', 'onvif_ac', 'sip', 'rtsp')),
    firmware_version    TEXT NOT NULL DEFAULT '',
    uplink_mode         TEXT NOT NULL DEFAULT 'p2p' CHECK (uplink_mode IN ('p2p', 'isup5', 'lan_only', 'offline')),
    stream_enc_hash     TEXT NOT NULL DEFAULT '', -- Hash/verifier for stream encryption verification code
    isup_key_hash       TEXT NOT NULL DEFAULT '', -- Hash of EHome 5.0 device auth key
    online              BOOLEAN NOT NULL DEFAULT FALSE,
    last_heartbeat_at   TIMESTAMPTZ,
    telemetry_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_devices_org_category ON devices(org_id, device_category);

-- Reliable outbox queue for syncing users/faces/cards/rules down to occasionally offline edge controllers
CREATE TABLE device_sync_queue (
    id              BIGSERIAL PRIMARY KEY,
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    device_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    operation       TEXT NOT NULL CHECK (operation IN ('upsert_user', 'delete_user', 'upsert_face', 'door_rule', 'config_patch')),
    payload_json    JSONB NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'dispatched', 'acked', 'failed')),
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sync_queue_pending ON device_sync_queue(device_id, status, next_retry_at);

-- 4. MODULAR HIKCENTRAL-STYLE LICENSING & OFFLINE KEYS
CREATE TABLE licenses (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    device_id           UUID REFERENCES devices(id) ON DELETE CASCADE,
    license_mode        TEXT NOT NULL CHECK (license_mode IN ('online_jwt', 'offline_key')),
    plan_code           TEXT NOT NULL,
    entitlements_json   JSONB NOT NULL, -- {"vms_channels":32,"acs_doors":4,"vdp_stations":2,"attendance_terminals":2,"cloud_relay_gb":50}
    hardware_id_lock    TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'suspended', 'revoked')),
    expires_at          TIMESTAMPTZ,
    issued_by           UUID REFERENCES portal_users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_licenses_org_device ON licenses(org_id, device_id);

-- 5. GRANULAR DEVICE / CHANNEL / DOOR PERMISSIONS & SHARING
CREATE TABLE resource_shares (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    device_id           UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    grantee_user_id     UUID NOT NULL REFERENCES portal_users(id) ON DELETE CASCADE,
    allowed_channels    JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    can_live            BOOLEAN NOT NULL DEFAULT TRUE,
    can_playback        BOOLEAN NOT NULL DEFAULT FALSE,
    can_ptz             BOOLEAN NOT NULL DEFAULT FALSE,
    can_talk            BOOLEAN NOT NULL DEFAULT FALSE,
    can_unlock_door     BOOLEAN NOT NULL DEFAULT FALSE,
    can_manage_config   BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_by          UUID REFERENCES portal_users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_shares_grantee ON resource_shares(grantee_user_id);

-- 6. ACCESS CONTROL, VDP, LINKAGE RULES & BIOMETRIC ATTENDANCE DOMAIN
CREATE TABLE persons (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    employee_no     TEXT NOT NULL,
    full_name       TEXT NOT NULL,
    department      TEXT NOT NULL DEFAULT '',
    person_type     TEXT NOT NULL DEFAULT 'employee' CHECK (person_type IN ('employee', 'resident', 'visitor', 'contractor')),
    valid_from      TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_until     TIMESTAMPTZ,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, employee_no)
);

CREATE TABLE person_credentials (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    person_id           UUID NOT NULL REFERENCES persons(id) ON DELETE CASCADE,
    cred_type           TEXT NOT NULL CHECK (cred_type IN ('card', 'pin', 'face_template', 'fingerprint_template')),
    cred_identifier     TEXT NOT NULL DEFAULT '',
    secret_payload_enc  TEXT NOT NULL, -- AES-256-GCM envelope encrypted
    sync_status         TEXT NOT NULL DEFAULT 'pending' CHECK (sync_status IN ('pending', 'synced', 'failed')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_person_creds_person ON person_credentials(person_id);

CREATE TABLE access_doors (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    device_id           UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    door_index          INTEGER NOT NULL DEFAULT 1,
    door_name           TEXT NOT NULL,
    door_mode           TEXT NOT NULL DEFAULT 'normal' CHECK (door_mode IN ('normal', 'always_open', 'always_closed', 'interlock')),
    multi_card_count    INTEGER NOT NULL DEFAULT 1,
    first_card_enabled  BOOLEAN NOT NULL DEFAULT FALSE,
    sip_extension       TEXT NOT NULL DEFAULT '',
    UNIQUE (device_id, door_index)
);

CREATE TABLE anti_passback_zones (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id             UUID REFERENCES sites(id) ON DELETE CASCADE,
    zone_mode           TEXT NOT NULL CHECK (zone_mode IN ('area', 'route')),
    rules_json          JSONB NOT NULL, -- Ordered readers / IN-OUT door groups
    forgive_cron        TEXT NOT NULL DEFAULT '0 3 * * *'
);

CREATE TABLE attendance_shifts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    shift_name          TEXT NOT NULL,
    start_time          TIME NOT NULL,
    end_time            TIME NOT NULL,
    grace_late_mins     INTEGER NOT NULL DEFAULT 15,
    early_leave_mins    INTEGER NOT NULL DEFAULT 10,
    break_mins          INTEGER NOT NULL DEFAULT 60,
    work_days_mask      INTEGER NOT NULL DEFAULT 62 -- Mon-Fri bitmask
);

CREATE TABLE event_linkage_rules (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    rule_name           TEXT NOT NULL,
    source_device_id    UUID REFERENCES devices(id) ON DELETE CASCADE,
    event_match_json    JSONB NOT NULL, -- {"major":5,"minor":75} or {"event":"door_forced"}
    actions_json        JSONB NOT NULL, -- [{"type":"ptz_preset","device_id":"...","preset":1},{"type":"snapshot"}]
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Monthly partitioned event stream for scale (create monthly child partitions in migrations)
CREATE TABLE acs_attendance_events (
    id              BIGSERIAL,
    org_id          UUID NOT NULL,
    device_id       UUID NOT NULL,
    door_id         UUID,
    person_id       UUID,
    event_category  TEXT NOT NULL CHECK (event_category IN ('access', 'attendance', 'vdp_call', 'alarm')),
    major_code      INTEGER NOT NULL DEFAULT 0,
    minor_code      INTEGER NOT NULL DEFAULT 0,
    verify_mode     TEXT NOT NULL DEFAULT '',
    outcome         TEXT NOT NULL CHECK (outcome IN ('granted', 'denied', 'ring', 'missed', 'alert')),
    occurred_at     TIMESTAMPTZ NOT NULL,
    payload_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX idx_acs_events_org_time ON acs_attendance_events(org_id, occurred_at DESC);

-- 7. OPENAPI / ARTEMIS-STYLE HMAC CLIENT CREDENTIALS
CREATE TABLE api_clients (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    app_name        TEXT NOT NULL,
    app_key         TEXT NOT NULL UNIQUE,
    app_secret_enc  TEXT NOT NULL, -- AES-256-GCM (used strictly for HMAC verification)
    scopes_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    ip_allowlist    JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 8. TAMPER-EVIDENT HASH-CHAINED AUDIT LOG
CREATE TABLE audit_logs (
    seq_id          BIGSERIAL PRIMARY KEY,
    org_id          UUID REFERENCES organizations(id) ON DELETE SET NULL,
    actor_user_id   UUID REFERENCES portal_users(id) ON DELETE SET NULL,
    actor_ip        TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL,
    target_ref      TEXT NOT NULL DEFAULT '',
    outcome         TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    details_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL UNIQUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 9. POSTGRESQL ROW-LEVEL SECURITY (DB-Enforced Multi-Tenant Isolation)
ALTER TABLE sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE portal_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_sync_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE resource_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE persons ENABLE ROW LEVEL SECURITY;
ALTER TABLE person_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_doors ENABLE ROW LEVEL SECURITY;
ALTER TABLE anti_passback_zones ENABLE ROW LEVEL SECURITY;
ALTER TABLE attendance_shifts ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_linkage_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE acs_attendance_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_clients ENABLE ROW LEVEL SECURITY;

-- Application connections set `SET LOCAL app.current_org_id = '<uuid>';` inside each request transaction
CREATE POLICY org_isolation_devices ON devices
    USING (org_id::text = current_setting('app.current_org_id', true));
CREATE POLICY org_isolation_persons ON persons
    USING (org_id::text = current_setting('app.current_org_id', true));
CREATE POLICY org_isolation_events ON acs_attendance_events
    USING (org_id::text = current_setting('app.current_org_id', true));
