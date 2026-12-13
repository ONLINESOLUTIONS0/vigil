# Vigil Portal — Hikvision Ecosystem & Protocol Architecture Blueprint

## 1. Architectural Vision
**Vigil Portal** unifies four physical security verticals under a single multi-tenant, defense/enterprise-hardened control plane:
1. **Video Surveillance (VMS / NVR / IP Cameras / ANPR / AI)**
2. **Access Control (Doors, Controllers, Schedules, Anti-Passback, Multi-Card, Interlocks)**
3. **Video Intercom / VDP (Door Stations, Indoor Monitors, SIP Calling, Remote Unlock)**
4. **Biometric Time & Attendance (Face, Fingerprint, Card, Shifts, Punches, HR Payroll Sync)**

It synthesizes three Hikvision pillars:
- **Hik-Partner Pro (Multi-Tenant Cloud Fleet):** Strict isolation (`Platform -> Partner/Dealer -> Customer Org -> Site -> Device`), health monitoring, remote config, customer-approved installer maintenance, signed OTA rollouts, and co-branding.
- **HikCentral Professional (Unified Command & Automation):** Unified `Person -> Credential -> Access Rule -> Event Linkage` engine, modular hardware/channel licensing, control room video wall & alerts, and Artemis-style **OpenAPI** gateway.
- **Hik-Connect (Zero-VPN P2P Client):** `CAS` auth + `STUN/ICE` direct UDP hole punching + `TURN/VTDU` fallback relay + per-device end-to-end **Stream Verification Encryption**.

---

## 2. Protocol & Network Layer Specification

### 2.1 ISUP 5.0 (EHome) Cloud-to-Edge Tunnel
- **Role:** Bidirectional command, event, and stream transport for edge NVRs, 4G/5G cameras, ACS panels, VDPs, and attendance terminals behind dynamic IPs, enterprise NATs, or CGNAT (zero router port forwarding).
- **Logical Microservices:**
  - **CMS (`TCP 7660`, TLS 1.2/1.3):** Outbound device registration, device ID + high-entropy encryption key challenge-response, persistent heartbeats, config sync, credential push, and remote door open/lock commands.
  - **AMS (`TCP 7661`, TLS 1.2/1.3):** Real-time edge alarm, AI detection, door event, and biometric punch delivery.
  - **SMS / VTDU (`TCP 6011 / 7662`):** Multi-viewer stream fan-out and adaptive transcoding relay so concurrent viewers never saturate site upload bandwidth.
- **Security Hardening:** Reject blank/default keys (e.g. `ABCDEF`), enforce AES-128/256 payload encryption + TLS 1.2/1.3 + optional mTLS device certificates (`devCertID` / `serverCertID`).

### 2.2 ISAPI & Multi-Vendor ONVIF Adapter Layer
- **Hikvision ISAPI (`HTTP/HTTPS` + Digest Auth or ISUP-Tunneled):**
  - Prefer `?format=json` on modern endpoints alongside legacy XML parsers.
  - Maintain stateful `searchID` cursors when paginating `UserInfo` and `AcsEvent`.
  - Use `httpHosts` webhook subscriptions on edge hardware for low-latency event pushes.
- **Core ACS & Biometric Endpoints:**
  - `POST /ISAPI/AccessControl/UserInfo/Search|Record` & `PUT .../Modify|Delete` — Unified person/card/PIN sync.
  - `POST /ISAPI/Intelligent/FDLib/FaceDataRecord` (`FDID=1`, `faceLibType=blackFD`, `FPID`) — Face template enrollment.
  - `POST /ISAPI/AccessControl/FingerPrintCfg` — Fingerprint template enrollment.
  - `POST /ISAPI/AccessControl/AcsEvent` — Historical access & attendance event retrieval.
  - `PUT /ISAPI/AccessControl/RemoteControl/door/{doorNo}` — Remote door control (`open`, `close`, `alwaysOpen`, `alwaysClose`).
- **ONVIF Interoperability (Vendor-Agnostic):**
  - Video & AI: Profiles `S`, `T`, `G`, `M`.
  - Access Control: Profiles `C` (door control/status/events) and `A` (credentials/rules/schedules).

### 2.3 Enterprise Access Control, Linkage & Attendance Logic
- **Event Linkage Engine:** Declarative rules linking `Source Event` (e.g., `door_forced`, `duress_pin`, `anpr_blacklist`, `liveness_fail`) -> `Actions` (`unlock_or_lock_door`, `camera_ptz_preset`, `capture_snapshot_and_clip`, `popup_operator_wall`, `siren_relay`, `webhook_notify`).
- **Anti-Passback Engine:** Supports both **Area** (`IN` before `OUT`) and **Route** (`Reader A -> Reader B -> Reader C`) enforcement across multi-door controllers, plus scheduled **Forgive Anti-Passback** auto-reset.
- **High-Security Entry Policies:** **Multi-Card (`N of M` within time window)** and **First-Card Normal** door-mode transitions.
- **Attendance Engine:** Shift schedules, grace minutes, break deductions, overtime thresholds, holiday calendars, and reconciliation against `device_sync_queue` if edge controllers go temporarily offline.

### 2.4 Zero-VPN Live View (CAS + STUN/ICE + TURN Fallback)
1. Client authenticates via **Vigil CAS** (TLS 1.3 + TOTP/WebAuthn MFA + 15-min JWT) -> receives Session Ticket + P2P signaling token.
2. **Resolution Order:**
   - **LAN Direct (`< 1s`):** Direct LAN probe over TLS/RTSP on local subnets.
   - **Direct P2P (`STUN/ICE`):** UDP hole punching directly `Client <-> NVR/Device` (zero cloud media cost).
   - **Encrypted Relay Fallback (`TURN/VTDU`):** Used only behind symmetric NATs/firewalls. Streams stay encrypted with the device's out-of-band **Stream Verification Key** so relay nodes never decrypt customer video.

### 2.5 Video Door Phone (`VDP` over SIP + TLS/SRTP)
- **Signaling:** SIP over **TLS (`5061`)** + **SRTP** media (`G.711`/`Opus` audio + `H.264`/`H.265` video).
- **Security Rule:** Do NOT rely on raw unauthenticated in-band DTMF tones on public trunks for unlocking doors; require either an active SRTP/TLS SIP call leg authenticated to a permitted resident/guard extension **or** a signed HTTPS CMS/ISUP unlock command logged in `audit_logs`.

### 2.6 OpenAPI Gateway (Artemis Pattern for Third-Party Integrations)
- Expose `/artemis/api/v1/*` for HR/Payroll, Visitor Apps, and Campus ERP:
  - Authenticate every API call using `X-Ca-Key` (`app_key`), `X-Ca-Timestamp` (strict `<= 300s` clock window + nonce cache), `X-Ca-Signature-Headers`, and Base64 **HMAC-SHA256** (`X-Ca-Signature`) over canonical `VERB\nAccept\nContent-Type\nHeaders\nURI-Path`.
  - Bound each `app_key` strictly to one `org_id` + explicit permission scopes + rate limits.

### 2.7 LAN Onboarding (`SADP` + Secure Activation)
- Edge gateways/NVR nodes run LAN discovery (`UDP 239.255.255.230:37020` SADP + WS-Discovery), enforce immediate non-default complex passwords upon activation, and onboard hardware via signed short-lived **QR Claim Tokens**.

---

## 3. Compatibility with Existing Vigil / ABSNet NVR Nodes
Vigil Portal Phase 1 preserves clean HTTPS contracts (`/api/nvr/activate`, `heartbeat`, `backup`, `command-result`, `alerts/push`, `mobile/verify-device`) for existing hardened VMS nodes while expanding cleanly to support ACS, VDP, Attendance, Direct P2P signaling, and Artemis OpenAPI.
