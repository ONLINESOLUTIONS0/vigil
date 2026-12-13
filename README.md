# Vigil Portal

**Vigil Portal** is the centralized, multi-tenant control plane and cloud ecosystem for the **Vigil** physical security platform — modeled on Hikvision's ecosystem architecture (**HikCentral Professional**, **Hik-Partner Pro**, and **Hik-Connect**).

## Target Unified Verticals
1. **Cloud VMS & NVR Fleet:** License management, health telemetry, backups, signed OTA distribution, zero-VPN P2P streaming.
2. **Access Control (ACS):** Multi-site doors, person/credential lifecycle, schedules, interlock, real-time `AcsEvent` monitoring, remote unlock.
3. **Video Door Phone / Intercom (VDP):** SIP over TLS/SRTP signaling, mobile call wakeups, live verification before door unlock.
4. **Biometric Time & Attendance:** Face/fingerprint/card provisioning, shift templates, punch logs, and exception reporting.

## Supported Device & Cloud Protocols
- **ISUP / EHome 5.0 (`TCP 7660 / 7661` with TLS 1.2/1.3 & AES):** Outbound device registration behind NAT/CGNAT without router port forwarding.
- **ISAPI (`HTTP/HTTPS REST + Digest Auth + Webhooks`):** Camera, ACS (`UserInfo`, `FaceDataRecord`, `AcsEvent`), and VDP configuration/events.
- **ONVIF Profiles (`S / G / T / M` + `C / A`):** Vendor-neutral video and access control interoperability.
- **SADP (`UDP 239.255.255.230:37020`):** LAN device discovery and first-boot activation via edge agents.
- **Cloud P2P (`CAS + STUN/ICE + TURN/VTDU Fallback`):** Zero-VPN remote live view with end-to-end device stream encryption.
- **SIP (`TLS 5061 / 5060` + SRTP):** Intercom audio/video calling and door relay dispatch.

## Repository Structure
- [`docs/HIKVISION_ECOSYSTEM_AND_PROTOCOL_ARCHITECTURE.md`](docs/HIKVISION_ECOSYSTEM_AND_PROTOCOL_ARCHITECTURE.md) — Complete protocol, P2P, ACS/VDP/Attendance, and modular architecture blueprint.
- [`docs/SECURITY_AND_COMPLIANCE_DESIGN.md`](docs/SECURITY_AND_COMPLIANCE_DESIGN.md) — Mandatory security invariants, auth/key design, and defense/enterprise audit checklist.
- [`schema/001_unified_control_schema.sql`](schema/001_unified_control_schema.sql) — Multi-tenant **MySQL 8.0+ (InnoDB)** schema (aaPanel-compatible) for organizations, RBAC, devices, licenses, persons, credentials, doors, events, and tamper-evident audit logs.
