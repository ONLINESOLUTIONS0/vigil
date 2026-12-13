# Hosting Vigil Portal on aaPanel (Ubuntu / Debian + MySQL 8.0 + Nginx)

1. **Create Database in aaPanel (`Databases` -> `Add DB`):**
   - Select **MySQL 8.0** (`utf8mb4_unicode_ci`), database `vigil_portal`, user `vigil_portal`.
   - Import [`schema/001_unified_control_schema.sql`](../schema/001_unified_control_schema.sql) via **Import** or CLI:
     ```bash
     mysql -u vigil_portal -p vigil_portal < schema/001_unified_control_schema.sql
     ```
2. **Deploy Code & Node App (`Website` -> `Node Project` -> `Add Node Project`):**
   - Set Node.js `v20+`, start command `npm start`, run as unprivileged user (`www` / `node`).
   - Run `npm install mysql2` in the project directory to enable MySQL pooling.
   - Configure `.env` from [`.env.example`](../.env.example) with unique generated RSA/Ed25519 keys, 32-byte `VIGIL_MASTER_KEY`, and `VIGIL_TURN_SECRET`.
3. **Configure Nginx SSL + WebSocket Proxy (`Website` -> `Site` -> `Config`):**
   - Use Let's Encrypt SSL in aaPanel and merge [`infra/aapanel-nginx.conf`](aapanel-nginx.conf) so `/ws/p2p` WebSocket upgrades and HTTPS headers forward cleanly.
4. **Firewall Ports (`Security` tab in aaPanel & Cloud Security Group):**
   - `443/tcp` — Portal Web UI, REST API, OpenAPI (`/artemis/api/v1/*`), P2P WebSocket (`/ws/p2p`)
   - `7660/tcp`, `7661/tcp` — ISUP 5.0 TLS CMS & AMS Uplink
   - `3478/udp`, `3478/tcp` — STUN / TURN P2P Traversal
   - `5060/udp` (or `5061/tcp` TLS) — VDP Door Station SIP Signaling
5. **Initial Super Admin Password:**
   - If bootstrapping fresh, read the generated CSPRNG password once from `data/.initial-superadmin-password`, log in, rotate password immediately (deleting the bootstrap file), and enable TOTP MFA.
