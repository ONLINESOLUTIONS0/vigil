/**
 * Hidden mesh bridge: Vigil -> ABSNet VPN console (Headscale) server-to-server.
 *
 * Used only as a direct-path transport (Tailscale/WireGuard NAT traversal). The mobile app
 * refuses to carry media over DERP relays, so this never consumes Vigil/VPN relay bandwidth.
 * Disabled unless VIGIL_MESH_BRIDGE_SECRET is configured.
 */
const DEFAULT_BRIDGE_URL = "https://vpn.absnet.in/portal";

export function createMeshBridge({ env = process.env, fetchImpl = globalThis.fetch, logger = console } = {}) {
  const baseUrl = () => String(env.VIGIL_MESH_BRIDGE_URL || DEFAULT_BRIDGE_URL).trim().replace(/\/+$/, "");
  const secret = () => String(env.VIGIL_MESH_BRIDGE_SECRET || "").trim();
  const isEnabled = () => env.VIGIL_MESH_ENABLED !== "0" && secret().length >= 16;

  async function call(path, body, timeoutMs = 9000) {
    if (!isEnabled()) return { ok: false, error: "mesh bridge disabled" };
    try {
      const res = await fetchImpl(`${baseUrl()}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Vigil-Bridge-Secret": secret() },
        body: JSON.stringify(body || {}),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, status: res.status, error: String(data?.detail || data?.error || `HTTP ${res.status}`) };
      return { ok: true, data };
    } catch (err) {
      logger?.warn?.(`[MeshBridge] ${path} failed: ${err?.message || err}`);
      return { ok: false, error: String(err?.message || err) };
    }
  }

  return {
    isEnabled,
    /** NVR asks (via Vigil) for a short-lived mesh join key. */
    requestNvrKey: ({ deviceUid, hostname = "", vpnIp = "", reportOnly = false }) =>
      call("/api/internal/vigil/mesh/nvr-key", { device_uid: deviceUid, hostname, vpn_ip: vpnIp, report_only: Boolean(reportOnly) }),
    /** Mobile app asks (via Vigil, already authorised) for an ephemeral key scoped to one NVR. */
    requestMobileKey: ({ deviceUid }) => call("/api/internal/vigil/mesh/mobile-key", { device_uid: deviceUid }, 6000),
  };
}
