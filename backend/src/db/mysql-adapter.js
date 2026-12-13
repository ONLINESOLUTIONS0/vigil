/**
 * Production MySQL 8.0 / MariaDB (aaPanel-compatible) Pool Adapter.
 * Enforces mandatory `org_id` tenant scoping at the data-access helper layer.
 */
export async function createMysqlAdapter({
  host = process.env.MYSQL_HOST || "127.0.0.1",
  port = Number(process.env.MYSQL_PORT || 3306),
  user = process.env.MYSQL_USER || "",
  password = process.env.MYSQL_PASSWORD || "",
  database = process.env.MYSQL_DATABASE || "vigil_portal",
} = {}) {
  if (!user || !database) return null;
  let mysql;
  try {
    mysql = await import("mysql2/promise");
  } catch {
    throw new Error("MYSQL_USER/MYSQL_DATABASE set, but optional `mysql2` package is not installed. Run `npm install mysql2`.");
  }

  const createPool = mysql.createPool || mysql.default?.createPool;
  const pool = createPool({
    host,
    port,
    user,
    password,
    database,
    charset: "utf8mb4",
    waitForConnections: true,
    connectionLimit: Number(process.env.MYSQL_POOL_MAX || 25),
    timezone: "Z",
    ...(process.env.MYSQL_SSL === "1" ? { ssl: { rejectUnauthorized: true } } : {}),
  });

  async function withTenantTx(orgId, fn) {
    if (!orgId) throw new Error("Tenant orgId is mandatory for scoped database transactions.");
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.execute("SET @vigil_current_org_id = ?", [String(orgId)]);
      const scoped = {
        query: (sql, params = []) => conn.execute(sql, params),
        orgId: String(orgId),
      };
      const res = await fn(scoped);
      await conn.commit();
      return res;
    } catch (err) {
      try { await conn.rollback(); } catch {}
      throw err;
    } finally {
      conn.release();
    }
  }

  async function healthCheck() {
    const [rows] = await pool.query("SELECT 1 AS ok");
    return rows?.[0]?.ok === 1;
  }

  return { pool, withTenantTx, healthCheck, close: () => pool.end() };
}
