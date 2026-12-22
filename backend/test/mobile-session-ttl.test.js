import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";

test("Mobile sessions get 24h access + 365d sliding refresh until manual logout while web stays 15m/14d", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-mob-ttl-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;

  const app = await createVigilPortalApp({
    dataDir: dir,
    host: "127.0.0.1",
    httpPort: 0,
    httpsPort: 0,
    isupCmsPort: 0,
    isupAmsPort: 0,
    stunPort: 0,
    sipPort: 0,
    enableGateways: false,
  });

  try {
    const { store, iam } = app.services;
    const admin = store.state.portal_users.find((u) => u.role === "super_admin");
    assert.ok(admin);

    const webTok = iam.issueSessionTokens(admin, "web");
    assert.equal(webTok.expiresIn, 900);
    const webRec = store.state.refresh_tokens[store.state.refresh_tokens.length - 1];
    const webDays = (Date.parse(webRec.expires_at) - Date.now()) / 86400_000;
    assert.ok(webDays > 13.5 && webDays <= 14.1, `Expected web ~14d, got ${webDays}`);

    const mobTok = iam.issueSessionTokens(admin, "mobile");
    assert.equal(mobTok.expiresIn, 86400);
    const mobRec = store.state.refresh_tokens[store.state.refresh_tokens.length - 1];
    const mobDays = (Date.parse(mobRec.expires_at) - Date.now()) / 86400_000;
    assert.ok(mobDays > 364.5 && mobDays <= 365.1, `Expected mobile ~365d, got ${mobDays}`);

    const refRes = iam.refreshSession(mobTok.refreshToken, "127.0.0.1");
    assert.equal(refRes.status, 200);
    assert.equal(refRes.data.expiresIn, 86400);
    const rotatedRec = store.state.refresh_tokens[store.state.refresh_tokens.length - 1];
    const rotatedDays = (Date.parse(rotatedRec.expires_at) - Date.now()) / 86400_000;
    assert.ok(rotatedDays > 364.5 && rotatedDays <= 365.1);

    // Manual logout revokes immediately.
    iam.revokeRefreshToken(refRes.data.refreshToken, "127.0.0.1");
    const afterLogout = iam.refreshSession(refRes.data.refreshToken, "127.0.0.1");
    assert.equal(afterLogout.status, 401);
  } finally {
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
