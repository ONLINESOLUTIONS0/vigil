import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createVigilPortalApp } from "../src/server.js";

test("Mobile APK OTA version, upload, download, and external HTTPS release handling", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-mobile-ota-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  const prevGhTok = process.env.VIGIL_GITHUB_OTA_TOKEN;
  const prevGhTok2 = process.env.GITHUB_OTA_TOKEN;
  const prevOtaKey = process.env.VIGIL_OTA_DEPLOY_KEY;

  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  process.env.VIGIL_OTA_DEPLOY_KEY = "test-mobile-ota-key-123";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;
  delete process.env.VIGIL_GITHUB_OTA_TOKEN;
  delete process.env.GITHUB_OTA_TOKEN;

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    const u = String(url);
    if (u.includes("api.github.com/repos/")) {
      return new Response(JSON.stringify({ message: "Not Found" }), { status: 404 });
    }
    return origFetch(url, opts);
  };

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
    const ports = await app.start();
    const base = `http://127.0.0.1:${ports.httpPort}`;

    // 1. Before any APK is published, do NOT advertise a fake hardcoded version or empty download_url popup.
    const emptyVerRes = await origFetch(`${base}/api/nvr/mobile/version?channel=app`);
    assert.equal(emptyVerRes.status, 200);
    const emptyVer = await emptyVerRes.json();
    assert.equal(emptyVer.ok, true);
    assert.equal(emptyVer.latest_version, "0.0.0");
    assert.equal(emptyVer.build_number, 0);
    assert.equal(emptyVer.download_url, "");

    const emptyDlRes = await origFetch(`${base}/api/nvr/mobile/download`);
    assert.equal(emptyDlRes.status, 404);

    // 2. Upload an APK via CI deploy key for channel=mobile.
    const fakeApk = Buffer.from("PK\x03\x04FAKE-ABSNET-NVR-APK-CONTENT-1.0.54");
    const uploadRes = await origFetch(
      `${base}/api/v1/ota/upload?channel=mobile&version=${encodeURIComponent("1.0.54+55")}&message=${encodeURIComponent("Fix Update Now flow")}`,
      {
        method: "POST",
        headers: {
          "X-Vigil-Ota-Key": "test-mobile-ota-key-123",
          "Content-Type": "application/vnd.android.package-archive",
        },
        body: fakeApk,
      }
    );
    assert.equal(uploadRes.status, 200);
    const uploadJson = await uploadRes.json();
    assert.equal(uploadJson.release?.component, "mobile");
    assert.equal(uploadJson.release?.version, "1.0.54+55");
    assert.ok(String(uploadJson.release?.file_name || "").endsWith(".apk"));

    const otaDir = path.join(dir, "ota-bundles");
    assert.ok(fs.existsSync(path.join(otaDir, "ABSNet-NVR-Android.apk")));
    assert.ok(fs.existsSync(path.join(otaDir, "mobile_version.json")));

    // 3. /api/nvr/mobile/version returns parsed semver + build + reachable download_url.
    const verRes = await origFetch(`${base}/api/nvr/mobile/version?channel=app`);
    assert.equal(verRes.status, 200);
    const verJson = await verRes.json();
    assert.equal(verJson.latest_version, "1.0.54");
    assert.equal(verJson.build_number, 55);
    assert.equal(verJson.download_url, `${base}/api/nvr/mobile/download`);

    // 4. /api/nvr/mobile/download serves exact APK bytes without requiring auth.
    const dlRes = await origFetch(`${base}/api/nvr/mobile/download`);
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers.get("content-type"), "application/vnd.android.package-archive");
    const dlBuf = Buffer.from(await dlRes.arrayBuffer());
    assert.deepEqual(dlBuf, fakeApk);

    // 5. Public alias /api/public/mobile/download also serves the APK.
    const pubDlRes = await origFetch(`${base}/api/public/mobile/download`);
    assert.equal(pubDlRes.status, 200);
    assert.deepEqual(Buffer.from(await pubDlRes.arrayBuffer()), fakeApk);

    // 6. Publishing an external HTTPS mobile release overrides version/build/download_url cleanly.
    const admin = app.services.store.state.portal_users.find((u) => u.role === "super_admin");
    assert.ok(admin);
    const pubRes = app.services.licensing.publishOtaRelease(admin, {
      component: "mobile",
      version: "1.0.55+56",
      sha256: "a".repeat(64),
      downloadUrl: "https://example.com/ABSNet-NVR-Android-1.0.55.apk",
      notes: "FORCE_UPDATE External CDN APK",
    });
    assert.equal(pubRes.status, 201);

    const extVerRes = await origFetch(`${base}/api/nvr/mobile/version?channel=app`);
    const extVer = await extVerRes.json();
    assert.equal(extVer.latest_version, "1.0.55");
    assert.equal(extVer.build_number, 56);
    assert.equal(extVer.force_update, true);
    assert.equal(extVer.download_url, "https://example.com/ABSNet-NVR-Android-1.0.55.apk");

    const extDlRes = await origFetch(`${base}/api/nvr/mobile/download`, { redirect: "manual" });
    assert.equal(extDlRes.status, 302);
    assert.equal(extDlRes.headers.get("location"), "https://example.com/ABSNet-NVR-Android-1.0.55.apk");
  } finally {
    globalThis.fetch = origFetch;
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    if (prevGhTok === undefined) delete process.env.VIGIL_GITHUB_OTA_TOKEN; else process.env.VIGIL_GITHUB_OTA_TOKEN = prevGhTok;
    if (prevGhTok2 === undefined) delete process.env.GITHUB_OTA_TOKEN; else process.env.GITHUB_OTA_TOKEN = prevGhTok2;
    if (prevOtaKey === undefined) delete process.env.VIGIL_OTA_DEPLOY_KEY; else process.env.VIGIL_OTA_DEPLOY_KEY = prevOtaKey;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Mobile APK GitHub proxy parses build-android-apk.yml release body and proxies asset with Bearer token", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vigil-mobile-gh-"));
  const prevIgnore = process.env.VIGIL_IGNORE_DOTENV;
  const prevBoot = process.env.VIGIL_AUTO_BOOTSTRAP;
  const prevMysqlDb = process.env.MYSQL_DATABASE;
  const prevMysqlUser = process.env.MYSQL_USER;
  const prevGhTok = process.env.VIGIL_GITHUB_OTA_TOKEN;

  process.env.VIGIL_IGNORE_DOTENV = "1";
  process.env.VIGIL_AUTO_BOOTSTRAP = "1";
  process.env.VIGIL_GITHUB_OTA_TOKEN = "ghp_test_secret_token_never_leak";
  delete process.env.MYSQL_DATABASE;
  delete process.env.MYSQL_USER;

  const proxiedApk = Buffer.from("PK\x03\x04PRIVATE-GH-ASSET-APK-1.0.54");
  const seenAuth = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    const u = String(url);
    if (u === "https://api.github.com/repos/aiefbspl/nvr/releases/tags/mobile-flutter") {
      seenAuth.push(opts?.headers?.Authorization || "");
      return new Response(
        JSON.stringify({
          tag_name: "mobile-flutter",
          body: "### ABSNet NVR Android App\n- Version: v1.0.54+55\n- Source Branch: `mobile-flutter`",
          assets: [
            {
              name: "ABSNet-NVR-Android.apk",
              size: proxiedApk.length,
              url: "https://api.github.com/repos/aiefbspl/nvr/releases/assets/999",
              browser_download_url: "https://github.com/aiefbspl/nvr/releases/download/mobile-flutter/ABSNet-NVR-Android.apk",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u === "https://api.github.com/repos/aiefbspl/nvr/releases/assets/999") {
      seenAuth.push(opts?.headers?.Authorization || "");
      return new Response(proxiedApk, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    }
    return origFetch(url, opts);
  };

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
    const ports = await app.start();
    const base = `http://127.0.0.1:${ports.httpPort}`;

    const verRes = await origFetch(`${base}/api/nvr/mobile/version?channel=app`);
    assert.equal(verRes.status, 200);
    const verTxt = await verRes.text();
    assert.ok(!verTxt.includes("ghp_test_secret_token_never_leak"));
    const ver = JSON.parse(verTxt);
    assert.equal(ver.latest_version, "1.0.54");
    assert.equal(ver.build_number, 55);
    assert.equal(ver.download_url, `${base}/api/nvr/mobile/download`);

    const dlRes = await origFetch(`${base}/api/nvr/mobile/download`);
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers.get("content-type"), "application/vnd.android.package-archive");
    assert.deepEqual(Buffer.from(await dlRes.arrayBuffer()), proxiedApk);
    assert.deepEqual(seenAuth, [
      "Bearer ghp_test_secret_token_never_leak",
      "Bearer ghp_test_secret_token_never_leak",
    ]);
  } finally {
    globalThis.fetch = origFetch;
    await app.stop();
    if (prevIgnore === undefined) delete process.env.VIGIL_IGNORE_DOTENV; else process.env.VIGIL_IGNORE_DOTENV = prevIgnore;
    if (prevBoot === undefined) delete process.env.VIGIL_AUTO_BOOTSTRAP; else process.env.VIGIL_AUTO_BOOTSTRAP = prevBoot;
    if (prevMysqlDb === undefined) delete process.env.MYSQL_DATABASE; else process.env.MYSQL_DATABASE = prevMysqlDb;
    if (prevMysqlUser === undefined) delete process.env.MYSQL_USER; else process.env.MYSQL_USER = prevMysqlUser;
    if (prevGhTok === undefined) delete process.env.VIGIL_GITHUB_OTA_TOKEN; else process.env.VIGIL_GITHUB_OTA_TOKEN = prevGhTok;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
