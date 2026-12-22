import { appendAuditEntry } from "../../security/audit-chain.js";

function resolveDeviceRecipientEmail(store, dev) {
  if (!dev) return "";
  const paidOrd = [...store.state.billing_orders]
    .reverse()
    .find((o) => (o.device_id === dev.id || o.device_uid === dev.device_uid) && o.customer_email);
  if (paidOrd?.customer_email) return paidOrd.customer_email;

  const reg = [...store.state.customer_registrations]
    .reverse()
    .find((r) => (r.device_id === dev.id || r.device_uid === dev.device_uid) && r.email);
  if (reg?.email) return reg.email;

  const owner = store.state.portal_users.find(
    (u) => u.org_id === dev.org_id && u.status === "active" && ["org_owner", "operator"].includes(u.role) && u.email
  );
  if (owner?.email) return owner.email;

  const bs = store.state.billing_settings || {};
  const cp = store.state.company_profile || {};
  return String(bs.alert_email_to || cp.supportEmail || "").trim();
}

function resolveOpsAlertEmail(store, dev = null) {
  const bs = store.state.billing_settings || {};
  const cp = store.state.company_profile || {};
  if (bs.alert_email_to) return String(bs.alert_email_to).trim();
  if (cp.supportEmail && !cp.supportEmail.endsWith(".local")) return String(cp.supportEmail).trim();
  if (dev) {
    const devEmail = resolveDeviceRecipientEmail(store, dev);
    if (devEmail) return devEmail;
  }
  return String(bs.smtp_from_email || cp.supportEmail || "").trim();
}

export function createNotificationMonitorService({ store, mailer, pushService = null }) {
  async function runExpiryReminderSweep({ originUrl = "", nowMs = Date.now(), actor = null, ip = "" } = {}) {
    const bs = store.state.billing_settings || {};
    if (bs.enable_expiry_reminders === false || !mailer?.isConfigured?.()) {
      return { checked: 0, sent: 0, skipped: true };
    }
    const cleanOrigin = String(originUrl || "").replace(/\/+$/, "");
    let checked = 0;
    let sent = 0;
    const sentDetails = [];

    for (const lic of store.state.licenses) {
      if (lic.license_mode !== "online_jwt" || lic.status !== "active") continue;
      if (lic.plan_code === "lifetime" || !lic.expires_at) continue;
      if (lic.deployment_mode === "non_commercial_hardware" || lic.entitlements_json?.non_commercial) continue;
      const expMs = Date.parse(lic.expires_at);
      if (!Number.isFinite(expMs)) continue;
      checked += 1;

      const msLeft = expMs - nowMs;
      if (msLeft < 0) continue;
      const daysLeft = Math.max(0, Math.ceil(msLeft / 86_400_000));
      let bucket = "";
      if (daysLeft <= 1) bucket = "1d";
      else if (daysLeft <= 7) bucket = "7d";
      else if (daysLeft <= 30) bucket = "30d";
      if (!bucket) continue;

      if (lic.last_reminder_bucket === bucket && lic.last_reminder_exp === lic.expires_at) {
        continue;
      }

      const dev = store.state.devices.find((d) => d.id === lic.device_id);
      if (!dev) continue;
      const to = resolveDeviceRecipientEmail(store, dev);
      if (!to) continue;

      const renewPath = `/activate?device_uid=${encodeURIComponent(dev.device_uid)}`;
      const renewUrl = cleanOrigin ? `${cleanOrigin}${renewPath}` : renewPath;
      try {
        const res = await mailer.sendExpiryReminderEmail({
          to,
          deviceUid: dev.device_uid,
          siteName: dev.telemetry_json?.site_name || dev.device_uid,
          expiresAt: String(lic.expires_at).slice(0, 10),
          daysLeft,
          renewUrl,
        });
        if (res?.sent) {
          lic.last_reminder_bucket = bucket;
          lic.last_reminder_exp = lic.expires_at;
          lic.last_reminder_sent_at = new Date(nowMs).toISOString();
          store.markDirty("licenses");
          sent += 1;
          sentDetails.push({ deviceUid: dev.device_uid, bucket, daysLeft, to });
          appendAuditEntry(store, {
            orgId: dev.org_id,
            actorUserId: actor?.id || null,
            actorEmail: actor?.email || "expiry-monitor",
            actorIp: ip,
            action: "expiry_reminder_sent",
            targetRef: dev.device_uid,
            outcome: "success",
            details: { bucket, daysLeft, to },
          });
        }
      } catch {}
    }

    return { checked, sent, skipped: false, sentDetails };
  }

  async function runHealthAlertSweep({ nowMs = Date.now(), actor = null, ip = "" } = {}) {
    const bs = store.state.billing_settings || {};
    const hasAltChannel = Boolean(
      pushService && (
        pushService.isTelegramConfigured?.()
        || pushService.isWebhookConfigured?.()
        || (pushService.isSmsConfigured?.() && bs.sms_alert_to)
        || (pushService.isWhatsappConfigured?.() && bs.whatsapp_alert_to)
        || (bs.fcm_enabled !== false && (store.state.push_tokens || []).length)
      )
    );
    if (bs.enable_health_alerts === false || (!mailer?.isConfigured?.() && !hasAltChannel)) {
      return { checked: 0, sent: 0, skipped: true };
    }
    const offlineMin = Math.max(1, Number(bs.offline_alert_minutes || 15));
    const diskThreshold = Math.max(50, Math.min(100, Number(bs.disk_alert_pct || 90)));
    const cpuThreshold = Math.max(50, Math.min(100, Number(bs.cpu_alert_pct || 95)));
    let checked = 0;
    let sent = 0;
    const sentDetails = [];

    for (const dev of store.state.devices) {
      checked += 1;
      const tel = dev.telemetry_json || {};
      const alerts = [];
      let dirtyDev = false;

      const lastHbMs = dev.last_heartbeat_at ? Date.parse(dev.last_heartbeat_at) : NaN;
      const isStaleOffline = Number.isFinite(lastHbMs) && nowMs - lastHbMs >= offlineMin * 60_000;
      if (isStaleOffline) {
        if (dev.online) {
          dev.online = false;
          dirtyDev = true;
        }
        if (!tel.offline_alert_sent) {
          const minsAgo = Math.round((nowMs - lastHbMs) / 60_000);
          alerts.push({
            key: "offline",
            title: "Device Offline",
            detail: `No heartbeat received for ${minsAgo} min (threshold ${offlineMin} min). Last seen ${dev.last_heartbeat_at}.`,
          });
        }
      }

      let resourceKey = "";
      if (dev.online && !isStaleOffline) {
        if (tel.offline_alert_sent && bs.enable_recovery_alerts !== false) {
          const recAlert = [{ key: "recovery", title: "Device Back Online", detail: `${tel.site_name || dev.device_uid} resumed heartbeats at ${dev.last_heartbeat_at}.` }];
          const recTo = mailer?.isConfigured?.() ? resolveOpsAlertEmail(store, dev) : "";
          if (recTo) {
            try { await mailer.sendDeviceHealthAlertEmail({ to: recTo, deviceUid: dev.device_uid, siteName: tel.site_name || dev.device_uid, alerts: recAlert }); } catch {}
          }
          if (pushService) {
            const recMsg = `✅ [Vigil] ${tel.site_name || dev.device_uid} (${dev.device_uid}) is BACK ONLINE.`;
            await pushService.dispatchTelegramAlert(recMsg);
            await pushService.dispatchSignedWebhook({ event: "device_recovery", device_uid: dev.device_uid, site_name: tel.site_name || dev.device_uid });
            if (bs.sms_alert_to) await pushService.dispatchSmsMessage({ to: bs.sms_alert_to, text: recMsg, purpose: "recovery" });
            if (bs.whatsapp_alert_to) await pushService.dispatchWhatsappMessage({ to: bs.whatsapp_alert_to, text: recMsg, purpose: "recovery" });
            await pushService.dispatchDeviceAlert(dev, { eventType: "recovery", title: "NVR Back Online", body: `${tel.site_name || dev.device_uid} is online again.` });
          }
          dev.telemetry_json = { ...(dev.telemetry_json || {}), offline_alert_sent: false, last_recovered_at: new Date(nowMs).toISOString() };
          dirtyDev = true;
          sent += 1;
          sentDetails.push({ deviceUid: dev.device_uid, alerts: ["recovery"], to: recTo || "push/webhook" });
          appendAuditEntry(store, { orgId: dev.org_id, actorUserId: actor?.id || null, actorEmail: actor?.email || "health-monitor", actorIp: ip, action: "health_recovery_sent", targetRef: dev.device_uid, outcome: "success" });
        }
        const diskPct = Number(tel.disk_used_pct || 0);
        const cpuPct = Number(tel.cpu_pct || 0);
        const parts = [];
        if (diskPct >= diskThreshold) {
          parts.push("disk");
          alerts.push({ key: "disk", title: `High Storage (${diskPct}%)`, detail: `Disk usage reached ${diskPct}% (threshold ${diskThreshold}%).` });
        }
        if (cpuPct >= cpuThreshold) {
          parts.push("cpu");
          alerts.push({ key: "cpu", title: `High CPU (${cpuPct}%)`, detail: `CPU usage reached ${cpuPct}% (threshold ${cpuThreshold}%).` });
        }
        resourceKey = parts.join("+");
        if (!resourceKey && tel.health_alert_key) {
          dev.telemetry_json = { ...tel, health_alert_key: "" };
          dirtyDev = true;
        }
      }

      if (alerts.length === 1 && alerts[0].key !== "offline" && resourceKey) {
        const prevAt = Number(tel.health_alert_at || 0);
        if (tel.health_alert_key === resourceKey && nowMs - prevAt < 6 * 3600_000) {
          alerts.length = 0;
        }
      } else if (resourceKey && tel.health_alert_key === resourceKey && nowMs - Number(tel.health_alert_at || 0) < 6 * 3600_000) {
        // Keep only non-resource alerts if resource alerts are inside cooldown window
        const filtered = alerts.filter((a) => a.key === "offline");
        alerts.length = 0;
        alerts.push(...filtered);
      }

      if (alerts.length) {
        let delivered = false;
        const to = mailer?.isConfigured?.() ? resolveOpsAlertEmail(store, dev) : "";
        if (to) {
          try {
            const res = await mailer.sendDeviceHealthAlertEmail({
              to,
              deviceUid: dev.device_uid,
              siteName: tel.site_name || dev.device_uid,
              alerts,
            });
            if (res?.sent) delivered = true;
          } catch {}
        }
        if (pushService) {
          const summaryTxt = alerts.map((a) => `${a.title}: ${a.detail}`).join(" | ");
          const fullMsg = `⚠️ [Vigil] ${tel.site_name || dev.device_uid} (${dev.device_uid}): ${summaryTxt}`;
          const tg = await pushService.dispatchTelegramAlert(fullMsg);
          const wh = await pushService.dispatchSignedWebhook({ event: "device_health_alert", device_uid: dev.device_uid, site_name: tel.site_name || dev.device_uid, alerts });
          const sm = bs.sms_alert_to ? await pushService.dispatchSmsMessage({ to: bs.sms_alert_to, text: fullMsg, purpose: "alert" }) : { sent: false };
          const wa = bs.whatsapp_alert_to ? await pushService.dispatchWhatsappMessage({ to: bs.whatsapp_alert_to, text: fullMsg, purpose: "alert" }) : { sent: false };
          const ps = await pushService.dispatchDeviceAlert(dev, { eventType: "offline", title: `NVR Alert: ${tel.site_name || dev.device_uid}`, body: summaryTxt });
          if (tg?.sent || wh?.sent || sm?.sent || wa?.sent || ps?.sent > 0) delivered = true;
        }
        if (delivered) {
          dev.telemetry_json = {
            ...(dev.telemetry_json || {}),
            ...(alerts.some((a) => a.key === "offline") ? { offline_alert_sent: true } : {}),
            ...(resourceKey ? { health_alert_key: resourceKey, health_alert_at: nowMs } : {}),
          };
          dirtyDev = true;
          sent += 1;
          sentDetails.push({ deviceUid: dev.device_uid, alerts: alerts.map((a) => a.key), to: to || "push/webhook" });
          appendAuditEntry(store, {
            orgId: dev.org_id,
            actorUserId: actor?.id || null,
            actorEmail: actor?.email || "health-monitor",
            actorIp: ip,
            action: "health_alert_sent",
            targetRef: dev.device_uid,
            outcome: "success",
            details: { alerts: alerts.map((a) => a.title), to: to || "push/webhook" },
          });
        }
      }

      if (dirtyDev) store.markDirty("devices");
    }

    return { checked, sent, skipped: false, sentDetails };
  }

  async function runAllChecks(opts = {}) {
    const expiry = await runExpiryReminderSweep(opts);
    const health = await runHealthAlertSweep(opts);
    return { expiry, health };
  }

  return {
    runExpiryReminderSweep,
    runHealthAlertSweep,
    runAllChecks,
  };
}
