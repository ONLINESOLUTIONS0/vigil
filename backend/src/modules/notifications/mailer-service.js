import crypto from "node:crypto";
import net from "node:net";
import tls from "node:tls";

function sanitizeHeaderVal(val) {
  return String(val || "").replace(/[\r\n]+/g, " ").trim();
}

function readSmtpResponse(socket, timeoutMs = 12_000) {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("SMTP response timed out"));
    }, timeoutMs);

    const onData = (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      // Keep last incomplete segment
      const trailing = lines.pop();
      for (const line of lines) {
        if (/^\d{3} /.test(line)) {
          cleanup();
          resolve({ code: Number(line.slice(0, 3)), raw: `${lines.join("\n")}\n${line}`.trim() });
          return;
        }
      }
      buffer = trailing || "";
    };
    const onErr = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error("SMTP connection closed unexpectedly"));
    };
    function cleanup() {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", onErr);
      socket.off("close", onClose);
    }
    socket.on("data", onData);
    socket.on("error", onErr);
    socket.on("close", onClose);
  });
}

async function sendSmtpCmd(socket, cmd, expectedCodes) {
  socket.write(`${cmd}\r\n`);
  const resp = await readSmtpResponse(socket);
  const valid = Array.isArray(expectedCodes) ? expectedCodes : [expectedCodes];
  if (!valid.includes(resp.code)) {
    throw new Error(`SMTP error (${resp.code}): ${resp.raw}`);
  }
  return resp;
}

export async function sendRawSmtpMail({
  host,
  port = 587,
  secure = "starttls",
  user = "",
  pass = "",
  fromEmail,
  fromName = "Vigil Portal",
  to,
  subject,
  text,
}) {
  const cleanHost = String(host || "").trim();
  const cleanFrom = sanitizeHeaderVal(fromEmail);
  const cleanTo = sanitizeHeaderVal(to);
  if (!cleanHost || !cleanFrom || !cleanTo) {
    throw new Error("SMTP host, fromEmail, and recipient email are required.");
  }
  const numPort = Number(port || 587);
  const rawMode = String(secure || (numPort === 465 ? "tls" : "starttls")).toLowerCase();
  const mode = rawMode === "tls" && numPort !== 465 ? "starttls" : rawMode;
  const effectivePass = /(^|\.)(gmail|googlemail)\.com$/i.test(cleanHost)
    ? String(pass || "").replace(/\s+/g, "")
    : String(pass || "");

  let sock = await new Promise((resolve, reject) => {
    const s = mode === "tls"
      ? tls.connect({ host: cleanHost, port: numPort, servername: cleanHost, minVersion: "TLSv1.2" }, () => resolve(s))
      : net.connect({ host: cleanHost, port: numPort }, () => resolve(s));
    s.once("error", reject);
  });

  try {
    const greet = await readSmtpResponse(sock);
    if (greet.code !== 220) throw new Error(`SMTP greeting failed (${greet.code}): ${greet.raw}`);

    const ehloHost = sanitizeHeaderVal(process.env.VIGIL_PUBLIC_HOST || "vigil-portal.local").replace(/[^a-zA-Z0-9.-]/g, "") || "localhost";
    await sendSmtpCmd(sock, `EHLO ${ehloHost}`, 250);

    if (mode === "starttls") {
      await sendSmtpCmd(sock, "STARTTLS", 220);
      sock = await new Promise((resolve, reject) => {
        const ts = tls.connect({ socket: sock, servername: cleanHost, minVersion: "TLSv1.2" }, () => resolve(ts));
        ts.once("error", reject);
      });
      await sendSmtpCmd(sock, `EHLO ${ehloHost}`, 250);
    }

    if (user && effectivePass) {
      const resp = await sendSmtpCmd(sock, "AUTH LOGIN", [334, 235]);
      if (resp.code === 334) {
        await sendSmtpCmd(sock, Buffer.from(String(user), "utf8").toString("base64"), 334);
        await sendSmtpCmd(sock, Buffer.from(effectivePass, "utf8").toString("base64"), 235);
      }
    }

    await sendSmtpCmd(sock, `MAIL FROM:<${cleanFrom}>`, 250);
    await sendSmtpCmd(sock, `RCPT TO:<${cleanTo}>`, [250, 251]);
    await sendSmtpCmd(sock, "DATA", 354);

    const msgId = `<${crypto.randomUUID()}@${ehloHost}>`;
    const bodyLines = String(text || "")
      .replace(/\r?\n/g, "\r\n")
      .replace(/^\./gm, "..");
    const mimeMsg = [
      `From: "${sanitizeHeaderVal(fromName).replace(/"/g, "'")}" <${cleanFrom}>`,
      `To: <${cleanTo}>`,
      `Subject: ${sanitizeHeaderVal(subject)}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: ${msgId}`,
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: 8bit",
      "",
      bodyLines,
      ".",
    ].join("\r\n");

    const dataResp = await sendSmtpCmd(sock, mimeMsg, 250);
    try { await sendSmtpCmd(sock, "QUIT", 221); } catch {}
    return { ok: true, messageId: msgId, response: dataResp.raw };
  } finally {
    try { sock.destroy(); } catch {}
  }
}

export function createMailerService({ store, transportImpl = sendRawSmtpMail }) {
  function getEffectiveConfig() {
    const bs = store.state.billing_settings || {};
    const cp = store.state.company_profile || {};
    const host = String(bs.smtp_host || process.env.SMTP_HOST || "").trim();
    const port = Number(bs.smtp_port || process.env.SMTP_PORT || 587);
    const secure = String(bs.smtp_secure || process.env.SMTP_SECURE || (port === 465 ? "tls" : "starttls")).toLowerCase();
    const user = String(bs.smtp_user || process.env.SMTP_USER || "").trim();
    const pass = bs.smtp_pass_enc
      ? store.vault.decryptSecret(bs.smtp_pass_enc)
      : String(process.env.SMTP_PASS || "").trim();
    const fromEmail = String(bs.smtp_from_email || process.env.SMTP_FROM || cp.supportEmail || user || "").trim();
    const fromName = String(bs.smtp_from_name || cp.name || "Vigil Portal").trim();
    return { host, port, secure, user, pass, fromEmail, fromName };
  }

  function isConfigured() {
    const bs = store.state.billing_settings || {};
    if (bs.email_enabled === false) return false;
    const cfg = getEffectiveConfig();
    return Boolean(cfg.host && cfg.fromEmail);
  }

  async function sendMail({ to, subject, text, ignoreEnabledFlag = false }) {
    const bs = store.state.billing_settings || {};
    if (!ignoreEnabledFlag && bs.email_enabled === false) {
      return { sent: false, skipped: true, reason: "Email (SMTP) channel is disabled in Notifications & Channels." };
    }
    const cfg = getEffectiveConfig();
    if (!cfg.host || !cfg.fromEmail) {
      return { sent: false, skipped: true, reason: "SMTP is not configured. Save SMTP host, port, and sender email first." };
    }
    const res = await transportImpl({
      ...cfg,
      to,
      subject,
      text,
    });
    return { sent: true, ...res };
  }

  async function sendOtpEmail(email, otpCode, purpose = "verify") {
    const label = purpose === "reset" ? "Password Reset" : "Account Verification";
    return sendMail({
      to: email,
      subject: `Vigil Portal ${label} Code: ${otpCode}`,
      text: [
        `Your Vigil Portal ${label} verification code is: ${otpCode}`,
        "",
        "This code expires in 10 minutes. If you did not request this code, please ignore this email.",
      ].join("\n"),
    });
  }

  async function sendOrderInvoiceEmail(order) {
    if (!order?.customer_email) return { sent: false, skipped: true };
    const cp = store.state.company_profile || {};
    const cur = order.currency || "INR";
    const fmt = (m) => `${cur} ${(Number(m || 0) / (["JPY", "KRW", "VND"].includes(cur) ? 1 : 100)).toFixed(2)}`;
    const lines = [
      `Thank you for activating your Vigil license with ${cp.name || "Vigil Security Systems"}.`,
      "",
      `Order Number    : ${order.order_number}`,
      `Device UID      : ${order.device_uid}`,
      `Plan            : ${order.plan_name || order.plan_code}`,
      `Channels        : ${order.channel_count || order.entitlements_json?.vms_channels || 32} CH`,
      `Base Fee        : ${fmt(order.base_installation_minor || 0)}`,
      `Channel Charges : ${fmt(order.channel_charge_minor || 0)}`,
      ...(Number(order.tax_minor || 0) > 0 ? [`GST / Tax (${order.tax_rate_pct || 0}%) : ${fmt(order.tax_minor)}`] : []),
      `Total Paid      : ${fmt(order.amount_minor)}`,
      `Valid Until     : ${order.is_lifetime ? "Lifetime (Perpetual)" : (order.license_expires_at || "Active")}`,
      ...(order.tax_id ? [`Customer GSTIN  : ${order.tax_id}`] : []),
      "",
      "Your NVR / iVMS machine will sync automatically within seconds, or you can click Sync Online Status on your NVR.",
    ];
    return sendMail({
      to: order.customer_email,
      subject: `Invoice & License Activated · ${order.order_number} (${order.device_uid})`,
      text: lines.join("\n"),
    });
  }

  async function sendExpiryReminderEmail({ to, deviceUid, siteName = "", expiresAt, daysLeft, renewUrl = "" }) {
    if (!to) return { sent: false, skipped: true };
    return sendMail({
      to,
      subject: `License Renewal Notice: ${siteName || deviceUid} (${daysLeft} day(s) left)`,
      text: [
        `Your Vigil license for ${siteName || deviceUid} (${deviceUid}) expires on ${expiresAt}.`,
        `Remaining: ${daysLeft} day(s).`,
        ...(renewUrl ? ["", `Renew online here: ${renewUrl}`] : []),
      ].join("\n"),
    });
  }

  async function sendPaymentLinkEmail({ to, fullName = "", companyName = "", deviceUid = "", channelCount = 8, planName = "iVMS License", amountText = "", checkoutUrl }) {
    if (!to) return { sent: false, skipped: true, reason: "Customer email is missing." };
    const cp = store.state.company_profile || {};
    return sendMail({
      to,
      subject: `Complete Your Vigil iVMS / NVR Activation (${companyName || deviceUid || `${channelCount} CH`})`,
      text: [
        `Hello ${fullName || "Customer"},`,
        "",
        `Here is your pre-filled self-service activation link with ${cp.name || "Vigil Security Systems"}:`,
        checkoutUrl,
        "",
        `Plan      : ${planName}`,
        `Channels  : ${channelCount} Camera(s)`,
        ...(deviceUid ? [`Device UID: ${deviceUid}`] : []),
        ...(amountText ? [`Estimate  : ${amountText}`] : []),
        "",
        "Click the link above to review the itemized quote and complete online payment activation.",
      ].join("\n"),
    });
  }

  async function sendDeviceHealthAlertEmail({ to, deviceUid, siteName = "", alerts = [] }) {
    if (!to || !alerts.length) return { sent: false, skipped: true };
    return sendMail({
      to,
      subject: `Vigil Health Alert: ${siteName || deviceUid} (${alerts.map((a) => a.title).join(", ")})`,
      text: [
        `Vigil Portal detected a device health condition requiring attention:`,
        "",
        `Device UID : ${deviceUid}`,
        `Site Name  : ${siteName || deviceUid}`,
        `Checked At : ${new Date().toISOString()}`,
        "",
        "Alerts:",
        ...alerts.map((a) => `- ${a.title}: ${a.detail}`),
      ].join("\n"),
    });
  }

  return {
    getEffectiveConfig,
    isConfigured,
    sendMail,
    sendOtpEmail,
    sendOrderInvoiceEmail,
    sendExpiryReminderEmail,
    sendPaymentLinkEmail,
    sendDeviceHealthAlertEmail,
  };
}
