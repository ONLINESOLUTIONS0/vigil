import crypto from "node:crypto";
import { appendAuditEntry } from "../../security/audit-chain.js";
import { neutralizeCsvCell } from "../../security/http-security.js";

function parseHmToMins(hm) {
  const [h, m] = String(hm || "09:00").split(":").map(Number);
  return (h || 0) * 60 + (m || 0);
}

/**
 * Biometric Time & Attendance Engine: shift templates, punch ingestion,
 * late/early/overtime calculation, and formula-safe CSV payroll export.
 */
export function createAttendanceService({ store }) {
  function createShift(actor, {
    orgId = "",
    shiftName,
    startTime = "09:00",
    endTime = "18:00",
    graceLateMins = 15,
    earlyLeaveMins = 10,
    breakMins = 60,
    workDaysMask = 62,
  }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions to define shifts." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) return { status: 403, error: "Forbidden." };
    const shift = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      shift_name: String(shiftName || "General Shift"),
      start_time: startTime,
      end_time: endTime,
      grace_late_mins: Number(graceLateMins ?? 15),
      early_leave_mins: Number(earlyLeaveMins ?? 10),
      break_mins: Number(breakMins ?? 60),
      work_days_mask: Number(workDaysMask ?? 62),
    };
    store.state.attendance_shifts.push(shift);
    store.markDirty("attendance_shifts");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "shift_create", targetRef: shift.id, outcome: "success" });
    return { status: 201, data: { ok: true, shift } };
  }

  function computeDailyReport(orgId, { dateStr = new Date().toISOString().slice(0, 10), shiftId = "" } = {}) {
    const persons = store.state.persons.filter((p) => p.org_id === orgId && p.status === "active");
    const shift =
      store.state.attendance_shifts.find((s) => s.org_id === orgId && (!shiftId || s.id === shiftId)) ||
      { shift_name: "Default 09:00-18:00", start_time: "09:00", end_time: "18:00", grace_late_mins: 15, early_leave_mins: 10, break_mins: 60 };

    const shiftStartMins = parseHmToMins(shift.start_time);
    const shiftEndMins = parseHmToMins(shift.end_time);
    const expectedNetMins = Math.max(0, shiftEndMins - shiftStartMins - Number(shift.break_mins || 0));

    const events = store.state.acs_attendance_events.filter(
      (e) =>
        e.org_id === orgId &&
        e.outcome === "granted" &&
        e.person_id &&
        (e.event_category === "attendance" || e.event_category === "access") &&
        String(e.occurred_at || "").startsWith(dateStr)
    );

    const rows = [];
    for (const p of persons) {
      const punches = events
        .filter((e) => e.person_id === p.id)
        .map((e) => ({ ts: Date.parse(e.occurred_at), iso: e.occurred_at, verifyMode: e.verify_mode }))
        .filter((x) => Number.isFinite(x.ts))
        .sort((a, b) => a.ts - b.ts);

      if (punches.length === 0) {
        rows.push({
          employeeNo: p.employee_no,
          fullName: p.full_name,
          department: p.department,
          date: dateStr,
          shiftName: shift.shift_name,
          firstIn: "",
          lastOut: "",
          punchCount: 0,
          workedMins: 0,
          lateMins: 0,
          earlyLeaveMins: 0,
          overtimeMins: 0,
          status: "absent",
        });
        continue;
      }

      const first = new Date(punches[0].ts);
      const last = new Date(punches[punches.length - 1].ts);
      const firstMinsUtc = first.getUTCHours() * 60 + first.getUTCMinutes();
      const lastMinsUtc = last.getUTCHours() * 60 + last.getUTCMinutes();

      const lateMins = firstMinsUtc > shiftStartMins + shift.grace_late_mins ? firstMinsUtc - shiftStartMins : 0;
      const earlyLeaveMins = punches.length > 1 && lastMinsUtc < shiftEndMins - shift.early_leave_mins ? shiftEndMins - lastMinsUtc : 0;
      const rawSpanMins = punches.length > 1 ? Math.round((last.getTime() - first.getTime()) / 60_000) : 0;
      const workedMins = punches.length > 1 ? Math.max(0, rawSpanMins - (rawSpanMins > 300 ? Number(shift.break_mins || 0) : 0)) : 0;
      const overtimeMins = Math.max(0, workedMins - expectedNetMins);

      let status = "present";
      if (punches.length === 1) status = "missing_out";
      else if (lateMins > 0) status = "late";
      else if (earlyLeaveMins > 0) status = "early_leave";

      rows.push({
        employeeNo: p.employee_no,
        fullName: p.full_name,
        department: p.department,
        date: dateStr,
        shiftName: shift.shift_name,
        firstIn: punches[0].iso,
        lastOut: punches.length > 1 ? punches[punches.length - 1].iso : "",
        punchCount: punches.length,
        workedMins,
        lateMins,
        earlyLeaveMins,
        overtimeMins,
        status,
      });
    }
    return { date: dateStr, shift: shift.shift_name, rows };
  }

  function exportDailyCsv(orgId, opts = {}) {
    const rep = computeDailyReport(orgId, opts);
    const lines = ["EmployeeNo,FullName,Department,Date,Shift,FirstIn,LastOut,WorkedMins,LateMins,EarlyLeaveMins,OvertimeMins,Status"];
    for (const r of rep.rows) {
      lines.push(
        [
          neutralizeCsvCell(r.employeeNo),
          neutralizeCsvCell(r.fullName),
          neutralizeCsvCell(r.department),
          neutralizeCsvCell(r.date),
          neutralizeCsvCell(r.shiftName),
          neutralizeCsvCell(r.firstIn),
          neutralizeCsvCell(r.lastOut),
          neutralizeCsvCell(r.workedMins),
          neutralizeCsvCell(r.lateMins),
          neutralizeCsvCell(r.earlyLeaveMins),
          neutralizeCsvCell(r.overtimeMins),
          neutralizeCsvCell(r.status),
        ].join(",")
      );
    }
    return lines.join("\n");
  }

  return {
    createShift,
    computeDailyReport,
    exportDailyCsv,
  };
}
