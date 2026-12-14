import crypto from "node:crypto";
import { buildIsapiDoorControl, buildIsapiFaceRecordPayload, buildIsapiUserUpsertPayload, buildOnvifProfileCDoorCommand } from "../../gateways/isapi-onvif-adapter.js";
import { appendAuditEntry } from "../../security/audit-chain.js";

/**
 * Access Control (ACS), Biometric Credential Sync Outbox, Anti-Passback (Area & Route),
 * Multi-Card & First-Card Authentication, Remote Door Control, and Event Linkage Engine.
 */
export function createAccessControlService({ store, deviceFleet, isupGateway = null }) {
  const multiCardBuffer = new Map(); // doorId -> [{ personId, ts }]
  const firstCardActivatedDoors = new Set();

  function enqueueSync(orgId, deviceId, operation, payload) {
    const item = {
      id: store.state.device_sync_queue.length + 1,
      org_id: orgId,
      device_id: deviceId,
      operation,
      payload_json: payload,
      attempts: 0,
      next_retry_at: new Date().toISOString(),
      status: "pending",
      last_error: "",
      created_at: new Date().toISOString(),
    };
    store.state.device_sync_queue.push(item);
    return item;
  }

  function flushSyncQueue(orgId = "") {
    const dispatched = [];
    for (const item of store.state.device_sync_queue) {
      if (orgId && item.org_id !== orgId) continue;
      if (item.status !== "pending") continue;
      const dev = store.state.devices.find((d) => d.id === item.device_id);
      if (!dev) {
        item.status = "failed";
        item.last_error = "Target device removed";
        continue;
      }
      if (isupGateway) {
        const res = isupGateway.sendCommandToDevice(dev.device_uid, {
          command_type: item.operation,
          payload: item.payload_json,
          sync_id: item.id,
        });
        item.attempts += 1;
        if (res.sent) {
          item.status = "dispatched";
          dispatched.push(item.id);
        } else {
          item.last_error = res.reason;
        }
      }
    }
    store.markDirty("device_sync_queue");
    return { dispatchedCount: dispatched.length, dispatched };
  }

  function createPersonWithCredential(actor, {
    orgId = "",
    employeeNo,
    fullName,
    department = "",
    personType = "employee",
    isSupervisor = false,
    cardNo = "",
    pin = "",
    faceImageBase64 = "",
    fingerprintTemplate = "",
    syncDeviceIds = [],
  }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Operator/Owner role required to manage persons." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) {
      return { status: 403, error: "Cross-tenant person creation denied." };
    }
    const cleanEmp = String(employeeNo || "").trim();
    const cleanName = String(fullName || "").trim();
    if (!cleanEmp || !cleanName) return { status: 400, error: "employeeNo and fullName are required." };
    if (store.state.persons.some((p) => p.org_id === targetOrg && p.employee_no === cleanEmp)) {
      return { status: 409, error: `Employee '${cleanEmp}' already exists in this organization.` };
    }

    const person = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      employee_no: cleanEmp,
      full_name: cleanName,
      department: String(department || ""),
      person_type: personType,
      is_supervisor: Boolean(isSupervisor),
      valid_from: new Date().toISOString(),
      valid_until: "2037-12-31T23:59:59Z",
      status: "active",
      created_at: new Date().toISOString(),
    };
    store.state.persons.push(person);

    const addCred = (credType, credIdentifier, secretVal) => {
      if (!secretVal) return;
      store.state.person_credentials.push({
        id: crypto.randomUUID(),
        org_id: targetOrg,
        person_id: person.id,
        cred_type: credType,
        cred_identifier: credIdentifier,
        secret_payload_enc: store.vault.encryptSecret(secretVal),
        sync_status: "pending",
        created_at: new Date().toISOString(),
      });
    };
    addCred("card", cardNo ? `****${String(cardNo).slice(-4)}` : "", cardNo);
    addCred("pin", "pin", pin);
    addCred("face_template", "fdid-1", faceImageBase64);
    addCred("fingerprint_template", "fp-1", fingerprintTemplate);

    // Queue ISAPI UserInfo/Face pushes down to org ACS / Attendance devices
    const targetDevices = (Array.isArray(syncDeviceIds) && syncDeviceIds.length > 0)
      ? store.state.devices.filter((d) => syncDeviceIds.includes(d.id) && d.org_id === targetOrg)
      : store.state.devices.filter((d) => d.org_id === targetOrg && ["access_controller", "vdp_door_station", "attendance_terminal"].includes(d.device_category));

    for (const dev of targetDevices) {
      enqueueSync(targetOrg, dev.id, "upsert_user", buildIsapiUserUpsertPayload(person, cardNo));
      if (faceImageBase64) {
        enqueueSync(targetOrg, dev.id, "upsert_face", buildIsapiFaceRecordPayload(person.employee_no));
      }
    }

    store.markDirty("persons");
    store.markDirty("person_credentials");
    if (targetDevices.length > 0) store.markDirty("device_sync_queue");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "person_create", targetRef: cleanEmp, outcome: "success" });
    return { status: 201, data: { ok: true, person, queuedSyncCount: store.state.device_sync_queue.filter((q) => q.org_id === targetOrg && q.status === "pending").length } };
  }

  function createDoor(actor, {
    orgId = "",
    deviceId,
    doorIndex = 1,
    doorName,
    doorMode = "normal",
    multiCardCount = 1,
    firstCardEnabled = false,
    sipExtension = "",
  }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions." };
    }
    const dev = store.state.devices.find((d) => d.id === deviceId && store.assertRecordScope(d, actor));
    if (!dev) return { status: 404, error: "Controller/VDP device not found." };
    if (orgId && orgId !== dev.org_id) {
      return { status: 403, error: "Door organization must match the parent device organization." };
    }
    const door = {
      id: crypto.randomUUID(),
      org_id: dev.org_id,
      device_id: dev.id,
      door_index: Number(doorIndex || 1),
      door_name: String(doorName || `Door ${doorIndex}`),
      door_mode: doorMode,
      multi_card_count: Math.max(1, Number(multiCardCount || 1)),
      first_card_enabled: Boolean(firstCardEnabled),
      sip_extension: String(sipExtension || ""),
    };
    store.state.access_doors.push(door);
    store.markDirty("access_doors");
    appendAuditEntry(store, { orgId: door.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "door_create", targetRef: door.door_name, outcome: "success" });
    return { status: 201, data: { ok: true, door } };
  }

  function configureAntiPassbackZone(actor, { orgId = "", siteId = null, zoneMode = "area", rules = {} }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) return { status: 403, error: "Cross-tenant denied." };
    const zone = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      site_id: siteId,
      zone_mode: zoneMode,
      rules_json: rules,
      forgive_cron: "0 3 * * *",
    };
    store.state.anti_passback_zones.push(zone);
    store.markDirty("anti_passback_zones");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "apb_zone_create", targetRef: zone.id, outcome: "success" });
    return { status: 201, data: { ok: true, zone } };
  }

  function forgiveAntiPassback(actor, { personId = "", zoneId = "" }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions." };
    }
    const scope = store.getAccessibleOrgIds(actor);
    store.state.anti_passback_states = store.state.anti_passback_states.filter((st) => {
      if (scope !== null && !scope.has(st.org_id)) return true;
      if (personId && st.person_id !== personId) return true;
      if (zoneId && st.zone_id !== zoneId) return true;
      return false;
    });
    store.markDirty("anti_passback_states");
    appendAuditEntry(store, { orgId: actor.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "apb_forgive", targetRef: personId || zoneId || "all", outcome: "success" });
    return { status: 200, data: { ok: true } };
  }

  function createLinkageRule(actor, { orgId = "", ruleName, sourceDeviceId = null, eventMatch, actions }, ip = "") {
    if (!["super_admin", "partner_admin", "org_owner", "operator"].includes(actor.role)) {
      return { status: 403, error: "Insufficient permissions." };
    }
    const targetOrg = orgId || actor.org_id;
    if (!store.assertRecordScope({ org_id: targetOrg }, actor)) return { status: 403, error: "Forbidden." };
    if (sourceDeviceId) {
      const srcDev = store.state.devices.find((d) => d.id === sourceDeviceId);
      if (!srcDev || srcDev.org_id !== targetOrg) {
        return { status: 403, error: "Source device does not belong to target organization." };
      }
    }
    const actionList = Array.isArray(actions) ? actions : [];
    for (const act of actionList) {
      if (act?.device_id) {
        const tgtDev = store.state.devices.find((d) => d.id === act.device_id || d.device_uid === act.device_id);
        if (!tgtDev || tgtDev.org_id !== targetOrg) {
          return { status: 403, error: "Linkage action target device does not belong to target organization." };
        }
      }
    }
    const rule = {
      id: crypto.randomUUID(),
      org_id: targetOrg,
      rule_name: String(ruleName || "Security Linkage"),
      source_device_id: sourceDeviceId,
      event_match_json: eventMatch || {},
      actions_json: actionList,
      enabled: true,
      created_at: new Date().toISOString(),
    };
    store.state.event_linkage_rules.push(rule);
    store.markDirty("event_linkage_rules");
    appendAuditEntry(store, { orgId: targetOrg, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "linkage_rule_create", targetRef: rule.id, outcome: "success" });
    return { status: 201, data: { ok: true, rule } };
  }

  function evaluateLinkageRules(orgId, deviceId, eventObj) {
    const executed = [];
    const rules = store.state.event_linkage_rules.filter(
      (r) => r.org_id === orgId && r.enabled && (!r.source_device_id || r.source_device_id === deviceId)
    );
    for (const rule of rules) {
      const m = rule.event_match_json || {};
      if (m.event_category && m.event_category !== eventObj.event_category) continue;
      if (m.outcome && m.outcome !== eventObj.outcome) continue;
      if (m.minor_code !== undefined && Number(m.minor_code) !== Number(eventObj.minor_code)) continue;

      for (const act of rule.actions_json || []) {
        if (act.device_id && isupGateway) {
          const tgtDev = store.state.devices.find((d) => d.id === act.device_id || d.device_uid === act.device_id);
          if (!tgtDev || tgtDev.org_id !== orgId) continue;
          isupGateway.sendCommandToDevice(tgtDev.device_uid || act.device_id, { command_type: act.type, payload: act, triggered_by: rule.id });
        }
        executed.push({ ruleId: rule.id, ruleName: rule.rule_name, action: act });
      }
      appendAuditEntry(store, { orgId, action: "linkage_triggered", targetRef: rule.id, outcome: "success", details: { ruleName: rule.rule_name, actions: rule.actions_json } });
    }
    return executed;
  }

  /**
   * Evaluate physical access/attendance swipe with Anti-Passback (Area/Route),
   * First-Card Normal, and Multi-Card N-of-M validation + Linkage triggers.
   */
  function evaluateAccessSwipe({ deviceId, doorId, personId, verifyMode = "card", direction = "in", occurredAt = new Date().toISOString() }) {
    const door = store.state.access_doors.find((d) => d.id === doorId);
    const person = store.state.persons.find((p) => p.id === personId);
    if (!door || !person || person.status !== "active") {
      return { granted: false, reason: "Invalid door or inactive person" };
    }
    if (door.door_mode === "always_closed") {
      return { granted: false, reason: "Door is in Always-Closed lockdown mode" };
    }

    // 1. First-Card Normal policy
    if (door.first_card_enabled && !firstCardActivatedDoors.has(door.id)) {
      if (!person.is_supervisor) {
        return recordAndReturn("denied", "First-Card Normal requires supervisor swipe first");
      }
      firstCardActivatedDoors.add(door.id);
    }

    // 2. Anti-Passback Zones (Area + Route)
    for (const zone of store.state.anti_passback_zones.filter((z) => z.org_id === door.org_id)) {
      const rules = zone.rules_json || {};
      const stateIdx = store.state.anti_passback_states.findIndex((s) => s.zone_id === zone.id && s.person_id === person.id);
      const prevState = stateIdx >= 0 ? store.state.anti_passback_states[stateIdx] : null;

      if (zone.zone_mode === "area" && Array.isArray(rules.door_ids) && rules.door_ids.includes(door.id)) {
        if (prevState && prevState.last_direction === direction) {
          return recordAndReturn("denied", `Anti-Passback violation: duplicate '${direction}' swipe`);
        }
        const nextRec = { org_id: door.org_id, zone_id: zone.id, person_id: person.id, last_direction: direction, last_door_id: door.id, updated_at: occurredAt };
        if (stateIdx >= 0) store.state.anti_passback_states[stateIdx] = nextRec;
        else store.state.anti_passback_states.push(nextRec);
        store.markDirty("anti_passback_states");
      } else if (zone.zone_mode === "route" && Array.isArray(rules.sequence) && rules.sequence.includes(door.id)) {
        const expectedIdx = prevState ? (prevState.route_step + 1) % rules.sequence.length : 0;
        if (rules.sequence[expectedIdx] !== door.id) {
          return recordAndReturn("denied", `Route Anti-Passback violation: expected door step ${expectedIdx + 1}`);
        }
        const nextRec = { org_id: door.org_id, zone_id: zone.id, person_id: person.id, route_step: expectedIdx, last_door_id: door.id, updated_at: occurredAt };
        if (stateIdx >= 0) store.state.anti_passback_states[stateIdx] = nextRec;
        else store.state.anti_passback_states.push(nextRec);
        store.markDirty("anti_passback_states");
      }
    }

    // 3. Multi-Card N-of-M Authentication
    if (door.multi_card_count > 1) {
      const nowMs = Date.now();
      const windowEntries = (multiCardBuffer.get(door.id) || []).filter((e) => nowMs - e.ts < 30_000);
      if (!windowEntries.some((e) => e.personId === person.id)) {
        windowEntries.push({ personId: person.id, ts: nowMs });
      }
      multiCardBuffer.set(door.id, windowEntries);
      if (windowEntries.length < door.multi_card_count) {
        return {
          granted: false,
          pendingMultiCard: true,
          collected: windowEntries.length,
          required: door.multi_card_count,
          reason: `Multi-Card auth (${windowEntries.length}/${door.multi_card_count} verified)`,
        };
      }
      multiCardBuffer.delete(door.id);
    }

    return recordAndReturn("granted", "Access granted");

    function recordAndReturn(outcome, reason) {
      const dev = store.state.devices.find((d) => d.id === (deviceId || door.device_id));
      const cat = dev?.device_category === "attendance_terminal" ? "attendance" : "access";
      const maxId = store.state.acs_attendance_events.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0);
      const ev = {
        id: maxId + 1,
        org_id: door.org_id,
        device_id: door.device_id,
        door_id: door.id,
        person_id: person.id,
        event_category: cat,
        major_code: 5,
        minor_code: outcome === "granted" ? 1 : 9,
        verify_mode: verifyMode,
        outcome,
        occurred_at: occurredAt,
        payload_json: { direction, reason, employee_no: person.employee_no },
      };
      store.state.acs_attendance_events.unshift(ev);
      store.markDirty("acs_attendance_events");
      const linkageTriggered = evaluateLinkageRules(door.org_id, door.device_id, ev);
      return { granted: outcome === "granted", reason, event: ev, linkageTriggered };
    }
  }

  function remoteUnlockDoor(actor, doorId, meta = {}, ip = "") {
    const door = store.state.access_doors.find((d) => d.id === doorId);
    if (!door) return { status: 404, error: "Door not found." };
    const dev = store.state.devices.find((d) => d.id === door.device_id);
    if (!dev) return { status: 404, error: "Controller device not found." };
    if (!deviceFleet.userHasDevicePermission(actor, dev, "can_unlock_door")) {
      appendAuditEntry(store, { orgId: door.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "door_unlock_denied", targetRef: door.door_name, outcome: "denied" });
      return { status: 403, error: "Door unlock permission required." };
    }
    const protocolCmd = dev.protocol === "onvif_ac"
      ? { format: "onvif", soap: buildOnvifProfileCDoorCommand(door.door_index, true) }
      : { format: "isapi", ...buildIsapiDoorControl(door.door_index, meta.cmd || "open") };

    const dispatchRes = isupGateway ? isupGateway.sendCommandToDevice(dev.device_uid, { command_type: "door_control", ...protocolCmd }) : { sent: false };
    const ev = {
      id: store.state.acs_attendance_events.length + 1,
      org_id: door.org_id,
      device_id: dev.id,
      door_id: door.id,
      person_id: null,
      event_category: "access",
      major_code: 5,
      minor_code: 102,
      verify_mode: meta.via || "remote_unlock",
      outcome: "granted",
      occurred_at: new Date().toISOString(),
      payload_json: { actorEmail: actor.email, via: meta.via || "portal", dispatchedLive: dispatchRes.sent },
    };
    store.state.acs_attendance_events.unshift(ev);
    store.markDirty("acs_attendance_events");
    appendAuditEntry(store, { orgId: door.org_id, actorUserId: actor.id, actorEmail: actor.email, actorIp: ip, action: "door_remote_unlock", targetRef: door.door_name, outcome: "success", details: { dispatchedLive: dispatchRes.sent, via: meta.via || "portal" } });
    return { status: 200, data: { ok: true, door: door.door_name, dispatchedLive: dispatchRes.sent, protocolCmd, event: ev } };
  }

  return {
    enqueueSync,
    flushSyncQueue,
    createPersonWithCredential,
    createDoor,
    configureAntiPassbackZone,
    forgiveAntiPassback,
    createLinkageRule,
    evaluateLinkageRules,
    evaluateAccessSwipe,
    remoteUnlockDoor,
  };
}
