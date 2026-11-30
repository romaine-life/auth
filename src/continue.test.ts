import { test } from "node:test";
import assert from "node:assert/strict";
import { AzureAccessError } from "./azure-access.js";
import {
  CONTINUE_REQUEST_ID,
  CONTINUE_SCHEMA_SQL,
  continueRequestJson,
  continueStatus,
  parseContinueRequest,
} from "./continue.js";
import { DeviceError, resolveAudience } from "./device-helpers.js";

const SESSION = "0f8e2c1a-5b7d-4e2f-9a31-6c4d8b2e7f10";

test("a request names its session and why, and takes no duration", () => {
  assert.deepEqual(parseContinueRequest({ reason: " land the  server first ", session: ` ${SESSION} ` }),
    { reason: "land the server first", session: SESSION });
  for (const body of [
    { reason: "x" },
    { reason: "x", session: "  " },
    { reason: "x", session: 42 },
    { reason: "x", session: "a b" },
    { reason: "x", session: "<script>" },
    { session: SESSION },
    { reason: "   ", session: SESSION },
    { reason: "x".repeat(501), session: SESSION },
    { reason: "x", session: SESSION, minutes: 60 },
    { reason: "x", session: SESSION, minutes: 0 },
  ]) {
    assert.throws(() => parseContinueRequest(body as Record<string, unknown>), AzureAccessError, JSON.stringify(body));
  }
});

test("a pending request lapses; an approved one never ends on its own", () => {
  const requestExpiresAt = new Date(1_800_000_000_000);
  const before = new Date(requestExpiresAt.getTime() - 1);
  const after = new Date(requestExpiresAt.getTime() + 365 * 24 * 3600 * 1000);
  assert.equal(continueStatus({ status: "pending", requestExpiresAt }, before), "pending");
  assert.equal(continueStatus({ status: "pending", requestExpiresAt }, requestExpiresAt), "expired");
  assert.equal(continueStatus({ status: "approved", requestExpiresAt }, after), "approved");
  assert.equal(continueStatus({ status: "denied", requestExpiresAt }, after), "denied");
});

test("what the machine reads back has no minutes and no grant end", () => {
  const row = {
    id: "cont_1", deviceName: "nelsonpc", session: SESSION, reason: "x", status: "approved",
    requestExpiresAt: new Date(1_800_000_000_000), decidedByEmail: "nelson@romaine.life",
  };
  assert.deepEqual(continueRequestJson(row, new Date(1_900_000_000_000)), {
    id: "cont_1", status: "approved", device: "nelsonpc", session: SESSION, reason: "x",
    requestExpiresAt: 1_800_000_000, decidedBy: "nelson@romaine.life",
  });
});

test("it is no grant: its table holds no duration or token, and no token audience names it", () => {
  for (const column of ["minutes", "grant_expires_at", "revoked_at", "token_count", "last_token_at"]) {
    assert.ok(!CONTINUE_SCHEMA_SQL.includes(`"${column}"`), column);
  }
  assert.throws(() => resolveAudience("continue"), (e: unknown) => e instanceof DeviceError && e.reason === "audience_not_allowed");
  assert.ok(CONTINUE_REQUEST_ID.test("cont_Ab-_9"));
  for (const id of ["bg_1", "aza_1", "cont_", "cont_<x>", "cont_" + "a".repeat(65)]) assert.ok(!CONTINUE_REQUEST_ID.test(id), id);
});
