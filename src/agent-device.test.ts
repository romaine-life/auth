import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AGENT_DEVICE_AUDIENCES,
  AGENT_SSH_LOGIN,
  agentDeviceName,
  agentRequestJson,
  agentRequestStatus,
  checkAgentAudience,
  checkAgentSshUser,
  checkNotAgentMachine,
  checkPersonalEnrollName,
  parseAgentDeviceRequest,
  sameKey,
  subjectOwner,
} from "./agent-device.js";
import { AzureAccessError } from "./azure-access.js";
import { DEVICE_AUDIENCES, DeviceError } from "./device-helpers.js";
import { machineSshPrincipal } from "./machine-helpers.js";

const KEY = { kty: "EC", crv: "P-256", x: "ax", y: "ay" };
const DEVICE_TOKEN_URL = "https://auth.romaine.life/api/auth/device/token";

test("a PC asks only for its own agent device, and an agent device asks for none", () => {
  assert.equal(agentDeviceName("nelsonpc"), "agent-nelsonpc");
  assert.deepEqual(parseAgentDeviceRequest("upstairspc", { public_key_jwk: KEY, name: "agent-nelsonpc" }),
    { name: "agent-upstairspc", publicKeyJwk: KEY }, "the name is the filing PC's, whatever the body says");
  assert.throws(() => agentDeviceName("agent-nelsonpc"), AzureAccessError);
  assert.throws(() => agentDeviceName("a".repeat(60)), AzureAccessError);
  for (const jwk of [undefined, { ...KEY, d: "private" }, { kty: "RSA", n: "a", e: "AQAB" }, { kty: "EC", crv: "P-384", x: "a", y: "b" }]) {
    assert.throws(() => parseAgentDeviceRequest("nelsonpc", { public_key_jwk: jwk }), AzureAccessError, JSON.stringify(jwk));
  }
});

test("the personal sign-in never enrolls an agent device", () => {
  assert.throws(() => checkPersonalEnrollName("agent-nelsonpc"), DeviceError);
  assert.doesNotThrow(() => checkPersonalEnrollName("nelsonpc"));
});

test("an agent device gets machine and SSH tokens only", () => {
  for (const audience of Object.keys(DEVICE_AUDIENCES)) {
    if (AGENT_DEVICE_AUDIENCES.has(audience)) assert.doesNotThrow(() => checkAgentAudience("agent-nelsonpc", audience));
    else assert.throws(() => checkAgentAudience("agent-nelsonpc", audience), DeviceError, audience);
    assert.doesNotThrow(() => checkAgentAudience("nelsonpc", audience), `a PC keeps ${audience}`);
  }
  assert.deepEqual([...AGENT_DEVICE_AUDIENCES].sort(), ["machine", "ssh"]);
});

test("an agent device files no Azure or break-glass request; a PC still does", () => {
  assert.throws(() => checkNotAgentMachine("agent-nelsonpc", "break-glass"), AzureAccessError);
  assert.throws(() => checkNotAgentMachine("agent-nelsonpc", "Azure access"), AzureAccessError);
  assert.doesNotThrow(() => checkNotAgentMachine("nelsonpc", "break-glass"));
});

test("an agent device logs in over SSH only as the agents' account, which no other device may", () => {
  assert.equal(AGENT_SSH_LOGIN, "romaine\\claude");
  assert.doesNotThrow(() => checkAgentSshUser("agent-nelsonpc", AGENT_SSH_LOGIN));
  assert.throws(() => checkAgentSshUser("agent-nelsonpc", "upstairspc"), DeviceError);
  assert.throws(() => checkAgentSshUser("nelsonpc", AGENT_SSH_LOGIN), DeviceError);
  assert.doesNotThrow(() => checkAgentSshUser("nelsonpc", "upstairspc"));

  // Both the grants route and certificate issuance go through machineSshPrincipal.
  const agent = "device:owner/agent-nelsonpc";
  assert.equal(machineSshPrincipal(agent, "upstairspc", AGENT_SSH_LOGIN, { ssh: [{ target: "upstairspc", user: AGENT_SSH_LOGIN }] }),
    "device:owner/agent-nelsonpc@upstairspc/romaine\\claude");
  assert.throws(() => machineSshPrincipal(agent, "upstairspc", "upstairspc", { ssh: [{ target: "upstairspc", user: "upstairspc" }] }), DeviceError,
    "an agent device granted Nelson's login still gets no certificate for it");
  assert.throws(() => machineSshPrincipal("device:owner/nelsonpc", "upstairspc", AGENT_SSH_LOGIN, { ssh: [{ target: "upstairspc", user: AGENT_SSH_LOGIN }] }), DeviceError);
  assert.throws(() => machineSshPrincipal(agent, "upstairspc", AGENT_SSH_LOGIN, { ssh: [] }), DeviceError, "a grant is still needed");
  for (const user of ["romaine\\other", "romaine\\claude\nroot", "x\\romaine\\claude"]) {
    assert.throws(() => machineSshPrincipal(agent, "upstairspc", user, { ssh: [{ target: "upstairspc", user }] }), DeviceError, user);
  }
  // A PC's own logins are as they were.
  assert.equal(machineSshPrincipal("device:owner/nelsonpc", "upstairspc", "upstairspc", { ssh: [{ target: "upstairspc", user: "upstairspc" }] }),
    "device:owner/nelsonpc@upstairspc/upstairspc");
});

test("a request expires undecided, and only an approved one carries the registration", () => {
  const now = new Date("2026-11-29T12:00:00Z");
  const row = {
    id: "adr_1", machineSubject: "device:owner/nelsonpc", pcDevice: "nelsonpc", agentName: "agent-nelsonpc",
    status: "pending", requestExpiresAt: new Date(now.getTime() + 60_000), decidedByEmail: null, deviceId: null,
  };
  assert.equal(agentRequestStatus(row, now), "pending");
  assert.equal(agentRequestStatus(row, new Date(now.getTime() + 60_000)), "expired");
  assert.equal(agentRequestStatus({ ...row, status: "approved" }, new Date(now.getTime() + 120_000)), "approved");
  assert.equal(agentRequestJson(row, now, DEVICE_TOKEN_URL).registration, undefined);
  assert.equal(agentRequestJson({ ...row, status: "denied", decidedByEmail: "nelson@romaine.life" }, now, DEVICE_TOKEN_URL).registration, undefined);
  assert.deepEqual(agentRequestJson({ ...row, status: "approved", decidedByEmail: "nelson@romaine.life", deviceId: "dev_a" }, now, DEVICE_TOKEN_URL).registration, {
    device_id: "dev_a", name: "agent-nelsonpc", token_url: DEVICE_TOKEN_URL, machine_subject: "device:owner/agent-nelsonpc",
  });
});

test("the sponsor is read from the PC's subject", () => {
  assert.equal(subjectOwner("device:e23p/nelsonpc"), "e23p");
  for (const bad of ["nelsonpc", "device:/nelsonpc", "device:a/b/c", "user:e23p/nelsonpc"]) {
    assert.throws(() => subjectOwner(bad), AzureAccessError, bad);
  }
});

test("a key already a device's is recognized by its point", () => {
  assert.ok(sameKey(KEY, { ...KEY, kid: "other" }));
  assert.ok(!sameKey(KEY, { ...KEY, y: "other" }));
  assert.ok(!sameKey({}, {}));
  assert.ok(!sameKey(null, KEY));
});
