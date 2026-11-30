import { test } from "node:test";
import assert from "node:assert/strict";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { ApprovalError, approvalRequestHash, parseApprovalRequest } from "./approvals.js";
import {
  APPROVAL_DECIDE_URL,
  APPROVER_DEVICES,
  DEVICE_TOKEN_URL,
  DeviceError,
  checkApproverDevice,
  createJtiStore,
  verifyDeviceAssertion,
  type StoredDevice,
} from "./device-helpers.js";

const NOW = 1_800_000_000;

test("the decision's hash is the sorted-key JSON Go's client signs", () => {
  // The same vector is in client/approvals_test.go: both sides must hash the same bytes.
  assert.equal(approvalRequestHash({ kind: "break-glass", id: "bg_abc-_1", decision: "approve" }),
    "6914edbc5e138bd8ac1442e68f279aeec0fec515b38aa1e567c1befbc5cf02a8");
  assert.equal(approvalRequestHash({ kind: "azure-access", id: "aza_x", decision: "deny" }),
    "bf278fe7dce5f8903b06bcf549153ac5b3695dd7a28d85af12edbfffa2ab3ca2");
  assert.equal(approvalRequestHash({ kind: "continue", id: "cont_x", decision: "approve" }),
    "035af616b94f80f4ac7214218c6fded30328834b6d71377e5539bc61adac321a");
});

test("a decision names a kind, that kind's request id, and approve or deny", () => {
  assert.deepEqual(parseApprovalRequest({ kind: "azure-access", id: "aza_Ab-_9", decision: "deny", assertion: "x" }),
    { kind: "azure-access", id: "aza_Ab-_9", decision: "deny" });
  assert.deepEqual(parseApprovalRequest({ kind: "agent-device", id: "adr_Ab-_9", decision: "approve", assertion: "x" }),
    { kind: "agent-device", id: "adr_Ab-_9", decision: "approve" });
  assert.deepEqual(parseApprovalRequest({ kind: "continue", id: "cont_Ab-_9", decision: "approve", assertion: "x" }),
    { kind: "continue", id: "cont_Ab-_9", decision: "approve" });
  for (const body of [
    { kind: "continue", id: "bg_1", decision: "approve" },
    { kind: "break-glass", id: "cont_1", decision: "approve" },
    { kind: "continue", id: "cont_1", decision: "revoke" },
    { kind: "agent-device", id: "bg_1", decision: "approve" },
    { kind: "break-glass", id: "adr_1", decision: "approve" },
    { kind: "azure", id: "aza_1", decision: "approve" },
    { kind: "break-glass", id: "bg_1", decision: "revoke" },
    { kind: "break-glass", id: "aza_1", decision: "approve" },
    { kind: "break-glass", id: "bg_<script>", decision: "approve" },
    { kind: "break-glass", decision: "approve" },
  ]) {
    assert.throws(() => parseApprovalRequest(body), (e: unknown) => e instanceof ApprovalError && e.reason === "invalid_request");
  }
});

test("only a listed device, under its own name, may decide", () => {
  const [id, name] = Object.entries(APPROVER_DEVICES)[0];
  checkApproverDevice({ id, name });
  const refused = (e: unknown) => e instanceof DeviceError && e.reason === "not_approver" && e.status === 403;
  assert.throws(() => checkApproverDevice({ id, name: "someotherpc" }), refused);
  assert.throws(() => checkApproverDevice({ id: "dev_unlisted", name }), refused);
  assert.throws(() => checkApproverDevice({ id: "toString", name: "toString" }), refused);
});

test("the approver list is Nelson's four home Windows PCs", () => {
  assert.deepEqual(Object.values(APPROVER_DEVICES).sort(), ["nelsonlaptop", "nelsonpc", "treadmill", "upstairspc"]);
});

test("a decision's assertion is addressed to the decide endpoint and bound to the decision", async () => {
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const device: StoredDevice = { id: "dev_1", userId: "u_1", name: "nelsonpc", publicKeyJwk: (await exportJWK(publicKey)) as JWK, revokedAt: null };
  const req = { kind: "break-glass" as const, id: "bg_1", decision: "approve" as const };
  const sign = (aud: string, requestHash: string) =>
    new SignJWT({ jti: crypto.randomUUID(), request_hash: requestHash })
      .setProtectedHeader({ alg: "ES256", kid: device.id })
      .setIssuer(device.id).setSubject(device.id).setAudience(aud)
      .setIssuedAt(NOW).setExpirationTime(NOW + 60)
      .sign(privateKey);
  const deps = (requestHash: string) => ({
    findDevice: async (id: string) => (id === device.id ? device : null),
    claimJti: createJtiStore(() => NOW),
    now: () => NOW,
    requestHash,
    audience: APPROVAL_DECIDE_URL,
  });
  const hash = approvalRequestHash(req);
  assert.equal((await verifyDeviceAssertion(await sign(APPROVAL_DECIDE_URL, hash), deps(hash))).id, device.id);
  const invalid = (e: unknown) => e instanceof DeviceError && e.reason === "invalid_assertion";
  // A token-exchange assertion can't decide, and a decision can't be swapped for another.
  await assert.rejects(verifyDeviceAssertion(await sign(DEVICE_TOKEN_URL, hash), deps(hash)), invalid);
  const deny = approvalRequestHash({ ...req, decision: "deny" });
  await assert.rejects(verifyDeviceAssertion(await sign(APPROVAL_DECIDE_URL, hash), deps(deny)), invalid);
  // And a decision's assertion is no good at the token exchange.
  await assert.rejects(verifyDeviceAssertion(await sign(APPROVAL_DECIDE_URL, hash), { ...deps(hash), audience: undefined }), invalid);
});
