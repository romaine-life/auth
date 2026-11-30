// Deciding a grant request from an approver device (AGT-74).
//
// A Claude session's break-glass or Azure access request, its request to continue after its
// PRs land (src/continue.ts, AGT-83), or a PC's request to enroll its agent device
// (src/agent-device.ts), is presented to Nelson in the session's window, and he approves or
// denies it there. The window runs
// `romaine-auth approve|deny --kind K ID`, which signs a device assertion with the PC's
// TPM key and posts it to POST /api/approvals/decide. auth accepts it only from a device on
// APPROVER_DEVICES (src/device-helpers.ts) whose sponsor is an administrator, and records the
// decision as that sponsor's, with the same effect as the decision forms on
// /break-glass/<id>, /azure-access/<id>, /continue/<id> and /agent-device/<id>.

import { createHash } from "node:crypto";

export type ApprovalKind = "break-glass" | "azure-access" | "continue" | "agent-device";
const APPROVAL_KINDS: readonly ApprovalKind[] = ["break-glass", "azure-access", "continue", "agent-device"];
export type ApprovalDecision = "approve" | "deny";

export interface ApprovalRequest {
  kind: ApprovalKind;
  id: string;
  decision: ApprovalDecision;
}

export class ApprovalError extends Error {
  constructor(
    readonly reason: "invalid_request" | "not_found" | "not_pending" | "not_approver",
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
  }
}

/** Grant ids as auth issues them (`bg_` or `aza_` and a URL-safe token): only characters
 *  that Go's and JavaScript's JSON encoders write the same way, so both sides hash the
 *  same bytes. */
const GRANT_ID: Record<ApprovalKind, RegExp> = {
  "break-glass": /^bg_[A-Za-z0-9_-]{1,64}$/,
  "azure-access": /^aza_[A-Za-z0-9_-]{1,64}$/,
  // A session's request to continue after its PRs land (src/continue.ts, AGT-83).
  "continue": /^cont_[A-Za-z0-9_-]{1,64}$/,
  // A PC's request to enroll its agent device (src/agent-device.ts, SES-314).
  "agent-device": /^adr_[A-Za-z0-9_-]{1,64}$/,
};

/** The decision a body asks for: a kind, the grant id, and approve or deny. */
export function parseApprovalRequest(body: Record<string, unknown>): ApprovalRequest {
  const { id, decision } = body;
  const kind = APPROVAL_KINDS.find((k) => k === body.kind);
  if (!kind) {
    throw new ApprovalError("invalid_request", 400, 'kind must be "break-glass", "azure-access", "continue" or "agent-device"');
  }
  if (decision !== "approve" && decision !== "deny") {
    throw new ApprovalError("invalid_request", 400, 'decision must be "approve" or "deny"');
  }
  if (typeof id !== "string" || !GRANT_ID[kind].test(id)) {
    throw new ApprovalError("invalid_request", 400, `id isn't a ${kind} request id`);
  }
  return { kind, id, decision };
}

/** The request_hash an approver's assertion must carry: the hexadecimal SHA-256 of the
 *  sorted-key JSON {decision, id, kind}, as Go's encoder writes a map. */
export function approvalRequestHash(req: ApprovalRequest): string {
  return createHash("sha256")
    .update(JSON.stringify({ decision: req.decision, id: req.id, kind: req.kind }))
    .digest("hex");
}
