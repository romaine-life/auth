// Continuing after landing (AGT-83): a Claude session whose PRs land cleanly isn't woken
// again; one that needs to keep working after they land asks Nelson first. strip-owner
// (romaine-life/agent-tools) files the request with the PC's machine token
// (POST /api/continue/requests): which session asks, and why. Nelson approves or denies it as
// he does a break-glass request (AGT-74): in the session's window, from an approver device
// (POST /api/approvals/decide, kind continue), or on /continue/<id> signed in in the browser.
// strip-owner follows it (GET /api/continue/requests/:id) and, approved, wakes the session
// once when its PRs have all landed, leaving their work package open.
//
// It is a recorded decision and nothing more. It grants no access: no token exchange reads
// it, GET /api/break-glass/active never lists it, owner-guard never sees it. It has no
// duration: a request takes no minutes, and an approval doesn't end at a time, because what
// ends it is the landing strip-owner watches for, not auth.

import { AzureAccessError, AZURE_REASON_MAX_LENGTH, SESSION_ID } from "./azure-access.js";

/** A request's id as auth issues it: only characters both JSON encoders write the same way. */
export const CONTINUE_REQUEST_ID = /^cont_[A-Za-z0-9_-]{1,64}$/;

/** A pending request waits this long for a decision, as a break-glass request does. */
export const CONTINUE_REQUEST_PENDING_SECONDS = 30 * 60;

export interface ContinueRequest {
  reason: string;
  session: string;
}

/** The request a machine files: why the session goes on after its PRs land, and which Claude
 *  session it is. A duration is refused, since an approval lasts until the landing. Refusals
 *  are AzureAccessError, as for every request route. */
export function parseContinueRequest(body: Record<string, unknown>): ContinueRequest {
  if (body.minutes !== undefined) {
    throw new AzureAccessError("invalid_request", 400,
      "a continue request takes no minutes: it lasts until the session's PRs have all landed");
  }
  const reason = typeof body.reason === "string" ? body.reason.replace(/\s+/g, " ").trim() : "";
  if (!reason) throw new AzureAccessError("invalid_request", 400, "reason is required: say why the session goes on after its PRs land");
  if (reason.length > AZURE_REASON_MAX_LENGTH) {
    throw new AzureAccessError("invalid_request", 400, `reason is longer than ${AZURE_REASON_MAX_LENGTH} characters`);
  }
  const session = typeof body.session === "string" ? body.session.trim() : "";
  if (!session) throw new AzureAccessError("invalid_request", 400, "session is required: the Claude session id that asks");
  if (!SESSION_ID.test(session)) throw new AzureAccessError("invalid_request", 400, "session isn't a Claude session id");
  return { reason, session };
}

export type ContinueStatus = "pending" | "approved" | "denied" | "expired";

/** A request's status as of now: a pending one past its wait has expired. An approved one
 *  stays approved; it has no end time to pass. */
export function continueStatus(row: { status: string; requestExpiresAt: Date }, now: Date): ContinueStatus {
  if (row.status === "pending" && row.requestExpiresAt.getTime() <= now.getTime()) return "expired";
  return row.status as ContinueStatus;
}

export interface ContinueRequestRow {
  id: string;
  deviceName: string;
  session: string;
  reason: string;
  status: string;
  requestExpiresAt: Date;
  decidedByEmail: string | null;
}

/** What the filing machine reads back. It carries no minutes and no grant end: there is
 *  neither. Times are Unix seconds. */
export function continueRequestJson(row: ContinueRequestRow, now: Date) {
  return {
    id: row.id,
    status: continueStatus(row, now),
    device: row.deviceName,
    session: row.session,
    reason: row.reason,
    requestExpiresAt: Math.floor(row.requestExpiresAt.getTime() / 1000),
    decidedBy: row.decidedByEmail,
  };
}

/** The table, created at startup if missing, as break_glass_grant is. Rows are kept as the
 *  audit record of every request and decision. It has no minutes, grant end or token count,
 *  since a continue approval is no grant. */
export const CONTINUE_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS "continue_request" (
  "id" text PRIMARY KEY,
  "machine_subject" text NOT NULL,
  "device_name" text NOT NULL,
  "session" text NOT NULL,
  "reason" text NOT NULL,
  "status" text NOT NULL DEFAULT 'pending',
  "created_at" timestamp NOT NULL DEFAULT now(),
  "request_expires_at" timestamp NOT NULL,
  "decided_at" timestamp,
  "decided_by_email" text
);
CREATE INDEX IF NOT EXISTS "continue_request_machine" ON "continue_request" ("machine_subject", "status");
`;
