// Break-glass on approval (AHT-209): one Claude session, on one home machine, acts as
// cluster-admin on the home k3s cluster for a while, past owner-guard, once an administrator
// approves it.
//
// The machine files a request (POST /api/break-glass/requests, with its machine token): why,
// for how long, and which Claude session asks. An administrator approves or denies it on
// /break-glass/<id>. owner-guard asks GET /api/break-glass/active whether the session it
// guards holds a grant. While one lasts, the machine's device-token exchange with audience
// "home-cluster-break-glass" returns a short-lived JWT (iss https://auth.romaine.life, aud
// home-cluster-break-glass, claims device and grant) that the home cluster's API server
// trusts as cluster-admin (nelsong6/home-cluster). auth signs it only for a machine holding
// an approved, unexpired, unrevoked grant: the approval is the gate.
//
// It runs on Azure access's grant machinery (src/azure-access.ts): the same request rules
// (a reason, 15 to 480 minutes, 60 by default), statuses, held status requests and refusals.
//
// Scoped grants (ATC-293): a request may name a scope, one group of owner-guard's service
// clients and, for most, a target ("ssh upstairspc", "gh romaine-life/*", "cluster"). The
// grant then lets the session run only that past owner-guard (owner-guard does the matching),
// and the cluster token is signed only for a full grant or one scoped to "cluster". A request
// must name its scope: full break-glass is Nelson's to give a session from its window
// (POST /api/approvals/give), never a session's to ask, so a request without one is refused
// 400 scope_required.

import { createHash } from "node:crypto";
import { AZURE_GRANT_MAX_MINUTES, AZURE_GRANT_MIN_MINUTES, AzureAccessError, parseAzureAccessRequest, SESSION_ID } from "./azure-access.js";

/** The audience of the cluster's break-glass token, which its API server requires. */
export const BREAK_GLASS_AUDIENCE = "home-cluster-break-glass";
/** A cluster token lives at most this long, and never past its grant. */
export const BREAK_GLASS_TOKEN_TTL_SECONDS = 10 * 60;

/** The scope whose grant lets the machine sign the home cluster's token. */
export const CLUSTER_SCOPE = "cluster";

/** A scope's groups, mirroring owner-guard's service clients (its src/service.rs), and
 *  whether each needs a target: ssh's host, web's URL host, gh's and tea's owner/repo. The
 *  rest name one client, or a set with no single target. */
export const SCOPE_GROUPS: Readonly<Record<string, { target: boolean }>> = {
  ssh: { target: true },
  web: { target: true },
  gh: { target: true },
  tea: { target: true },
  cluster: { target: false },
  openproject: { target: false },
  argocd: { target: false },
  tofu: { target: false },
  adb: { target: false },
};

/** A target: 1 to 200 characters a host, URL host or owner/repo is written in, with `*`
 *  matching any run of characters. */
const SCOPE_TARGET = /^[A-Za-z0-9._*:/@-]{1,200}$/;

/** A scope as a request names it, `<group>` or `<group> <target>`, normalized to one space
 *  between them; any other is refused 400 invalid_request. */
export function parseScope(raw: unknown): string {
  const words = typeof raw === "string" ? raw.trim().split(/\s+/) : [];
  const [group, target, ...rest] = words;
  const rule = group && Object.hasOwn(SCOPE_GROUPS, group) ? SCOPE_GROUPS[group] : undefined;
  if (!rule || rest.length > 0) {
    throw new AzureAccessError("invalid_request", 400,
      `scope must be "<group>" or "<group> <target>", the group one of ${Object.keys(SCOPE_GROUPS).join(", ")}`);
  }
  if (rule.target && target === undefined) {
    throw new AzureAccessError("invalid_request", 400, `scope "${group}" needs a target: "${group} <target>"`);
  }
  if (!rule.target && target !== undefined) {
    throw new AzureAccessError("invalid_request", 400, `scope "${group}" takes no target`);
  }
  if (target !== undefined && !SCOPE_TARGET.test(target)) {
    throw new AzureAccessError("invalid_request", 400, "a scope's target is 1 to 200 characters of letters, digits and . _ * : / @ -");
  }
  return target === undefined ? group : `${group} ${target}`;
}

/** Whether a grant of this scope (null: a full grant) lets the machine's device-token
 *  exchange sign the home cluster's cluster-admin token. */
export function scopeSignsClusterToken(scope: string | null): boolean {
  return scope === null || scope === CLUSTER_SCOPE;
}

/** The session a cluster token is asked for: a grant covers only the session that asked
 *  (ATC-293), so the exchange names it and is refused without one. */
export function parseClusterTokenSession(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "") {
    throw new AzureAccessError("invalid_request", 400,
      "session is required: the cluster token is signed only for a Claude session holding a grant; update romaine-auth");
  }
  return parseSession(raw);
}

/** The grant a cluster token for the session rides on: that session's own grant, full or
 *  scoped to "cluster", the first of the machine's active grants (longest-lasting first), or
 *  undefined. Another session's grant on the same machine never signs it. */
export function clusterTokenGrant<G extends { session: string; scope: string | null }>(grants: G[], session: string): G | undefined {
  return grants.find((g) => g.session === session && scopeSignsClusterToken(g.scope));
}

export interface BreakGlassRequest {
  reason: string;
  minutes: number;
  session: string;
  /** null for a full break-glass request. */
  scope: string | null;
}

/** What a request with no scope is told: full break-glass is Nelson's to give, so ask for the
 *  scope owner-guard's refusal named. */
export const SCOPE_REQUIRED_MESSAGE =
  "scope is required: break-glass is Nelson's to give, not a session's to ask; ask for the scope owner-guard's refusal names, with strip-owner approval --kind scoped --scope \"<scope>\" --reason TEXT";

/** The request a machine files: a reason, a duration in minutes, the Claude session the
 *  grant is for, and its scope, without which it is refused 400 scope_required. Refusals are
 *  AzureAccessError, as for every grant route. */
export function parseBreakGlassRequest(body: Record<string, unknown>): BreakGlassRequest & { scope: string } {
  const { reason, minutes } = parseAzureAccessRequest({ ...body, session: undefined });
  const session = parseSession(body.session);
  if (body.scope === undefined || body.scope === null || (typeof body.scope === "string" && body.scope.trim() === "")) {
    throw new AzureAccessError("scope_required", 400, SCOPE_REQUIRED_MESSAGE);
  }
  return { reason, minutes, session, scope: parseScope(body.scope) };
}

/** A Claude session id: a UUID today; kept to characters safe in a log line and a page. */
function parseSession(raw: unknown): string {
  const session = typeof raw === "string" ? raw.trim() : "";
  if (!session) throw new AzureAccessError("invalid_request", 400, "session is required: the Claude session id the grant is for");
  if (!SESSION_ID.test(session)) throw new AzureAccessError("invalid_request", 400, "session isn't a Claude session id");
  return session;
}

/** Where a give's device assertion is addressed. */
export const APPROVAL_GIVE_URL = "https://auth.romaine.life/api/approvals/give";

export interface BreakGlassGive {
  kind: "break-glass";
  session: string;
  minutes: number;
}

/** What Nelson gives from a session's window (POST /api/approvals/give): full break-glass for
 *  that session, for 15 to 480 minutes. Only kind "break-glass". */
export function parseBreakGlassGive(body: Record<string, unknown>): BreakGlassGive {
  if (body.kind !== "break-glass") throw new AzureAccessError("invalid_request", 400, 'kind must be "break-glass"');
  const session = parseSession(body.session);
  const { minutes } = body;
  if (typeof minutes !== "number" || !Number.isInteger(minutes) || minutes < AZURE_GRANT_MIN_MINUTES || minutes > AZURE_GRANT_MAX_MINUTES) {
    throw new AzureAccessError("invalid_request", 400, `minutes must be a whole number from ${AZURE_GRANT_MIN_MINUTES} to ${AZURE_GRANT_MAX_MINUTES}`);
  }
  return { kind: "break-glass", session, minutes };
}

/** The request_hash a give's assertion must carry: the hexadecimal SHA-256 of the sorted-key
 *  JSON {kind, minutes, session}, minutes as a decimal string, as Go's client signs a
 *  map[string]string. */
export function breakGlassGiveHash(give: BreakGlassGive): string {
  return createHash("sha256")
    .update(JSON.stringify({ kind: give.kind, minutes: String(give.minutes), session: give.session }))
    .digest("hex");
}

/** How long a cluster token minted now may live: ten minutes, or less when the grant ends
 *  sooner. Zero or less means the grant is over. */
export function breakGlassTokenTtlSeconds(grantExpiresAt: Date, now: Date): number {
  return Math.min(BREAK_GLASS_TOKEN_TTL_SECONDS, Math.floor((grantExpiresAt.getTime() - now.getTime()) / 1000));
}

/** The table, created at startup if missing, as azure_access_grant is. Rows are kept as the
 *  audit record of every request, decision and revoke. */
export const BREAK_GLASS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS "break_glass_grant" (
  "id" text PRIMARY KEY,
  "machine_subject" text NOT NULL,
  "device_name" text NOT NULL,
  "session" text NOT NULL,
  "reason" text NOT NULL,
  "minutes" integer NOT NULL,
  "status" text NOT NULL DEFAULT 'pending',
  "created_at" timestamp NOT NULL DEFAULT now(),
  "request_expires_at" timestamp NOT NULL,
  "decided_at" timestamp,
  "decided_by_email" text,
  "grant_expires_at" timestamp,
  "revoked_at" timestamp,
  "last_token_at" timestamp,
  "token_count" integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS "break_glass_grant_machine" ON "break_glass_grant" ("machine_subject", "status");
ALTER TABLE "break_glass_grant" ADD COLUMN IF NOT EXISTS "scope" text;
`;
