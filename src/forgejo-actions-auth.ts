// Forgejo Actions job token → OpenSSH user certificate, for a release's delivery (AHT-231).
//
// A release job holds no key. It makes an ed25519 key for one connection, asks Forgejo for
// its own job token (OIDC, RS256, issuer https://forgejo.romaine.life/api/actions) with the
// audience below, and exchanges the two here for a ten-minute certificate. The caller picks
// only the public key and a purpose; the principal and the one command the certificate may
// run are fixed here per purpose, so a job that is let in can do nothing else with it.
//
// Verification is the same as the k8s exchanges' (src/k8s-auth.ts): the issuer's discovery
// document names its keys, jose checks signature, issuer, audience and expiry, and then this
// module's own gate decides. Here the gate is a table of claim rules instead of a
// namespace/ServiceAccount list, and a token no rule accepts is refused.

import { createRemoteJWKSet, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";
import {
  SshCaUnconfiguredError,
  SSH_CERT_SKEW_SECONDS,
  parseUserEd25519PublicKey,
  type SshCertSigner,
} from "./ssh-cert.js";
import { getSshCertSigner } from "./ssh-cert-exchange.js";

const DEFAULT_ISSUER = "https://forgejo.romaine.life/api/actions";
const DEFAULT_AUDIENCE = "https://auth.romaine.life/ssh-cert";

/** Every certificate from here lasts ten minutes; a caller cannot ask for another length. */
export const FORGEJO_SSH_CERT_TTL_SECONDS = 600;

/** What each purpose's certificate is: the principal a host lists and the only command a
 *  login with it runs (the certificate's force-command). A host's own line for the
 *  principal carries the same command, and sshd refuses the login unless the two are
 *  identical, so these strings change together with the hosts' lines. */
export const FORGEJO_SSH_CERT_PURPOSES = {
  "at-update-release": {
    principal: "forgejo-release:at-update",
    forceCommand: '"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe" --task-run',
  },
  "treadmill-wake": {
    principal: "forgejo-release:nas-wake",
    forceCommand: "sudo /usr/syno/sbin/synonet --wake E8:FF:1E:D8:9B:FB eth0",
  },
} as const satisfies Record<string, { principal: string; forceCommand: string }>;

export type ForgejoSshCertPurpose = keyof typeof FORGEJO_SSH_CERT_PURPOSES;

/** The claims of a job token the rules read, and the log line of a refusal shows. */
export interface ForgejoJobClaims {
  repository?: string;
  ref?: string;
  workflow?: string;
  workflow_ref?: string;
  event_name?: string;
  run_id?: string;
}

/** One row of the rule table. A token is accepted when one row accepts all of it. */
export interface ForgejoClaimRule {
  /** Pattern the whole `repository` claim (owner/name) must match. */
  repository: RegExp;
  /** Exact `ref` values. */
  refs: string[];
  /** Exact `event_name` values; never a pull request event. */
  events: string[];
  /** Exact `workflow` values. */
  workflows: string[];
  /** Patterns for the whole `workflow_ref` claim; when a row has any, one must match. */
  workflowRefs: RegExp[];
}

function stringList(value: unknown, name: string, row: number): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.some((v) => typeof v !== "string" || !v.trim())) {
    throw new Error(`rule ${row}: ${name} must be a list of names`);
  }
  return value as string[];
}

function wholeMatch(source: unknown, name: string, row: number): RegExp {
  if (typeof source !== "string" || !source.trim()) throw new Error(`rule ${row}: ${name} must be a pattern`);
  try {
    return new RegExp(`^(?:${source})$`);
  } catch (e) {
    throw new Error(`rule ${row}: ${name} is not a valid pattern: ${(e as Error).message}`);
  }
}

/**
 * Read the rule table (env FORGEJO_SSH_CERT_RULES, a JSON list written from
 * k8s/values.yaml). No table is no rules, which refuses every token. A table with any row
 * that can't be read throws, so one bad row never leaves the others standing as a table
 * nobody wrote.
 */
export function parseClaimRules(raw: string): ForgejoClaimRule[] {
  if (!raw.trim()) return [];
  let rows: unknown;
  try {
    rows = JSON.parse(raw);
  } catch (e) {
    throw new Error(`rules are not JSON: ${(e as Error).message}`);
  }
  if (!Array.isArray(rows)) throw new Error("rules must be a list");
  return rows.map((row, i) => {
    if (typeof row !== "object" || row === null || Array.isArray(row)) throw new Error(`rule ${i}: must be an object`);
    const { repository, refs, events, workflows, workflowRefs, ...unknown } = row as Record<string, unknown>;
    if (Object.keys(unknown).length) throw new Error(`rule ${i}: unknown field ${Object.keys(unknown)[0]}`);
    const rule: ForgejoClaimRule = {
      repository: wholeMatch(repository, "repository", i),
      refs: stringList(refs, "refs", i),
      events: stringList(events, "events", i),
      workflows: stringList(workflows, "workflows", i),
      workflowRefs: workflowRefs === undefined ? [] : stringList(workflowRefs, "workflowRefs", i).map((p) => wholeMatch(p, "workflowRefs", i)),
    };
    if (rule.events.some(isPullRequestEvent)) throw new Error(`rule ${i}: a pull request event can never be allowed`);
    return rule;
  });
}

/** A pull request's job runs code nobody has merged, so its events are refused whatever
 *  the table says (pull_request, pull_request_target and the rest of the family). */
function isPullRequestEvent(event: string): boolean {
  return event.toLowerCase().startsWith("pull_request");
}

/** Why a token's claims were refused, or null when a rule accepts them. */
export function refusedByRules(claims: ForgejoJobClaims, rules: ForgejoClaimRule[]): "pull_request" | "no_rule" | null {
  const { repository, ref, workflow, workflow_ref: workflowRef, event_name: event } = claims;
  if (event === undefined || isPullRequestEvent(event)) return event === undefined ? "no_rule" : "pull_request";
  if (repository === undefined || ref === undefined || workflow === undefined) return "no_rule";
  const accepted = rules.some(
    (rule) =>
      rule.repository.test(repository) &&
      rule.refs.includes(ref) &&
      rule.events.includes(event) &&
      rule.workflows.includes(workflow) &&
      (rule.workflowRefs.length === 0 || (workflowRef !== undefined && rule.workflowRefs.some((p) => p.test(workflowRef)))),
  );
  return accepted ? null : "no_rule";
}

function claimText(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  return typeof value === "number" && Number.isSafeInteger(value) ? String(value) : undefined;
}

/**
 * Verify a job token's signature, issuer, audience and expiry and return the claims the
 * rules read. Throws on any failure; the rules are a separate step.
 */
export async function verifyForgejoActionsToken(
  token: string,
  options: { issuer: string; audience: string; jwks: JWTVerifyGetKey },
): Promise<ForgejoJobClaims> {
  const { payload } = await jwtVerify(token, options.jwks, {
    issuer: options.issuer,
    audience: options.audience,
    algorithms: ["RS256"],
    requiredClaims: ["exp"],
  });
  const claims = payload as JWTPayload & Record<string, unknown>;
  return {
    repository: claimText(claims.repository),
    ref: claimText(claims.ref),
    workflow: claimText(claims.workflow),
    workflow_ref: claimText(claims.workflow_ref),
    event_name: claimText(claims.event_name),
    run_id: claimText(claims.run_id),
  };
}

export type ForgejoSshCertReason =
  | "denied_token"
  | "denied_claims"
  | "denied_public_key"
  | "denied_purpose"
  | "error_issuer_unreachable"
  | "error_rules"
  | "error_ca_unconfigured"
  | "error_sign";

export class ForgejoSshCertError extends Error {
  constructor(
    message: string,
    public readonly status: 400 | 401 | 403 | 500 | 503,
    public readonly reason: ForgejoSshCertReason,
    /** The verified token's claims, when it got that far: what a refusal's log line shows. */
    public readonly claims?: ForgejoJobClaims,
  ) {
    super(message);
    this.name = "ForgejoSshCertError";
  }
}

export interface ForgejoSshCertRequest {
  token: string;
  publicKey: unknown;
  purpose: unknown;
}

export interface ForgejoSshCertResult {
  certificate: string;
  validBefore: number;
  keyId: string;
  principal: string;
  forceCommand: string;
  purpose: ForgejoSshCertPurpose;
  claims: ForgejoJobClaims;
}

/** What a test supplies in place of the environment and Forgejo. */
export interface ForgejoSshCertDeps {
  issuer?: string;
  audience?: string;
  jwks?: JWTVerifyGetKey;
  rules?: ForgejoClaimRule[];
  signer?: SshCertSigner;
}

let cachedJwks: Promise<JWTVerifyGetKey> | null = null;
let cachedRules: ForgejoClaimRule[] | null = null;

function issuer(): string {
  return (process.env.FORGEJO_ACTIONS_ISSUER ?? DEFAULT_ISSUER).trim().replace(/\/$/, "");
}

/** The issuer's keys, found through its discovery document once per process (jose
 *  refreshes the keys themselves). A failed lookup is not kept: the next request tries
 *  again, so Forgejo being down for a minute doesn't refuse deliveries until a restart. */
function issuerJwks(): Promise<JWTVerifyGetKey> {
  if (cachedJwks) return cachedJwks;
  const lookup = (async () => {
    const url = `${issuer()}/.well-known/openid-configuration`;
    const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error(`OIDC discovery failed: ${url} answered HTTP ${res.status}`);
    const doc = (await res.json()) as { jwks_uri?: unknown };
    if (typeof doc.jwks_uri !== "string" || !doc.jwks_uri.startsWith("https://")) {
      throw new Error(`OIDC discovery document has no https jwks_uri: ${url}`);
    }
    return createRemoteJWKSet(new URL(doc.jwks_uri)) as JWTVerifyGetKey;
  })();
  cachedJwks = lookup;
  lookup.catch(() => {
    if (cachedJwks === lookup) cachedJwks = null;
  });
  return lookup;
}

function configuredRules(): ForgejoClaimRule[] {
  cachedRules ??= parseClaimRules(process.env.FORGEJO_SSH_CERT_RULES ?? "");
  return cachedRules;
}

/** Test-only: forget what was read from the environment. */
export function _resetForgejoActionsAuthCache(): void {
  cachedJwks = null;
  cachedRules = null;
}

export async function exchangeForgejoSshCert(
  request: ForgejoSshCertRequest,
  deps: ForgejoSshCertDeps = {},
): Promise<ForgejoSshCertResult> {
  // The body first: a caller's own mistake is its 400 before anything is fetched.
  if (typeof request.purpose !== "string" || !Object.hasOwn(FORGEJO_SSH_CERT_PURPOSES, request.purpose)) {
    throw new ForgejoSshCertError(
      `purpose must be one of: ${Object.keys(FORGEJO_SSH_CERT_PURPOSES).join(", ")}`,
      400,
      "denied_purpose",
    );
  }
  const purpose = request.purpose as ForgejoSshCertPurpose;
  let userPublicKey;
  try {
    if (typeof request.publicKey !== "string") throw new Error("public_key required");
    userPublicKey = parseUserEd25519PublicKey(request.publicKey);
  } catch (e) {
    throw new ForgejoSshCertError((e as Error).message, 400, "denied_public_key");
  }

  let rules: ForgejoClaimRule[];
  try {
    rules = deps.rules ?? configuredRules();
  } catch (e) {
    throw new ForgejoSshCertError(`claim rules can't be read: ${(e as Error).message}`, 503, "error_rules");
  }

  let jwks: JWTVerifyGetKey;
  try {
    jwks = deps.jwks ?? (await issuerJwks());
  } catch (e) {
    throw new ForgejoSshCertError((e as Error).message, 503, "error_issuer_unreachable");
  }
  let claims: ForgejoJobClaims;
  try {
    claims = await verifyForgejoActionsToken(request.token, {
      issuer: deps.issuer ?? issuer(),
      audience: deps.audience ?? (process.env.FORGEJO_SSH_CERT_AUDIENCE ?? DEFAULT_AUDIENCE).trim(),
      jwks,
    });
  } catch (e) {
    throw new ForgejoSshCertError(`job token refused: ${(e as Error).message}`, 401, "denied_token");
  }

  const refused = refusedByRules(claims, rules);
  if (refused) {
    throw new ForgejoSshCertError(
      refused === "pull_request" ? "a pull request's job never gets a certificate" : "no rule accepts this job",
      403,
      "denied_claims",
      claims,
    );
  }
  // The key id names the run in each host's sshd log. A rule accepted the repository, so
  // only the run id is still unchecked text.
  if (!claims.run_id || !/^[A-Za-z0-9_-]{1,64}$/.test(claims.run_id)) {
    throw new ForgejoSshCertError("job token has no usable run_id", 403, "denied_claims", claims);
  }
  const keyId = `forgejo:${claims.repository}:${claims.run_id}`;

  let signer: SshCertSigner;
  try {
    signer = deps.signer ?? getSshCertSigner();
  } catch (e) {
    const message = e instanceof SshCaUnconfiguredError ? e.message : `SSH CA load failed: ${(e as Error).message}`;
    throw new ForgejoSshCertError(message, 503, "error_ca_unconfigured");
  }

  const { principal, forceCommand } = FORGEJO_SSH_CERT_PURPOSES[purpose];
  const now = Math.floor(Date.now() / 1000);
  let signed;
  try {
    signed = signer.signUserCert({
      userPublicKey,
      keyId,
      principals: [principal],
      extensions: [],
      forceCommand,
      validAfter: now - SSH_CERT_SKEW_SECONDS,
      validBefore: now + FORGEJO_SSH_CERT_TTL_SECONDS,
    });
  } catch (e) {
    throw new ForgejoSshCertError(`sign SSH cert failed: ${(e as Error).message}`, 500, "error_sign");
  }
  return { certificate: signed.authorizedKeyLine, validBefore: signed.validBefore, keyId, principal, forceCommand, purpose, claims };
}
