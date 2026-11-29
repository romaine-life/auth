// PC sign-in (AUT-13): a home PC its owner is signed in to signs that owner's browser in to
// auth, with no prompt.
//
// An enrolled PC (the `device` table, src/device-helpers.ts) holds a TPM key whose public half
// is the row's public_key_jwk. The PC installs a self-signed client certificate over that same
// key in the Windows user's certificate store, subject and issuer PC_SIGN_IN_CERT_DN. The
// browser presents it to pc.auth.romaine.life, whose gateway listener requests a client
// certificate, verifies no chain, and forwards the certificate in X-Forwarded-Client-Cert
// (sanitized, so only the gateway can set it). The TLS handshake's CertificateVerify proves
// the browser holds the key; the certificate's own signature and dates are deliberately not
// checked. Its public key must equal a live device row's, and that device's sponsor (its
// user_id, a human with role admin or user) is who signs in.
//
//   1. A sign-in page on auth.romaine.life fetches PC_SIGN_IN_CODE_PATH on the PC host with
//      credentials, and gets a one-time code valid PC_SIGN_IN_CODE_TTL_SECONDS.
//   2. It POSTs the code to /api/auth/pc/redeem on auth.romaine.life, a Better Auth endpoint
//      (pcSignInPlugin below), which creates a normal session for the sponsor and sets its
//      cookie as every other Better Auth sign-in does. A pending authorization request rides
//      along as `oauth_query`, so the oauth-provider plugin's hooks resume it exactly as they
//      do for a provider sign-in (src/oidc-login-provider.ts).
//
// The forwarded-certificate header is trusted only because of where a request arrives: the PC
// app listens on its own port (PC_SIGN_IN_PORT), which only the PC listener's route targets
// and only the gateway's Envoy pods may reach, and it serves the code endpoint and nothing
// else. The main port never serves that endpoint, whatever the Host (pcCodeOffMainPort), so a
// header written by anything else that reaches the Service is never read.
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { serve, type ServerType } from "@hono/node-server";
import { Hono, type MiddlewareHandler } from "hono";
import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, formCsrfMiddleware } from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { log } from "./log.js";
import { isAgentDevice } from "./agent-device.js";

/** The subject and issuer of every PC's sign-in certificate. Constant across PCs so the
 *  gateway can name it as the one acceptable issuer and a browser offers only these. */
export const PC_SIGN_IN_CERT_DN = "CN=romaine.life PC sign-in";

/** How long a PC sign-in code can be redeemed. */
export const PC_SIGN_IN_CODE_TTL_SECONDS = 60;

/** The one path the PC port serves. */
export const PC_SIGN_IN_CODE_PATH = "/api/auth/pc/code";

/** Where a code is redeemed on the main host (Better Auth mounts the plugin under /api/auth). */
export const PC_SIGN_IN_REDEEM_PATH = "/api/auth/pc/redeem";

/** Set by sign-out, for the browser session: a browser that just signed out is not signed
 *  straight back in by its PC. Host-only, so it never reaches another subdomain. */
export const PC_SIGN_IN_PAUSED_COOKIE = "pc-sign-in-paused";

// ── Forwarded certificate ────────────────────────────────────────────────────────────────

/** Split on `sep` outside double quotes (a backslash escapes the next character in quotes). */
function splitOutsideQuotes(text: string, sep: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted && ch === "\\" && i + 1 < text.length) {
      current += ch + text[++i];
      continue;
    }
    if (ch === '"') quoted = !quoted;
    if (ch === sep && !quoted) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

/**
 * The client certificate PEM in an X-Forwarded-Client-Cert header, or null.
 *
 * Envoy's format: one comma-separated element per hop, each `;`-separated `Key=Value` pairs,
 * a value double-quoted when it holds `,;=`, the certificate as `Cert="<URL-encoded PEM>"`:
 *
 *   Hash=<sha256 hex>;Cert="-----BEGIN%20CERTIFICATE-----%0AMIIB...%0A-----END%20CERTIFICATE-----%0A"
 *
 * The gateway sets it with SanitizeSet, which drops whatever the client sent and writes the
 * current connection's element alone, so anything but exactly one element with exactly one
 * Cert is refused.
 */
export function xfccCertificatePem(header: string | undefined | null): string | null {
  if (!header) return null;
  const elements = splitOutsideQuotes(header, ",");
  if (elements.length !== 1) return null;
  let cert: string | null = null;
  for (const pair of splitOutsideQuotes(elements[0], ";")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) return null;
    const key = pair.slice(0, eq).trim().toLowerCase();
    let value = pair.slice(eq + 1).trim();
    if (value.startsWith('"')) {
      if (value.length < 2 || !value.endsWith('"')) return null;
      value = value.slice(1, -1);
    }
    if (key !== "cert") continue;
    if (cert !== null) return null;
    try {
      cert = decodeURIComponent(value);
    } catch {
      return null;
    }
  }
  return cert && cert.includes("-----BEGIN CERTIFICATE-----") ? cert : null;
}

/** An EC P-256 coordinate as its 32 big-endian bytes, base64url, whatever padding or leading
 *  zero bytes the encoder used; null if it isn't one. */
function coordinate(value: unknown): string | null {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+=*$/.test(value)) return null;
  let bytes = Buffer.from(value.replace(/=+$/, ""), "base64url");
  while (bytes.length > 32 && bytes[0] === 0) bytes = bytes.subarray(1);
  if (bytes.length > 32) return null;
  return Buffer.concat([Buffer.alloc(32 - bytes.length), bytes]).toString("base64url");
}

/** The EC P-256 public key of a JWK, normalized for comparison; null for any other key. */
export function p256Key(jwk: unknown): { x: string; y: string } | null {
  if (!jwk || typeof jwk !== "object") return null;
  const k = jwk as Record<string, unknown>;
  if (k.kty !== "EC" || k.crv !== "P-256") return null;
  const x = coordinate(k.x);
  const y = coordinate(k.y);
  return x && y ? { x, y } : null;
}

/** The P-256 public key a certificate carries. Its signature, issuer and dates are not
 *  checked: the TLS handshake already proved the browser holds the key. */
export function certificateP256Key(pem: string): { x: string; y: string } | null {
  try {
    return p256Key(new X509Certificate(pem).publicKey.export({ format: "jwk" }));
  } catch {
    return null;
  }
}

// ── One-time codes ───────────────────────────────────────────────────────────────────────

export interface PcSignInGrant {
  deviceId: string;
  deviceName: string;
  userId: string;
  expiresAt: number;
}

export type PcCodeStore = ReturnType<typeof createPcCodeStore>;

/** In memory: auth runs one replica, and a code lives a minute. Codes are kept hashed. */
export function createPcCodeStore(now: () => number = Date.now) {
  const grants = new Map<string, PcSignInGrant>();
  const hash = (code: string) => createHash("sha256").update(code).digest("base64url");
  const prune = () => {
    const t = now();
    for (const [k, g] of grants) if (g.expiresAt <= t) grants.delete(k);
  };
  return {
    issue(grant: Omit<PcSignInGrant, "expiresAt">): { code: string; expiresIn: number } {
      prune();
      const code = randomBytes(32).toString("base64url");
      grants.set(hash(code), { ...grant, expiresAt: now() + PC_SIGN_IN_CODE_TTL_SECONDS * 1000 });
      return { code, expiresIn: PC_SIGN_IN_CODE_TTL_SECONDS };
    },
    /** The code's grant, once: the first look removes it, valid or not. */
    take(code: unknown): PcSignInGrant | null {
      if (typeof code !== "string" || !code) return null;
      const key = hash(code);
      const grant = grants.get(key);
      grants.delete(key);
      prune();
      return grant && grant.expiresAt > now() ? grant : null;
    },
    size(): number {
      return grants.size;
    },
  };
}

// ── The PC host ──────────────────────────────────────────────────────────────────────────

export interface PcHostDeps {
  /** The one origin allowed to read a code: auth.romaine.life's own sign-in pages. */
  allowedOrigin: string;
  codes: PcCodeStore;
  /** Every device row that isn't revoked. */
  liveDevices(): Promise<Array<{ id: string; userId: string; name: string; publicKeyJwk: unknown }>>;
  /** The role of a user row, or null if there is none. */
  userRole(userId: string): Promise<string | null>;
  touchDevice(id: string): Promise<void>;
}

/** The PC host's whole surface: GET (and its preflight) on PC_SIGN_IN_CODE_PATH, answered to
 *  the allowed origin alone; every other path is 404. */
export function createPcHostApp(deps: PcHostDeps): Hono {
  const pc = new Hono();
  const cors = {
    "Access-Control-Allow-Origin": deps.allowedOrigin,
    "Access-Control-Allow-Credentials": "true",
    Vary: "Origin",
    "Cache-Control": "no-store",
  };
  const refuse = (status: 401 | 403, reason: string) => {
    log.warn("pc sign-in refused", { reason });
    return new Response(JSON.stringify({ error: "PC sign-in unavailable", reason }), {
      status,
      headers: { ...cors, "Content-Type": "application/json" },
    });
  };

  pc.options(PC_SIGN_IN_CODE_PATH, (c) => {
    if (c.req.header("Origin") !== deps.allowedOrigin) return c.body(null, 403);
    return new Response(null, {
      status: 204,
      headers: { ...cors, "Access-Control-Allow-Methods": "GET", "Access-Control-Max-Age": "600" },
    });
  });

  pc.get(PC_SIGN_IN_CODE_PATH, async (c) => {
    // A cross-origin fetch always carries Origin; nothing else may take a code.
    if (c.req.header("Origin") !== deps.allowedOrigin) return refuse(403, "origin_not_allowed");
    const pem = xfccCertificatePem(c.req.header("X-Forwarded-Client-Cert"));
    if (!pem) return refuse(401, "no_certificate");
    const key = certificateP256Key(pem);
    if (!key) return refuse(401, "unsupported_certificate");
    // An agent device (src/agent-device.ts) never signs a browser in: that would make the
    // agents' account its sponsor, Nelson, in the browser.
    const devices = (await deps.liveDevices()).filter((d) => !isAgentDevice(d.name));
    const dev = devices.find((d) => {
      const k = p256Key(d.publicKeyJwk);
      return k !== null && k.x === key.x && k.y === key.y;
    });
    if (!dev) return refuse(401, "device_not_registered");
    // As the native-desktop sign-in does: a pending account gets nothing to sign in with.
    const role = await deps.userRole(dev.userId);
    if (role !== "admin" && role !== "user") return refuse(403, "account_not_approved");
    await deps.touchDevice(dev.id);
    const { code, expiresIn } = deps.codes.issue({ deviceId: dev.id, deviceName: dev.name, userId: dev.userId });
    return new Response(JSON.stringify({ code, expires_in: expiresIn }), {
      status: 200,
      headers: { ...cors, "Content-Type": "application/json" },
    });
  });

  pc.all("*", (c) => c.text("not found", 404));
  return pc;
}

/**
 * The main port never serves the code endpoint, whatever the Host: a request there can come
 * from anything that reaches the Service, which can write any header it likes. Registered
 * before every other route on the main app.
 */
export function pcCodeOffMainPort(): MiddlewareHandler {
  return async (c, next) => {
    if (new URL(c.req.url).pathname === PC_SIGN_IN_CODE_PATH) return c.text("not found", 404);
    await next();
  };
}

/** The PC app's own container port: what makes a request "came through the gateway's PC
 *  listener". The Service's `pc` port, which only the PC listener's route targets and the
 *  NetworkPolicy opens to the gateway's Envoy pods alone (k8s/templates/pc-sign-in.yaml). */
export const PC_SIGN_IN_PORT = 8081;

/**
 * Serve the two apps on their own ports, in one process: the main app on `ports.main`, the PC
 * app on `ports.pc` and nowhere else. Port 0 picks a free port (the tests).
 */
export function serveMainAndPc(
  apps: { main: Hono; pc: Hono },
  ports: { main: number; pc: number },
  listening: (which: "main" | "pc", port: number) => void = () => {},
): { main: ServerType; pc: ServerType } {
  return {
    main: serve({ fetch: apps.main.fetch, port: ports.main }, (info) => listening("main", info.port)),
    pc: serve({ fetch: apps.pc.fetch, port: ports.pc }, (info) => listening("pc", info.port)),
  };
}

// ── Pages' paths ─────────────────────────────────────────────────────────────────────────

/** The Microsoft sign-in a failed PC sign-in falls back to: what a signed-out visitor got
 *  before PC sign-in existed. */
export function microsoftSignInPath(callbackURL: string, oauthQuery?: string | null): string {
  const params = new URLSearchParams({ callbackURL });
  if (oauthQuery) params.set("oauth_query", oauthQuery);
  return `/sign-in/microsoft?${params}`;
}

/** Where a signed-out visitor goes first: the page that tries PC sign-in, then falls back to
 *  microsoftSignInPath with the same arguments. */
export function pcSignInPath(callbackURL: string, oauthQuery?: string | null): string {
  const params = new URLSearchParams({ callbackURL });
  if (oauthQuery) params.set("oauth_query", oauthQuery);
  return `/pc-sign-in?${params}`;
}

// ── Redeem: a Better Auth endpoint ───────────────────────────────────────────────────────

export interface PcRedeemDeps {
  codes: PcCodeStore;
  /** The device row if it is still live (not revoked). */
  liveDevice(id: string): Promise<{ id: string; userId: string; name: string } | null>;
}

/**
 * POST /api/auth/pc/redeem  body { code, callbackURL?, oauth_query? }  →  { redirect, url }
 *
 * A Better Auth endpoint, so that the session it creates is an ordinary one, its cookie is set
 * by Better Auth's own setSessionCookie, Better Auth's origin check validates callbackURL, and
 * the oauth-provider plugin's hooks see it: the before-hook takes `oauth_query`, and the
 * after-hook, seeing a session cookie set, re-enters authorize and answers with the relying
 * party's redirect in place of this one. Only auth's own pages may call it.
 */
export function pcSignInPlugin(deps: PcRedeemDeps) {
  return {
    id: "pc-sign-in",
    endpoints: {
      pcSignInRedeem: createAuthEndpoint(
        "/pc/redeem",
        { method: "POST", use: [formCsrfMiddleware] },
        async (ctx) => {
          const refused = (status: "UNAUTHORIZED" | "FORBIDDEN", reason: string) => {
            log.warn("pc sign-in refused", { reason });
            return new APIError(status, { message: "PC sign-in unavailable", code: reason });
          };
          if (ctx.request?.headers.get("origin") !== new URL(ctx.context.baseURL).origin) {
            throw refused("FORBIDDEN", "origin_not_allowed");
          }
          const body = (ctx.body ?? {}) as Record<string, unknown>;
          const grant = deps.codes.take(body.code);
          if (!grant) throw refused("UNAUTHORIZED", "invalid_code");
          const dev = await deps.liveDevice(grant.deviceId);
          if (!dev || dev.userId !== grant.userId || isAgentDevice(dev.name)) throw refused("UNAUTHORIZED", "device_revoked");
          const user = await ctx.context.internalAdapter.findUserById(grant.userId);
          const role = (user as { role?: unknown } | null)?.role;
          if (!user || (role !== "admin" && role !== "user")) throw refused("FORBIDDEN", "account_not_approved");
          const session = await ctx.context.internalAdapter.createSession(user.id);
          if (!session) throw new APIError("INTERNAL_SERVER_ERROR", { message: "failed to create a session" });
          await setSessionCookie(ctx, { session, user });
          log.info("pc sign-in", { device: dev.name, email: user.email });
          const callbackURL = typeof body.callbackURL === "string" && body.callbackURL ? body.callbackURL : "/";
          return ctx.json({ redirect: true, url: callbackURL });
        },
      ),
    },
  } satisfies BetterAuthPlugin;
}
