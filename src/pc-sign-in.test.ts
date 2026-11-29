// PC sign-in (src/pc-sign-in.ts, AUT-13): the PC port's code endpoint, the split between the
// PC port and the main port, and the redeem endpoint against a real Better Auth over PGlite,
// including the resumed OAuth authorization a relying party is waiting on.
import assert from "node:assert/strict";
import test from "node:test";
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { Hono } from "hono";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins";
import { oauthProvider } from "@better-auth/oauth-provider";
import { KyselyPGlite } from "kysely-pglite";
import { OAUTH_CLIENT_IDS, hashClientSecret, reconcileOAuthClients } from "./oauth-clients.js";
import { signedOAuthQuery } from "./oidc-login-provider.js";
import {
  PC_SIGN_IN_CERT_DN,
  PC_SIGN_IN_CODE_PATH,
  PC_SIGN_IN_CODE_TTL_SECONDS,
  certificateP256Key,
  createPcCodeStore,
  createPcHostApp,
  microsoftSignInPath,
  p256Key,
  PC_SIGN_IN_PORT,
  pcCodeOffMainPort,
  pcSignInPath,
  pcSignInPlugin,
  serveMainAndPc,
  xfccCertificatePem,
  type PcHostDeps,
} from "./pc-sign-in.js";

const MAIN_ORIGIN = "https://auth.example.test";
const PC_HOST = "pc.auth.example.test";
const PEER_ORIGIN = "https://homepage.example.test";

// ── A self-signed certificate, built the way the PC builds its own ─────────────────────────

function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}
const seq = (...p: Buffer[]) => der(0x30, ...p);
const oid = (bytes: number[]) => der(0x06, Buffer.from(bytes));
const ECDSA_SHA256 = oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
const name = (cn: string) => seq(der(0x31, seq(oid([0x55, 0x04, 0x03]), der(0x13, Buffer.from(cn)))));

/** A self-signed X.509 certificate over `key`, subject and issuer CN=`cn`. */
function selfSignedPem(key: { privateKey: KeyObject; publicKey: KeyObject }, cn = "romaine.life PC sign-in"): string {
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.from([1])),
    seq(ECDSA_SHA256),
    name(cn),
    seq(der(0x17, Buffer.from("260101000000Z")), der(0x17, Buffer.from("360101000000Z"))),
    name(cn),
    key.publicKey.export({ type: "spki", format: "der" }),
  );
  const signature = sign("sha256", tbs, key.privateKey);
  const cert = seq(tbs, seq(ECDSA_SHA256), der(0x03, Buffer.from([0]), signature));
  const b64 = cert.toString("base64").match(/.{1,64}/g)!.join("\n");
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

/** The header Envoy writes with SanitizeSet and certDetailsToAdd [Cert]. */
function xfcc(pem: string): string {
  const hash = createHash("sha256").update(pem).digest("hex");
  return `Hash=${hash};Cert="${encodeURIComponent(pem)}"`;
}

function p256() {
  return generateKeyPairSync("ec", { namedCurve: "P-256" });
}

const jwkOf = (key: KeyObject) => {
  const { kty, crv, x, y } = key.export({ format: "jwk" });
  return { kty, crv, x, y };
};

// ── Forwarded certificate ──────────────────────────────────────────────────────────────────

test("the certificate DN is the constant every PC's certificate carries", () => {
  assert.equal(PC_SIGN_IN_CERT_DN, "CN=romaine.life PC sign-in");
});

test("an Envoy XFCC header yields the PEM, and its key is the certificate's", () => {
  const key = p256();
  const pem = selfSignedPem(key);
  assert.equal(xfccCertificatePem(xfcc(pem)), pem);
  assert.deepEqual(certificateP256Key(pem), p256Key(jwkOf(key.publicKey)));
});

test("an XFCC header with no Cert, several elements or two Certs is refused", () => {
  const pem = selfSignedPem(p256());
  assert.equal(xfccCertificatePem(undefined), null);
  assert.equal(xfccCertificatePem(""), null);
  assert.equal(xfccCertificatePem("Hash=abc;Subject=\"CN=x\""), null);
  assert.equal(xfccCertificatePem(`${xfcc(pem)},${xfcc(pem)}`), null, "SanitizeSet writes one element");
  assert.equal(xfccCertificatePem(`${xfcc(pem)};Cert="${encodeURIComponent(pem)}"`), null);
  assert.equal(xfccCertificatePem(`Cert="%E0%A4%A"`), null, "bad percent-encoding");
});

test("a quoted Subject holding , and ; does not split the element", () => {
  const pem = selfSignedPem(p256());
  assert.equal(xfccCertificatePem(`Subject="CN=a,O=b;c";${xfcc(pem)}`), pem);
});

test("coordinates compare by value whatever the encoder's padding or leading zeros", () => {
  const x = Buffer.alloc(32, 7);
  x[0] = 0;
  const y = Buffer.alloc(32, 9);
  const stripped = { kty: "EC", crv: "P-256", x: x.subarray(1).toString("base64url"), y: y.toString("base64url") };
  const padded = { kty: "EC", crv: "P-256", x: x.toString("base64") .replace(/\+/g, "-").replace(/\//g, "_"), y: y.toString("base64url") };
  assert.deepEqual(p256Key(stripped), p256Key(padded));
  assert.equal(p256Key({ kty: "EC", crv: "P-384", x: "AA", y: "AA" }), null);
  assert.equal(p256Key({ kty: "RSA", n: "AA", e: "AQAB" }), null);
});

test("a non-P-256 certificate key is refused", () => {
  const pem = selfSignedPem(generateKeyPairSync("ec", { namedCurve: "P-384" }));
  assert.equal(certificateP256Key(pem), null);
  assert.equal(certificateP256Key("not a certificate"), null);
});

// ── One-time codes ─────────────────────────────────────────────────────────────────────────

const GRANT = { deviceId: "dev_1", deviceName: "nelsonpc", userId: "u_1" };

test("a code is good once", () => {
  const codes = createPcCodeStore();
  const { code, expiresIn } = codes.issue(GRANT);
  assert.equal(expiresIn, PC_SIGN_IN_CODE_TTL_SECONDS);
  assert.equal(codes.take(code)?.userId, "u_1");
  assert.equal(codes.take(code), null);
});

test("a code expires after 60 seconds, and an unknown one is nothing", () => {
  let now = 1_000_000;
  const codes = createPcCodeStore(() => now);
  const { code } = codes.issue(GRANT);
  now += 59_999;
  const early = codes.issue(GRANT).code;
  assert.ok(codes.take(early));
  now += 1;
  assert.equal(codes.take(code), null);
  assert.equal(codes.take("never-issued"), null);
  assert.equal(codes.take(undefined), null);
  assert.equal(codes.size(), 0, "expired codes are pruned");
});

// ── The PC host ────────────────────────────────────────────────────────────────────────────

function pcHost(overrides: Partial<PcHostDeps> & { devices?: Array<{ id: string; userId: string; name: string; publicKeyJwk: unknown }>; roles?: Record<string, string> } = {}) {
  const touched: string[] = [];
  let lookups = 0;
  const codes = overrides.codes ?? createPcCodeStore();
  const app = createPcHostApp({
    allowedOrigin: MAIN_ORIGIN,
    codes,
    liveDevices: async () => {
      lookups++;
      return overrides.devices ?? [];
    },
    userRole: async (id) => overrides.roles?.[id] ?? null,
    touchDevice: async (id) => {
      touched.push(id);
    },
  });
  return { app, codes, touched, lookups: () => lookups };
}

function codeRequest(headers: Record<string, string>) {
  return new Request(`https://${PC_HOST}${PC_SIGN_IN_CODE_PATH}`, { headers: { origin: MAIN_ORIGIN, ...headers } });
}

test("a live device's certificate gets a code for its sponsor, readable by auth alone", async () => {
  const key = p256();
  const h = pcHost({
    devices: [{ id: "dev_1", userId: "u_1", name: "nelsonpc", publicKeyJwk: jwkOf(key.publicKey) }],
    roles: { u_1: "admin" },
  });
  const res = await h.app.fetch(codeRequest({ "x-forwarded-client-cert": xfcc(selfSignedPem(key)) }));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("access-control-allow-origin"), MAIN_ORIGIN);
  assert.equal(res.headers.get("access-control-allow-credentials"), "true");
  assert.equal(res.headers.get("cache-control"), "no-store");
  const body = (await res.json()) as { code: string; expires_in: number };
  assert.equal(body.expires_in, 60);
  assert.deepEqual(h.touched, ["dev_1"], "last_used_at is updated");
  assert.equal(h.codes.take(body.code)?.deviceName, "nelsonpc");
});

test("an agent device's key never signs a browser in as its sponsor (SES-314)", async () => {
  const key = p256();
  const h = pcHost({
    devices: [{ id: "dev_a", userId: "u_1", name: "agent-nelsonpc", publicKeyJwk: jwkOf(key.publicKey) }],
    roles: { u_1: "admin" },
  });
  const res = await h.app.fetch(codeRequest({ "x-forwarded-client-cert": xfcc(selfSignedPem(key)) }));
  assert.equal(res.status, 401);
  assert.equal(((await res.json()) as { reason: string }).reason, "device_not_registered");
  assert.deepEqual(h.touched, []);
  assert.equal(h.codes.size(), 0);
});

test("no certificate, or a key no live device has, is 401", async () => {
  const h = pcHost({ devices: [{ id: "dev_1", userId: "u_1", name: "nelsonpc", publicKeyJwk: jwkOf(p256().publicKey) }], roles: { u_1: "admin" } });
  const none = await h.app.fetch(codeRequest({}));
  assert.equal(none.status, 401);
  assert.equal(none.headers.get("access-control-allow-origin"), MAIN_ORIGIN, "the page can read the refusal and fall back");
  const other = await h.app.fetch(codeRequest({ "x-forwarded-client-cert": xfcc(selfSignedPem(p256())) }));
  assert.equal(other.status, 401);
  assert.equal(((await other.json()) as { reason: string }).reason, "device_not_registered");
  assert.equal(h.codes.size(), 0);
});

test("a revoked device's certificate is 401: only live rows are matched", async () => {
  // liveDevices is the revoked_at IS NULL read; a revoked row is simply absent from it.
  const key = p256();
  const h = pcHost({ devices: [], roles: { u_1: "admin" } });
  const res = await h.app.fetch(codeRequest({ "x-forwarded-client-cert": xfcc(selfSignedPem(key)) }));
  assert.equal(res.status, 401);
  assert.deepEqual(h.touched, []);
});

test("a pending sponsor gets no code", async () => {
  const key = p256();
  const h = pcHost({
    devices: [{ id: "dev_1", userId: "u_1", name: "nelsonpc", publicKeyJwk: jwkOf(key.publicKey) }],
    roles: { u_1: "pending" },
  });
  const res = await h.app.fetch(codeRequest({ "x-forwarded-client-cert": xfcc(selfSignedPem(key)) }));
  assert.equal(res.status, 403);
  assert.equal(((await res.json()) as { reason: string }).reason, "account_not_approved");
  assert.deepEqual(h.touched, []);
  assert.equal(h.codes.size(), 0);
});

test("CORS is exact: another origin gets no code and no Allow-Origin of its own", async () => {
  const key = p256();
  const h = pcHost({ devices: [{ id: "dev_1", userId: "u_1", name: "nelsonpc", publicKeyJwk: jwkOf(key.publicKey) }], roles: { u_1: "admin" } });
  const res = await h.app.fetch(codeRequest({ origin: "https://homepage.romaine.life", "x-forwarded-client-cert": xfcc(selfSignedPem(key)) }));
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("access-control-allow-origin"), MAIN_ORIGIN);
  assert.equal(h.codes.size(), 0);
  const preflight = await h.app.fetch(new Request(`https://${PC_HOST}${PC_SIGN_IN_CODE_PATH}`, { method: "OPTIONS", headers: { origin: MAIN_ORIGIN } }));
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("access-control-allow-origin"), MAIN_ORIGIN);
  assert.equal(preflight.headers.get("access-control-allow-credentials"), "true");
});

// ── The port split ─────────────────────────────────────────────────────────────────────────

/** The two apps as server.ts serves them, on real ports, and a raw HTTP client that can set
 *  Host as anything reaching the Service could. */
async function servedPorts() {
  const key = p256();
  const h = pcHost({ devices: [{ id: "dev_1", userId: "u_1", name: "nelsonpc", publicKeyJwk: jwkOf(key.publicKey) }], roles: { u_1: "admin" } });
  const main = new Hono();
  main.use("*", pcCodeOffMainPort());
  main.get("/", (c) => c.text("dashboard"));
  main.get("/health", (c) => c.text("ok"));
  main.on(["GET", "POST"], "/api/auth/*", (c) => c.text("better auth"));
  const ports: Record<"main" | "pc", number> = { main: 0, pc: 0 };
  const servers = serveMainAndPc({ main, pc: h.app }, { main: 0, pc: 0 });
  await Promise.all((["main", "pc"] as const).map((which) => new Promise<void>((resolve) => {
    const s = servers[which];
    const done = () => {
      ports[which] = (s.address() as AddressInfo).port;
      resolve();
    };
    if (s.listening) done();
    else s.once("listening", done);
  })));
  const send = (which: "main" | "pc", path: string, headers: Record<string, string>, method = "GET") =>
    new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = httpRequest({ host: "127.0.0.1", port: ports[which], path, method, headers }, (res) => {
        let body = "";
        res.on("data", (chunk) => (body += chunk));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
      });
      req.on("error", reject);
      req.end();
    });
  const close = () => Promise.all(Object.values(servers).map((s) => new Promise((r) => s.close(r))));
  return { h, send, close, header: xfcc(selfSignedPem(key)) };
}

test("the PC app has its own default port, apart from the main one", () => {
  assert.equal(PC_SIGN_IN_PORT, 8081);
});

test("the PC port answers the code endpoint and nothing else", async (t) => {
  const s = await servedPorts();
  t.after(s.close);
  const ok = await s.send("pc", PC_SIGN_IN_CODE_PATH, { host: PC_HOST, origin: MAIN_ORIGIN, "x-forwarded-client-cert": s.header });
  assert.equal(ok.status, 200, ok.body);
  for (const path of ["/", "/health", "/api/auth/get-session", "/api/auth/pc/redeem", `${PC_SIGN_IN_CODE_PATH}/`, "/admin"]) {
    const res = await s.send("pc", path, { host: PC_HOST, origin: MAIN_ORIGIN, "x-forwarded-client-cert": s.header });
    assert.equal(res.status, 404, `${path} must not be served on the PC port`);
  }
  const post = await s.send("pc", "/api/auth/pc/redeem", { host: PC_HOST, origin: MAIN_ORIGIN }, "POST");
  assert.equal(post.status, 404);
});

test("a forged forwarded certificate sent to the main port gets nothing, whatever the Host", async (t) => {
  // What any pod reaching auth:80 could send: the PC host's name and a certificate over the
  // PC's (public) key.
  const s = await servedPorts();
  t.after(s.close);
  for (const host of [PC_HOST, "auth.example.test", "auth.auth.svc.cluster.local"]) {
    const res = await s.send("main", PC_SIGN_IN_CODE_PATH, { host, origin: MAIN_ORIGIN, "x-forwarded-client-cert": s.header });
    assert.equal(res.status, 404, `Host ${host} must not reach the code endpoint on the main port`);
  }
  assert.equal(s.h.lookups(), 0, "no device lookup happens on the main port");
  assert.equal(s.h.codes.size(), 0);
  const other = await s.send("main", "/", { host: PC_HOST, "x-forwarded-client-cert": s.header });
  assert.equal(other.body, "dashboard", "the main port serves its own routes, never the PC app");
});

test("sign-in paths carry the callback and the pending authorization", () => {
  assert.equal(pcSignInPath("/admin"), "/pc-sign-in?callbackURL=%2Fadmin");
  assert.equal(microsoftSignInPath("/admin"), "/sign-in/microsoft?callbackURL=%2Fadmin");
  assert.equal(pcSignInPath("/", "a=1&sig=x"), "/pc-sign-in?callbackURL=%2F&oauth_query=a%3D1%26sig%3Dx");
  assert.equal(microsoftSignInPath("/", "a=1&sig=x"), "/sign-in/microsoft?callbackURL=%2F&oauth_query=a%3D1%26sig%3Dx");
});

// ── Redeem, against a real Better Auth ─────────────────────────────────────────────────────

function platformClaims(user: Record<string, unknown>): Record<string, unknown> {
  const role = typeof user.role === "string" ? user.role : "user";
  return { role, groups: [role] };
}

async function boot() {
  const { dialect, client } = await KyselyPGlite.create();
  process.env.OIDC_GRAFANA_CLIENT_SECRET = "grafana-test-secret";
  process.env.OIDC_CHESS_TACTICS_CLIENT_SECRET = "chess-tactics-test-secret";
  const clock = { offset: 0 };
  const codes = createPcCodeStore(() => Date.now() + clock.offset);
  const auth = betterAuth({
    baseURL: MAIN_ORIGIN,
    // A peer app: trusted for callbacks and CORS, but not one of auth's own pages.
    trustedOrigins: [PEER_ORIGIN],
    secret: "pc-sign-in-test-secret-not-a-real-one",
    database: { dialect, type: "postgres" },
    emailAndPassword: { enabled: true },
    user: {
      additionalFields: {
        role: { type: "string", defaultValue: "pending", input: false },
        apps: { type: "string", defaultValue: "{}", input: false },
      },
    },
    plugins: [
      jwt({ jwks: { keyPairConfig: { alg: "RS256" } }, jwt: { issuer: MAIN_ORIGIN } }),
      oauthProvider({
        loginPage: "/",
        consentPage: "/",
        storeClientSecret: { hash: async (secret: string) => hashClientSecret(secret) },
        storeTokens: "hashed",
        allowDynamicClientRegistration: false,
        scopes: ["openid", "email", "profile", "offline_access"],
        cachedTrustedClients: new Set(OAUTH_CLIENT_IDS),
        customIdTokenClaims: ({ user }) => platformClaims(user as Record<string, unknown>),
        customUserInfoClaims: ({ user }) => platformClaims(user as Record<string, unknown>),
      }),
      pcSignInPlugin({
        codes,
        liveDevice: async (id) => {
          const res = await client.query<{ id: string; user_id: string; name: string }>(
            `SELECT id, user_id, name FROM "device" WHERE id = $1 AND revoked_at IS NULL`, [id]);
          const r = res.rows[0];
          return r ? { id: r.id, userId: r.user_id, name: r.name } : null;
        },
      }),
    ],
  });
  const { runMigrations } = await getMigrations((auth as unknown as { options: Record<string, unknown> }).options as never);
  await runMigrations();
  await client.exec(readFileSync(new URL("../drizzle/0004-device.sql", import.meta.url), "utf8"));
  await reconcileOAuthClients(auth as never);

  const call = (path: string, init: RequestInit = {}) => auth.handler(new Request(`${MAIN_ORIGIN}/api/auth${path}`, init));
  const signUp = await call("/sign-up/email", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "owner@romaine.life", name: "Owner", password: "pc-sign-in-test-password" }),
  });
  const { user } = (await signUp.json()) as { user: { id: string } };
  await client.query(`UPDATE "user" SET role = 'admin'`);
  await client.query(`INSERT INTO "device" (id, user_id, name, public_key_jwk) VALUES ('dev_1', $1, 'nelsonpc', '{}')`, [user.id]);
  const issue = () => codes.issue({ deviceId: "dev_1", deviceName: "nelsonpc", userId: user.id }).code;

  /** What the sign-in page's fetch sends. */
  const redeem = (body: Record<string, unknown>, headers: Record<string, string> = {}) =>
    call("/pc/redeem", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: MAIN_ORIGIN,
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "sec-fetch-dest": "empty",
        ...headers,
      },
      body: JSON.stringify(body),
    });
  return { auth, client, codes, clock, call, redeem, issue, userId: user.id };
}

type Harness = Awaited<ReturnType<typeof boot>>;

const cookieOf = (res: Response) => (res.headers.getSetCookie?.() ?? []).map((v) => v.split(";", 1)[0]).join("; ");

async function sessionUser(h: Harness, cookie: string) {
  const res = await h.call("/get-session", { headers: { cookie } });
  const body = (await res.json()) as { user?: { id: string; role: string } } | null;
  return body?.user ?? null;
}

test("a redeemed code is a normal session for the sponsor, with the sponsor's role", async () => {
  const h = await boot();
  const res = await h.redeem({ code: h.issue(), callbackURL: "/admin" });
  assert.equal(res.status, 200, await res.clone().text());
  assert.deepEqual(await res.json(), { redirect: true, url: "/admin" });
  const setCookie = (res.headers.getSetCookie?.() ?? []).find((c) => c.includes("session_token="));
  assert.ok(setCookie, "the session cookie is set");
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /Secure/i);
  const u = await sessionUser(h, cookieOf(res));
  assert.equal(u?.id, h.userId, "the same user row a Microsoft sign-in lands on");
  assert.equal(u?.role, "admin");
});

test("a code redeems once, and an expired or unknown one not at all", async () => {
  const h = await boot();
  const code = h.issue();
  assert.equal((await h.redeem({ code })).status, 200);
  const again = await h.redeem({ code });
  assert.equal(again.status, 401);
  assert.equal(cookieOf(again), "", "no session from a replayed code");
  assert.equal((await h.redeem({ code: "never-issued" })).status, 401);
  assert.equal((await h.redeem({})).status, 401);
});

test("a code older than 60 seconds signs nobody in", async () => {
  const h = await boot();
  const code = h.issue();
  h.clock.offset = PC_SIGN_IN_CODE_TTL_SECONDS * 1000;
  const res = await h.redeem({ code });
  assert.equal(res.status, 401);
  assert.equal(cookieOf(res), "");
});

test("a device revoked between code and redeem signs nobody in", async () => {
  const h = await boot();
  const code = h.issue();
  await h.client.query(`UPDATE "device" SET revoked_at = now()`);
  const res = await h.redeem({ code });
  assert.equal(res.status, 401);
  assert.equal(cookieOf(res), "");
});

test("a sponsor demoted to pending between code and redeem signs nobody in", async () => {
  const h = await boot();
  const code = h.issue();
  await h.client.query(`UPDATE "user" SET role = 'pending'`);
  const res = await h.redeem({ code });
  assert.equal(res.status, 403);
  assert.equal(cookieOf(res), "");
});

test("only auth's own pages may redeem, and only to a trusted callback", async () => {
  const h = await boot();
  const foreign = await h.redeem({ code: h.issue() }, { origin: "https://evil.example", "sec-fetch-site": "cross-site" });
  assert.equal(foreign.status, 403);
  assert.equal(cookieOf(foreign), "");
  const peer = await h.redeem({ code: h.issue() }, { origin: PEER_ORIGIN, "sec-fetch-site": "same-site" });
  assert.equal(peer.status, 403, "a trusted peer app is still not auth's own page");
  assert.equal(cookieOf(peer), "");
  const offsite = await h.redeem({ code: h.issue(), callbackURL: "https://evil.example/steal" });
  assert.equal(offsite.status, 403, "Better Auth's origin check refuses an untrusted callbackURL");
  assert.equal(cookieOf(offsite), "");
});

test("a pending OIDC authorization resumes into the relying party after PC sign-in", async () => {
  const h = await boot();
  const verifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    client_id: "chess-tactics",
    response_type: "code",
    redirect_uri: "https://chess-tactics.com/api/auth/callback",
    scope: "openid profile email offline_access",
    state: "state-value",
    nonce: "nonce-value",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  const bounce = await h.call(`/oauth2/authorize?${query}`);
  const loginPage = bounce.headers.get("location");
  assert.ok(loginPage && loginPage.startsWith("/?"), `expected a login-page bounce, got ${loginPage}`);
  const pending = signedOAuthQuery(new URL(loginPage, MAIN_ORIGIN).search);
  assert.ok(pending);

  const res = await h.redeem({ code: h.issue(), callbackURL: "/", oauth_query: pending });
  assert.equal(res.status, 200, await res.clone().text());
  const body = (await res.json()) as { redirect: boolean; url: string };
  assert.ok(body.url.startsWith("https://chess-tactics.com/api/auth/callback"), `must resume into the relying party, got ${body.url}`);
  const resumed = new URL(body.url);
  assert.equal(resumed.searchParams.get("state"), "state-value");
  const code = resumed.searchParams.get("code");
  assert.ok(code, "the resumed redirect carries a code");
  const token = await h.call("/oauth2/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: "https://chess-tactics.com/api/auth/callback",
      client_id: "chess-tactics",
      client_secret: "chess-tactics-test-secret",
      code_verifier: verifier,
    }).toString(),
  });
  assert.equal(token.status, 200, await token.clone().text());
  assert.ok(cookieOf(res).includes("session_token="), "the auth session is set too, for SSO");
});

test("a tampered oauth_query is refused before any session exists", async () => {
  const h = await boot();
  const code = h.issue();
  const res = await h.redeem({ code, oauth_query: "client_id=chess-tactics&exp=9999999999&sig=forged" });
  assert.equal(res.status, 400);
  assert.equal(cookieOf(res), "");
});
