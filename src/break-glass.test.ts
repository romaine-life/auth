import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { getTableColumns } from "drizzle-orm";
import { KyselyPGlite } from "kysely-pglite";
import { breakGlassGrant } from "./db/schema.js";
import { AZURE_GRANT_DEFAULT_MINUTES, AzureAccessError } from "./azure-access.js";
import {
  APPROVAL_GIVE_URL,
  BREAK_GLASS_AUDIENCE,
  BREAK_GLASS_SCHEMA_SQL,
  BREAK_GLASS_TOKEN_TTL_SECONDS,
  breakGlassGiveHash,
  breakGlassTokenTtlSeconds,
  SCOPE_REQUIRED_MESSAGE,
  clusterTokenGrant,
  parseBreakGlassGive,
  parseClusterTokenSession,
  parseBreakGlassRequest,
  parseScope,
  scopeSignsClusterToken,
} from "./break-glass.js";
import { resolveAudience } from "./device-helpers.js";
import { machineRequestHash } from "./machine-helpers.js";

const SESSION = "0f8e2c1a-5b7d-4e2f-9a31-6c4d8b2e7f10";

test("a request names its session, with Azure access's reason and duration rules", () => {
  assert.deepEqual(parseBreakGlassRequest({ reason: " move  the runner keys ", session: ` ${SESSION} `, scope: "ssh upstairspc" }),
    { reason: "move the runner keys", minutes: AZURE_GRANT_DEFAULT_MINUTES, session: SESSION, scope: "ssh upstairspc" });
  assert.deepEqual(parseBreakGlassRequest({ reason: "x", minutes: 15, session: SESSION, scope: "cluster" }),
    { reason: "x", minutes: 15, session: SESSION, scope: "cluster" });
  for (const body of [
    { reason: "x", scope: "cluster" },
    { reason: "x", session: "  ", scope: "cluster" },
    { reason: "x", session: 42, scope: "cluster" },
    { reason: "x", session: "a b", scope: "cluster" },
    { reason: "x", session: "<script>", scope: "cluster" },
    { reason: "x", session: "a".repeat(129), scope: "cluster" },
    { session: SESSION, scope: "cluster" },
    { reason: "x", session: SESSION, minutes: 14, scope: "cluster" },
    { reason: "x", session: SESSION, minutes: 481, scope: "cluster" },
  ]) {
    assert.throws(() => parseBreakGlassRequest(body as Record<string, unknown>), AzureAccessError, JSON.stringify(body));
  }
});

test("a cluster token never outlives its grant", () => {
  const now = new Date("2026-11-26T12:00:00Z");
  assert.equal(breakGlassTokenTtlSeconds(new Date(now.getTime() + 3600_000), now), BREAK_GLASS_TOKEN_TTL_SECONDS);
  assert.equal(BREAK_GLASS_TOKEN_TTL_SECONDS, 600);
  assert.equal(breakGlassTokenTtlSeconds(new Date(now.getTime() + 90_000), now), 90);
  assert.ok(breakGlassTokenTtlSeconds(new Date(now.getTime() - 1000), now) <= 0);
});

test("a device may ask for the home cluster's break-glass audience", () => {
  assert.equal(BREAK_GLASS_AUDIENCE, "home-cluster-break-glass");
  assert.deepEqual(resolveAudience("home-cluster-break-glass"), { audience: "home-cluster-break-glass", ttlSeconds: 600 });
});

test("a request without a scope is refused scope_required: break-glass is Nelson's to give", () => {
  for (const body of [
    { reason: "x", session: SESSION },
    { reason: "x", session: SESSION, scope: null },
    { reason: "x", session: SESSION, scope: "" },
    { reason: "x", session: SESSION, scope: "   " },
  ]) {
    assert.throws(() => parseBreakGlassRequest(body as Record<string, unknown>),
      (e: unknown) => e instanceof AzureAccessError && e.reason === "scope_required" && e.status === 400
        && e.message === SCOPE_REQUIRED_MESSAGE, JSON.stringify(body));
  }
  assert.match(SCOPE_REQUIRED_MESSAGE, /break-glass is Nelson's to give/);
  assert.match(SCOPE_REQUIRED_MESSAGE, /--kind scoped --scope/);
});

test("a request names a scope, normalized", () => {
  assert.equal(parseBreakGlassRequest({ reason: "x", session: SESSION, scope: "  ssh \t upstairspc " }).scope, "ssh upstairspc");
  for (const [raw, scope] of [
    ["ssh *", "ssh *"],
    ["web *.ups.com", "web *.ups.com"],
    ["web www.ups.com", "web www.ups.com"],
    ["gh romaine-life/*", "gh romaine-life/*"],
    ["tea romaine-life/auth", "tea romaine-life/auth"],
    ["ssh nelson@upstairspc:22", "ssh nelson@upstairspc:22"],
    ["cluster", "cluster"],
    ["openproject", "openproject"],
    ["argocd", "argocd"],
    ["tofu", "tofu"],
    ["adb", "adb"],
    [`ssh ${"a".repeat(200)}`, `ssh ${"a".repeat(200)}`],
  ]) {
    assert.equal(parseScope(raw), scope, raw);
  }
});

test("a scope outside the grammar is refused invalid_request", () => {
  for (const raw of [
    42, ["ssh", "x"], "ssh", "web", "gh", "tea", "cluster home", "tofu x", "kubectl", "SSH upstairspc",
    "ssh a b", "ssh up stairs", "ssh <script>", "web https://x?y", "gh a,b", `ssh ${"a".repeat(201)}`, "toString", "__proto__ x",
  ]) {
    assert.throws(() => parseBreakGlassRequest({ reason: "x", session: SESSION, scope: raw }),
      (e: unknown) => e instanceof AzureAccessError && e.reason === "invalid_request" && e.status === 400, JSON.stringify(raw));
  }
});

test("only a full grant or one scoped to cluster signs the cluster token", () => {
  assert.equal(scopeSignsClusterToken(null), true);
  assert.equal(scopeSignsClusterToken("cluster"), true);
  for (const scope of ["ssh upstairspc", "ssh *", "web *", "gh romaine-life/*", "openproject", "argocd", "tofu", "adb"]) {
    assert.equal(scopeSignsClusterToken(scope), false, scope);
  }
});

test("a give is full break-glass for a session, 15 to 480 minutes", () => {
  assert.deepEqual(parseBreakGlassGive({ kind: "break-glass", session: SESSION, minutes: 120, assertion: "x" }),
    { kind: "break-glass", session: SESSION, minutes: 120 });
  for (const body of [
    { kind: "scoped", session: SESSION, minutes: 60 },
    { kind: "azure-access", session: SESSION, minutes: 60 },
    { session: SESSION, minutes: 60 },
    { kind: "break-glass", minutes: 60 },
    { kind: "break-glass", session: "a b", minutes: 60 },
    { kind: "break-glass", session: SESSION },
    { kind: "break-glass", session: SESSION, minutes: "60" },
    { kind: "break-glass", session: SESSION, minutes: 14 },
    { kind: "break-glass", session: SESSION, minutes: 481 },
    { kind: "break-glass", session: SESSION, minutes: 60.5 },
  ]) {
    assert.throws(() => parseBreakGlassGive(body as Record<string, unknown>),
      (e: unknown) => e instanceof AzureAccessError && e.reason === "invalid_request", JSON.stringify(body));
  }
});

test("a give's hash is the sorted-key JSON Go's client signs", () => {
  // The same vector is in internal/client/break-glass_test.go: both sides must hash the same bytes.
  assert.equal(APPROVAL_GIVE_URL, "https://auth.romaine.life/api/approvals/give");
  assert.equal(breakGlassGiveHash({ kind: "break-glass", session: SESSION, minutes: 120 }),
    createHash("sha256").update(`{"kind":"break-glass","minutes":"120","session":"${SESSION}"}`).digest("hex"));
});

test("startup's schema adds the scope column to a table made before it, and maps the model", async () => {
  const { client } = await KyselyPGlite.create();
  // The table as it stood before scoped grants, with a full grant in it.
  await client.exec(BREAK_GLASS_SCHEMA_SQL.replace(/ALTER TABLE[^;]*;/, ""));
  await client.exec(`INSERT INTO "break_glass_grant" (id, machine_subject, device_name, session, reason, minutes, request_expires_at)
    VALUES ('bg_old', 'm', 'nelsonpc', 's', 'x', 60, now())`);
  // Startup runs the schema on every boot.
  await client.exec(BREAK_GLASS_SCHEMA_SQL);
  await client.exec(BREAK_GLASS_SCHEMA_SQL);
  await client.exec(`INSERT INTO "break_glass_grant" (id, machine_subject, device_name, session, reason, minutes, request_expires_at, scope)
    VALUES ('bg_new', 'm', 'nelsonpc', 's', 'x', 60, now(), 'ssh upstairspc')`);
  const rows = await client.query<{ id: string; scope: string | null }>(`SELECT id, scope FROM "break_glass_grant" ORDER BY id`);
  assert.deepEqual(rows.rows, [{ id: "bg_new", scope: "ssh upstairspc" }, { id: "bg_old", scope: null }]);
  const live = (await client.query<{ column_name: string }>(
    `SELECT column_name FROM information_schema.columns WHERE table_name = 'break_glass_grant'`)).rows.map((r) => r.column_name).sort();
  assert.deepEqual(live, Object.values(getTableColumns(breakGlassGrant)).map((c) => c.name).sort());
});

test("a cluster token is signed only off the asking session's own full or cluster grant", () => {
  const grants = [
    { id: "bg_other", session: "s-2", scope: null },
    { id: "bg_ssh", session: "s-1", scope: "ssh upstairspc" },
    { id: "bg_cluster", session: "s-1", scope: "cluster" },
    { id: "bg_full", session: "s-3", scope: null },
  ];
  assert.equal(clusterTokenGrant(grants, "s-1")?.id, "bg_cluster");
  assert.equal(clusterTokenGrant(grants, "s-3")?.id, "bg_full");
  // Another session's full grant on the machine signs nothing for this one.
  assert.equal(clusterTokenGrant(grants, "s-9"), undefined);
  assert.equal(clusterTokenGrant([{ id: "bg_ssh", session: "s-1", scope: "ssh upstairspc" }], "s-1"), undefined);
  for (const raw of [undefined, null, "", "a b", 42]) {
    assert.throws(() => parseClusterTokenSession(raw),
      (e: unknown) => e instanceof AzureAccessError && e.reason === "invalid_request", String(raw));
  }
  assert.equal(parseClusterTokenSession(` ${SESSION} `), SESSION);
});

test("the session a cluster token is for is bound to its assertion, as Go's client signs it", () => {
  // The same vector is in internal/client/break-glass_test.go.
  assert.equal(machineRequestHash({ audience: "home-cluster-break-glass", session: "s-1", assertion: "x" }),
    "08be85681ab99f0e2521f2d393307d8d7cf95d8368aabe490e0fc319592818b9");
  assert.throws(() => machineRequestHash({ audience: "home-cluster-break-glass", session: 42 }));
});
