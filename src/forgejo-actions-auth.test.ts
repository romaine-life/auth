import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, type JWTVerifyGetKey } from "jose";
import {
  FORGEJO_SSH_CERT_PURPOSES,
  FORGEJO_SSH_CERT_TTL_SECONDS,
  ForgejoSshCertError,
  exchangeForgejoSshCert,
  parseClaimRules,
  refusedByRules,
  type ForgejoClaimRule,
  type ForgejoSshCertDeps,
} from "./forgejo-actions-auth.js";
import { SshCertSigner, SshReader } from "./ssh-cert.js";

// A release job's certificate (AHT-231): which job tokens are let in, and what the
// certificate they get can do. Forgejo is a locally made RS256 key behind a local JWKS;
// the rules are the table k8s/values.yaml ships, read from that file so the test is of
// the rules production runs.

const ISSUER = "https://forgejo.romaine.life/api/actions";
const AUDIENCE = "https://auth.romaine.life/ssh-cert";

/** The `forgejoActions.sshCertRules` list of k8s/values.yaml, which is written as JSON. */
function shippedRules(): ForgejoClaimRule[] {
  const values = readFileSync(new URL("../k8s/values.yaml", import.meta.url), "utf8").replaceAll("\r", "");
  const block = values.match(/^  sshCertRules:\n((?:    .*\n)+)/m);
  assert.ok(block, "k8s/values.yaml has forgejoActions.sshCertRules");
  const rows = block[1].split("\n").filter(Boolean).map((line) => {
    assert.ok(line.startsWith("    - {"), `a rule is one JSON object on its line: ${line}`);
    return JSON.parse(line.slice("    - ".length));
  });
  return parseClaimRules(JSON.stringify(rows));
}

const forgejo = await generateKeyPair("RS256");
const stranger = await generateKeyPair("RS256");
const jwks: JWTVerifyGetKey = createLocalJWKSet({ keys: [{ ...(await exportJWK(forgejo.publicKey)), kid: "forgejo", alg: "RS256" }] });
const caPem = crypto.generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }).toString();
const deps: ForgejoSshCertDeps = { issuer: ISSUER, audience: AUDIENCE, jwks, rules: shippedRules(), signer: SshCertSigner.fromPkcs8Pem(caPem) };

const releaseJob = {
  repository: "romaine-life/at-home-tools",
  ref: "refs/heads/main",
  workflow: "release/ci.yml",
  workflow_ref: "romaine-life/at-home-tools/.forgejo/workflows/release/ci.yml@refs/heads/main",
  event_name: "push",
  run_id: "4711",
};

interface TokenOptions {
  issuer?: string;
  audience?: string;
  key?: CryptoKey;
  expiresIn?: string;
}

async function jobToken(claims: Record<string, unknown>, options: TokenOptions = {}): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "forgejo" })
    .setIssuer(options.issuer ?? ISSUER)
    .setAudience(options.audience ?? AUDIENCE)
    .setSubject(`repo:${String(claims.repository)}:ref:${String(claims.ref)}`)
    .setIssuedAt()
    .setExpirationTime(options.expiresIn ?? "5m")
    .sign(options.key ?? (forgejo.privateKey as CryptoKey));
}

function sshString(value: Buffer | string): Buffer {
  const data = typeof value === "string" ? Buffer.from(value) : value;
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  return Buffer.concat([length, data]);
}

function publicKeyLine(): string {
  const spki = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const blob = Buffer.concat([sshString("ssh-ed25519"), sshString(spki.subarray(spki.length - 32))]);
  return `ssh-ed25519 ${blob.toString("base64")} release`;
}

async function refusal(run: Promise<unknown>): Promise<ForgejoSshCertError> {
  try {
    await run;
  } catch (e) {
    assert.ok(e instanceof ForgejoSshCertError, `threw ${String(e)}`);
    return e;
  }
  assert.fail("a certificate was issued");
}

const exchange = (token: string, body: { publicKey?: unknown; purpose?: unknown } = {}, over: ForgejoSshCertDeps = {}) =>
  exchangeForgejoSshCert({ token, publicKey: "publicKey" in body ? body.publicKey : publicKeyLine(), purpose: "purpose" in body ? body.purpose : "at-update-release" }, { ...deps, ...over });

test("the shipped rules let in a release job and pipeline-templates' own delivery dispatch", async () => {
  const accepted = [
    releaseJob,
    { ...releaseJob, event_name: "workflow_dispatch" },
    { ...releaseJob, repository: "nelsong6/spt", ref: "refs/heads/master" },
    { ...releaseJob, repository: "ix/shows" },
    { ...releaseJob, repository: "romaine-life/pipeline-templates", workflow: "deliver.yml", event_name: "workflow_dispatch" },
  ];
  for (const claims of accepted) {
    assert.strictEqual(refusedByRules(claims, deps.rules!), null, JSON.stringify(claims));
    const result = await exchange(await jobToken(claims));
    assert.strictEqual(result.keyId, `forgejo:${claims.repository}:4711`);
  }
});

test("a job the rules don't name is refused, and the refusal carries its claims", async () => {
  const refused: Array<[string, Record<string, unknown>]> = [
    ["another owner's repository", { ...releaseJob, repository: "stranger/at-home-tools" }],
    ["a repository name that only starts like ours", { ...releaseJob, repository: "romaine-life-evil/x" }],
    ["an owner name that only starts like ix", { ...releaseJob, repository: "ixx/x" }],
    ["the ordos organization, empty since its repositories moved to ix", { ...releaseJob, repository: "ordos/shows" }],
    ["a deeper repository path", { ...releaseJob, repository: "romaine-life/a/b" }],
    ["a branch", { ...releaseJob, ref: "refs/heads/feature" }],
    ["a tag", { ...releaseJob, ref: "refs/tags/v1.0.0" }],
    ["a pull request ref", { ...releaseJob, ref: "refs/pull/12/head" }],
    ["another workflow", { ...releaseJob, workflow: "checks.yaml" }],
    ["the delivery workflow in a repository that isn't pipeline-templates", { ...releaseJob, workflow: "deliver.yml" }],
    ["pipeline-templates' delivery on a push", { ...releaseJob, repository: "romaine-life/pipeline-templates", workflow: "deliver.yml" }],
    ["a pull request", { ...releaseJob, event_name: "pull_request" }],
    ["a pull request with the base's token", { ...releaseJob, event_name: "pull_request_target" }],
    ["a schedule", { ...releaseJob, event_name: "schedule" }],
    ["no workflow claim", { ...releaseJob, workflow: undefined }],
    ["no event claim", { ...releaseJob, event_name: undefined }],
    ["a workflow claim that isn't text", { ...releaseJob, workflow: ["release/ci.yml"] }],
    ["no run id", { ...releaseJob, run_id: undefined }],
    ["a run id that isn't one", { ...releaseJob, run_id: "1 principals=root" }],
  ];
  for (const [name, claims] of refused) {
    const e = await refusal(exchange(await jobToken(claims)));
    assert.deepStrictEqual([e.status, e.reason], [403, "denied_claims"], name);
    // What the log line of a refusal is built from: the claims the rules read, and nothing
    // of the token.
    assert.deepStrictEqual(Object.keys(e.claims!).sort(), ["event_name", "ref", "repository", "run_id", "workflow", "workflow_ref"], name);
    assert.strictEqual(e.claims!.repository, claims.repository, name);
    assert.strictEqual(e.claims!.workflow_ref, releaseJob.workflow_ref, name);
  }
});

test("a pull request is refused whatever the rules say", async () => {
  assert.throws(
    () => parseClaimRules(JSON.stringify([{ repository: ".*", refs: ["refs/heads/main"], events: ["pull_request"], workflows: ["release/ci.yml"] }])),
    /pull request event can never be allowed/,
  );
  const open: ForgejoClaimRule = { repository: /^.*$/, refs: ["refs/heads/main"], events: ["push", "pull_request", "pull_request_target"], workflows: ["release/ci.yml"], workflowRefs: [] };
  assert.strictEqual(refusedByRules({ ...releaseJob, event_name: "pull_request" }, [open]), "pull_request");
  assert.strictEqual(refusedByRules({ ...releaseJob, event_name: "pull_request_target" }, [open]), "pull_request");
  assert.strictEqual(refusedByRules(releaseJob, [open]), null);
});

test("no rules refuses every job, and a table with a bad row is no table", async () => {
  assert.deepStrictEqual(parseClaimRules(""), []);
  assert.strictEqual(refusedByRules(releaseJob, []), "no_rule");
  const e = await refusal(exchange(await jobToken(releaseJob), {}, { rules: [] }));
  assert.strictEqual(e.reason, "denied_claims");
  const good = { repository: "romaine-life/x", refs: ["refs/heads/main"], events: ["push"], workflows: ["release/ci.yml"] };
  for (const bad of ["{", "{}", JSON.stringify([good, { ...good, refs: [] }]), JSON.stringify([{ ...good, repository: "(" }]), JSON.stringify([{ ...good, branch: "main" }]), JSON.stringify([{ ...good, workflows: "release/ci.yml" }])]) {
    assert.throws(() => parseClaimRules(bad), bad);
  }
});

test("a rule's workflow_ref patterns, when it has any, must match the whole claim", () => {
  const [rule] = parseClaimRules(JSON.stringify([{ repository: "romaine-life/[a-z-]+", refs: ["refs/heads/main"], events: ["push"], workflows: ["release/ci.yml"], workflowRefs: ["romaine-life/pipeline-templates/suites/release/ci\\.yml@refs/heads/main"] }]));
  assert.strictEqual(refusedByRules(releaseJob, [rule]), "no_rule");
  assert.strictEqual(refusedByRules({ ...releaseJob, workflow_ref: undefined }, [rule]), "no_rule");
  assert.strictEqual(refusedByRules({ ...releaseJob, workflow_ref: "romaine-life/pipeline-templates/suites/release/ci.yml@refs/heads/main" }, [rule]), null);
  assert.strictEqual(refusedByRules({ ...releaseJob, workflow_ref: "x/romaine-life/pipeline-templates/suites/release/ci.yml@refs/heads/main" }, [rule]), "no_rule");
});

test("a token Forgejo didn't sign for this endpoint is refused before the rules", async () => {
  const hs256 = await new SignJWT(releaseJob).setProtectedHeader({ alg: "HS256" }).setIssuer(ISSUER).setAudience(AUDIENCE).setExpirationTime("5m").sign(new TextEncoder().encode("a shared secret of thirty-two bytes"));
  const refused: Array<[string, string]> = [
    ["another audience", await jobToken(releaseJob, { audience: "openbao" })],
    ["the k8s exchanges' audience", await jobToken(releaseJob, { audience: "https://auth.romaine.life" })],
    ["another issuer", await jobToken(releaseJob, { issuer: "https://forgejo.example/api/actions" })],
    ["another key", await jobToken(releaseJob, { key: stranger.privateKey as CryptoKey })],
    ["expired", await jobToken(releaseJob, { expiresIn: "-5m" })],
    ["a shared-secret signature", hs256],
    ["not a token", "not-a-token"],
  ];
  for (const [name, token] of refused) {
    const e = await refusal(exchange(token));
    assert.deepStrictEqual([e.status, e.reason, e.claims], [401, "denied_token", undefined], name);
  }
});

test("the caller chooses only an ed25519 key and a known purpose", async () => {
  const token = await jobToken(releaseJob);
  for (const purpose of ["root", "", undefined, 7, "toString", "__proto__"]) {
    const e = await refusal(exchange(token, { purpose }));
    assert.deepStrictEqual([e.status, e.reason], [400, "denied_purpose"], String(purpose));
  }
  const signed = (await exchange(token)).certificate;
  for (const publicKey of [undefined, 7, "", "ssh-rsa AAAA x", signed]) {
    const e = await refusal(exchange(token, { publicKey }));
    assert.deepStrictEqual([e.status, e.reason], [400, "denied_public_key"], String(publicKey).slice(0, 40));
  }
});

test("without the CA key, or when signing fails, no certificate is issued", async () => {
  assert.strictEqual(process.env.SSH_CA_PRIVATE_KEY, undefined);
  const unconfigured = await refusal(exchange(await jobToken(releaseJob), {}, { signer: undefined }));
  assert.deepStrictEqual([unconfigured.status, unconfigured.reason], [503, "error_ca_unconfigured"]);
  const signer = { signUserCert: () => { throw new Error("no key"); } } as unknown as SshCertSigner;
  const e = await refusal(exchange(await jobToken(releaseJob), {}, { signer }));
  assert.deepStrictEqual([e.status, e.reason], [500, "error_sign"]);
});

test("each purpose's certificate has its one principal, its one command, ten minutes and no extensions", async () => {
  const expected = {
    "at-update-release": ["forgejo-release:at-update", '"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe" --task-run'],
    "treadmill-wake": ["forgejo-release:nas-wake", "sudo /usr/syno/sbin/synonet --wake E8:FF:1E:D8:9B:FB eth0"],
  };
  assert.deepStrictEqual(Object.keys(FORGEJO_SSH_CERT_PURPOSES).sort(), Object.keys(expected).sort());
  const caPublic = crypto.createPublicKey(crypto.createPrivateKey({ key: caPem, format: "pem" }));
  for (const [purpose, [principal, command]] of Object.entries(expected)) {
    const before = Math.floor(Date.now() / 1000);
    const result = await exchange(await jobToken(releaseJob), { purpose });
    assert.deepStrictEqual([result.principal, result.forceCommand], [principal, command]);
    assert.ok(result.validBefore >= before + FORGEJO_SSH_CERT_TTL_SECONDS && result.validBefore <= before + FORGEJO_SSH_CERT_TTL_SECONDS + 5);
    assert.strictEqual(FORGEJO_SSH_CERT_TTL_SECONDS, 600);

    const [type, base64] = result.certificate.split(" ");
    assert.strictEqual(type, "ssh-ed25519-cert-v01@openssh.com");
    const cert = Buffer.from(base64, "base64");
    const r = new SshReader(cert);
    assert.strictEqual(r.readString().toString(), type);
    r.readString(); // nonce
    r.readString(); // the job's public key
    r.readU64(); // serial
    assert.strictEqual(r.readU32(), 1, "a user certificate");
    assert.strictEqual(r.readString().toString(), "forgejo:romaine-life/at-home-tools:4711");
    const principals = new SshReader(r.readString());
    assert.strictEqual(principals.readString().toString(), principal);
    assert.strictEqual(principals.remaining(), 0, "one principal");
    const validAfter = Number(r.readU64());
    assert.strictEqual(Number(r.readU64()), result.validBefore);
    assert.ok(result.validBefore - validAfter <= FORGEJO_SSH_CERT_TTL_SECONDS + 30);
    const critical = new SshReader(r.readString());
    assert.strictEqual(critical.readString().toString(), "force-command");
    const data = new SshReader(critical.readString());
    assert.strictEqual(data.readString().toString(), command);
    assert.strictEqual(data.remaining(), 0);
    assert.strictEqual(critical.remaining(), 0, "force-command is the only critical option");
    assert.strictEqual(r.readString().length, 0, "no extensions");
    assert.strictEqual(r.readString().length, 0, "reserved");
    r.readString(); // CA key
    const signature = r.readString();
    assert.strictEqual(r.remaining(), 0);
    const s = new SshReader(signature);
    s.readString();
    assert.ok(crypto.verify(null, cert.subarray(0, cert.length - 4 - signature.length), caPublic, s.readString()), "signed by the CA");
  }
});

test("ssh-keygen -L reads the force-command and no extensions (skipped without openssh-client)", async (t) => {
  try {
    execFileSync("ssh-keygen", ["--help"], { stdio: "ignore" });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      t.skip("ssh-keygen not available");
      return;
    }
  }
  const dir = mkdtempSync(join(tmpdir(), "forgejo-sshcert-"));
  try {
    for (const [purpose, { principal, forceCommand }] of Object.entries(FORGEJO_SSH_CERT_PURPOSES)) {
      const result = await exchange(await jobToken(releaseJob), { purpose });
      const path = join(dir, `${purpose}-cert.pub`);
      writeFileSync(path, result.certificate + "\n");
      const out = execFileSync("ssh-keygen", ["-L", "-f", path], { encoding: "utf8" }).replaceAll("\r", "");
      assert.match(out, /Type:\s+ssh-ed25519-cert-v01@openssh\.com user certificate/);
      assert.match(out, /Key ID:\s+"forgejo:romaine-life\/at-home-tools:4711"/);
      assert.match(out, /Principals:\s*\n\s+(\S+)\n\s+Critical Options:/);
      assert.strictEqual(out.match(/Principals:\s*\n\s+(\S+)\n/)![1], principal);
      const critical = out.match(/Critical Options:\s*\n((?:\s+\S.*\n)*?)\s+Extensions:/);
      assert.ok(critical, out);
      assert.deepStrictEqual(critical[1].split("\n").filter(Boolean).map((line) => line.trim()), [`force-command ${forceCommand}`]);
      assert.match(out, /Extensions:\s+\(none\)/);
      assert.doesNotMatch(out, /permit-/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
