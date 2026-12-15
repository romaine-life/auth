// A release job's SSH certificate (src/forgejo.c, ORD-1174 piece 4), in-process: a signer of the
// test's own standing for Forgejo Actions (its discovery document and keys served by a fake
// fetch), RFC 8410's key as the CA, and the shipped rules (auth-service k8s/values.yaml's
// sshCertRules) in the C config's form. The cases are TypeScript's
// (src/forgejo-actions-auth.test.ts), and the repository rule's exact matching has its own.
#include <test_harness.h>
#include <psa/crypto.h>
#include <ssh_world.h>
#include <string.h>
#include <yyjson.h>

#include "../src/auth_internal.h"

static const str forgejo = STR("https://forgejo.test/api/actions");
static const str audience = STR("https://auth.romaine.life/ssh-cert");

static const char rfc8410_pem[] = "-----BEGIN PRIVATE KEY-----\n"
                                  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
                                  "-----END PRIVATE KEY-----\n";

// The shipped rules: a release on a default branch of one of the four owners' repositories, and
// pipeline-templates' own delivery when dispatched.
static const char shipped[] =
    "{\"issuer\":\"https://forgejo.test/api/actions\",\"audience\":\"https://auth.romaine.life/ssh-cert\","
    "\"rules\":["
    "{\"owners\":[\"nelsong6\",\"romaine-life\",\"ordos\",\"ix\"],"
    "\"refs\":[\"refs/heads/main\",\"refs/heads/master\"],\"events\":[\"push\",\"workflow_dispatch\"],"
    "\"workflows\":[\"release/ci.yml\"]},"
    "{\"repositories\":[\"romaine-life/pipeline-templates\"],\"refs\":[\"refs/heads/main\"],"
    "\"events\":[\"workflow_dispatch\"],\"workflows\":[\"deliver.yml\"]}]}";

static bool read_config(const char *json, struct auth_forgejo_config *out) {
    *out = (struct auth_forgejo_config){};
    struct error err;
    return auth_json_read(&auth_forgejo_config_decl, str_from(json), out, &err) == status_ok;
}

// Whether the server refuses json as its forgejo_actions: unreadable, or read and not usable.
static bool config_refused(const char *json) {
    struct auth_forgejo_config c;
    if (!read_config(json, &c)) {
        return true;
    }
    bool refused = auth_forgejo_config_problem(&c) != nullptr;
    decl_drop(&auth_forgejo_config_decl, &c);
    return refused;
}

// A P-256 key, for an ES256 token (device_test's machine key).
struct ec_key {
    psa_key_id_t id;
    struct buf x;
    struct buf y;
};

static void ec_key_new(struct ec_key *k) {
    struct error err;
    (void)netclient_crypto_start(&err);
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    (void)psa_generate_key(&attrs, &k->id);
    uint8_t point[65];
    size_t len = 0;
    (void)psa_export_public_key(k->id, point, sizeof point, &len);
    buf_init(&k->x, alloc_heap());
    buf_init(&k->y, alloc_heap());
    auth_base64_put(&k->x, (str){(const char *)&point[1], 32}, true);
    auth_base64_put(&k->y, (str){(const char *)&point[33], 32}, true);
}

static void ec_key_drop(struct ec_key *k) {
    (void)psa_destroy_key(k->id);
    buf_drop(&k->y);
    buf_drop(&k->x);
}

// Forgejo, as the fake fetch serves it: its discovery document and keys, or nothing when down.
struct fake {
    struct auth_signer *signer;
    struct ec_key ec; // in its key set beside the signer's, as kid "ec1"
    bool down;
    bool http_keys; // a discovery document whose jwks_uri isn't https
    int reads;
};

STATUS static enum status fake_fetch(void *ctx, str url, struct buf *out, struct error *err) {
    struct fake *f = ctx;
    f->reads++;
    if (f->down) {
        error_set(err, "Get \"%.*s\": dial tcp: connection refused", (int)url.len, url.ptr);
        return status_failed;
    }
    if (str_ends_with(url, STR("/.well-known/openid-configuration"))) {
        if (f->http_keys) {
            buf_put(out, STR("{\"jwks_uri\":\"http://forgejo.test/api/actions/.well-known/jwks.json\"}"));
        } else {
            auth_signer_discovery(f->signer, out);
        }
        return status_ok;
    }
    if (str_ends_with(url, STR("/.well-known/jwks.json"))) {
        // An EC key beside the RSA one: only RS256 is taken, so it's dropped, and the RSA key
        // still checks.
        buf_format(out, "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"ec1\",\"x\":\"%.*s\",\"y\":\"%.*s\"},",
                   (int)f->ec.x.len, f->ec.x.ptr, (int)f->ec.y.len, f->ec.y.ptr);
        auth_signer_jwk(f->signer, out);
        buf_put(out, STR("]}"));
        return status_ok;
    }
    error_set(err, "unexpected URL %.*s", (int)url.len, url.ptr);
    return status_failed;
}

// The log's lines, each "msg key=value ...".
static void keep_log(void *ctx, enum logline_level level, str msg, const struct logline_field *fields, size_t count) {
    (void)level;
    struct buf *log = ctx;
    buf_put(log, msg);
    for (size_t i = 0; i < count; i++) {
        buf_format(log, " %.*s=%.*s", (int)fields[i].key.len, fields[i].key.ptr, (int)fields[i].value.len,
                   fields[i].value.ptr);
    }
    buf_put_byte(log, '\n');
}

struct world {
    struct auth_forgejo_config config;
    struct fake fake;
    struct auth_sshca *ca;
    struct auth_forgejo *exchange;
    struct buf log;
    struct ssh_world_key user;
    struct buf user_line;
};

static void world_open(struct world *w, bool with_config, bool with_ca) {
    struct error err;
    *w = (struct world){};
    (void)read_config(shipped, &w->config);
    (void)auth_signer_generate(forgejo, 2048, &w->fake.signer, &err);
    ec_key_new(&w->fake.ec);
    if (with_ca) {
        (void)auth_sshca_read(str_from(rfc8410_pem), &w->ca, &err);
    }
    buf_init(&w->log, alloc_heap());
    w->exchange = auth_forgejo_new(&(struct auth_forgejo_options){.config = with_config ? &w->config : nullptr,
                                                                  .ssh_ca = w->ca,
                                                                  .fetch = fake_fetch,
                                                                  .fetch_ctx = &w->fake,
                                                                  .log = keep_log,
                                                                  .log_ctx = &w->log});
    (void)ssh_world_key_generate(&w->user, &err);
    buf_init(&w->user_line, alloc_heap());
    struct buf blob;
    buf_init(&blob, alloc_heap());
    const uint8_t len[4] = {0, 0, 0, 11};
    buf_put(&blob, (str){(const char *)len, 4});
    buf_put(&blob, STR("ssh-ed25519"));
    const uint8_t klen[4] = {0, 0, 0, 32};
    buf_put(&blob, (str){(const char *)klen, 4});
    buf_put(&blob, (str){(const char *)w->user.public_key, 32});
    buf_put(&w->user_line, STR("ssh-ed25519 "));
    auth_base64_put(&w->user_line, buf_str(&blob), false);
    buf_put(&w->user_line, STR(" release@job"));
    buf_drop(&blob);
}

static void world_close(struct world *w) {
    buf_drop(&w->user_line);
    ssh_world_key_wipe(&w->user);
    buf_drop(&w->log);
    auth_forgejo_free(w->exchange);
    auth_sshca_free(w->ca);
    auth_signer_free(w->fake.signer);
    ec_key_drop(&w->fake.ec);
    decl_drop(&auth_forgejo_config_decl, &w->config);
}

// A job's claims, each "" for none; run_id_json is run_id's JSON when it isn't a string.
struct job {
    const char *repository;
    const char *ref;
    const char *workflow;
    const char *event_name;
    const char *run_id;
    const char *workflow_json; // workflow as JSON in place of the string, when set
    const char *run_id_json;   // run_id as JSON in place of the string, when set
};

static const struct job release_job = {.repository = "romaine-life/at-home-tools",
                                       .ref = "refs/heads/main",
                                       .workflow = "release/ci.yml",
                                       .event_name = "push",
                                       .run_id = "4711"};

static void job_token(struct auth_signer *s, str aud, const struct job *j, struct buf *out) {
    struct auth_pair claims[6];
    size_t n = 0;
    const char *names[] = {"repository", "ref", "workflow", "event_name", "run_id"};
    const char *values[] = {j->repository, j->ref, j->workflow_json != nullptr ? nullptr : j->workflow, j->event_name,
                            j->run_id_json != nullptr ? nullptr : j->run_id};
    for (size_t i = 0; i < 5; i++) {
        if (values[i] != nullptr && values[i][0] != '\0') {
            claims[n++] = (struct auth_pair){str_from(names[i]), str_from(values[i])};
        }
    }
    struct auth_pair json[2];
    size_t m = 0;
    if (j->workflow_json != nullptr) {
        json[m++] = (struct auth_pair){STR("workflow"), str_from(j->workflow_json)};
    }
    if (j->run_id_json != nullptr) {
        json[m++] = (struct auth_pair){STR("run_id"), str_from(j->run_id_json)};
    }
    struct buf sub;
    buf_init(&sub, alloc_heap());
    buf_format(&sub, "repo:%s:ref:%s", j->repository, j->ref);
    int64_t exp = 0;
    struct error err;
    buf_clear(out);
    (void)auth_signer_sign_json(s, buf_str(&sub), aud, 300, claims, n, json, m, out, &exp, &err);
    buf_drop(&sub);
}

struct reply {
    uint16_t status;
    struct buf body;
    yyjson_doc *doc;
};

static str reply_str(const struct reply *r, const char *key) {
    yyjson_val *v = r->doc != nullptr ? yyjson_obj_get(yyjson_doc_get_root(r->doc), key) : nullptr;
    return yyjson_is_str(v) ? (str){yyjson_get_str(v), yyjson_get_len(v)} : (str){};
}

static void reply_drop(struct reply *r) {
    yyjson_doc_free(r->doc);
    buf_drop(&r->body);
}

static void call(struct world *w, str authorization, str body, struct reply *r) {
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    const struct auth_server_request req = {.method = STR("POST"),
                                            .path = STR("/api/auth/exchange/ssh-cert/forgejo"),
                                            .authorization = authorization,
                                            .body = body};
    auth_forgejo_answer(w->exchange, &req, &a);
    r->status = a.status;
    r->body = a.body;
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    r->doc = yyjson_read_opts((char *)r->body.ptr, r->body.len, YYJSON_READ_NOFLAG, &alc, nullptr);
}

// The job's token and the world's key for purpose: the reply.
static void exchange(struct world *w, const struct job *j, str aud, const char *purpose, struct reply *r) {
    struct buf token;
    buf_init(&token, alloc_heap());
    job_token(w->fake.signer, aud, j, &token);
    struct buf bearer;
    buf_init(&bearer, alloc_heap());
    buf_format(&bearer, "Bearer %.*s", (int)token.len, token.ptr);
    struct buf body;
    buf_init(&body, alloc_heap());
    struct auth_json b;
    auth_json_begin(&b, &body);
    auth_json_str(&b, "public_key", buf_str(&w->user_line));
    auth_json_str(&b, "purpose", str_from(purpose));
    auth_json_end(&b);
    call(w, buf_str(&bearer), buf_str(&body), r);
    buf_drop(&body);
    buf_drop(&bearer);
    buf_drop(&token);
}

TEST(the_shipped_rules_let_in_a_release_job_and_pipeline_templates_own_delivery) {
    struct world w;
    world_open(&w, true, true);
    struct job jobs[] = {
        release_job,
        release_job,
        release_job,
        release_job,
        release_job,
    };
    jobs[1].repository = "nelsong6/spt";
    jobs[1].ref = "refs/heads/master";
    jobs[2].repository = "ordos/shows";
    jobs[3].repository = "ix/ix";
    jobs[4].repository = "romaine-life/pipeline-templates";
    jobs[4].workflow = "deliver.yml";
    jobs[4].event_name = "workflow_dispatch";
    for (size_t i = 0; i < sizeof jobs / sizeof jobs[0]; i++) {
        struct reply r;
        exchange(&w, &jobs[i], audience, "treadmill-wake", &r);
        CHECK_EQ(r.status, 200);
        struct buf key_id;
        buf_init(&key_id, alloc_heap());
        buf_format(&key_id, "forgejo:%s:4711", jobs[i].repository);
        CHECK(str_eq(reply_str(&r, "key_id"), buf_str(&key_id)));
        buf_drop(&key_id);
        reply_drop(&r);
    }
    world_close(&w);
}

TEST(each_purposes_certificate_has_its_one_principal_its_one_command_and_ten_minutes) {
    struct world w;
    world_open(&w, true, true);
    static const char *const purposes[][3] = {
        {"at-update-release", "forgejo-release:at-update",
         "\"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe\" --task-run"},
        {"treadmill-wake", "forgejo-release:nas-wake", "sudo /usr/syno/sbin/synonet --wake E8:FF:1E:D8:9B:FB eth0"},
    };
    struct job job = release_job;
    job.run_id = "";
    job.run_id_json = "4711"; // Forgejo's run_id may be a number
    for (size_t i = 0; i < 2; i++) {
        int64_t before = platform_unix_ms() / 1000;
        struct reply r;
        exchange(&w, &job, audience, purposes[i][0], &r);
        CHECK_EQ(r.status, 200);
        CHECK(str_eq(reply_str(&r, "key_id"), STR("forgejo:romaine-life/at-home-tools:4711")));
        CHECK(str_eq(reply_str(&r, "force_command"), str_from(purposes[i][2])));
        yyjson_val *principals = yyjson_obj_get(yyjson_doc_get_root(r.doc), "principals");
        CHECK(yyjson_arr_size(principals) == 1);
        CHECK(yyjson_equals_str(yyjson_arr_get_first(principals), purposes[i][1]));
        int64_t valid_before = yyjson_get_sint(yyjson_obj_get(yyjson_doc_get_root(r.doc), "valid_before"));
        CHECK(valid_before >= before + 600 && valid_before <= before + 602);

        // ssh-world takes it as a certificate for the job's key; it holds the principal and the
        // command, and no extension.
        str cert = reply_str(&r, "certificate");
        struct buf wire;
        buf_init(&wire, alloc_heap());
        struct buf why;
        buf_init(&why, alloc_heap());
        CHECK_EQ(ssh_world_cert_read(cert, &w.user, &wire, &why), status_ok);
        struct buf der;
        buf_init(&der, alloc_heap());
        CHECK(auth_base64_decode(str_slice(cert, strlen("ssh-ed25519-cert-v01@openssh.com "), SIZE_MAX), false, &der));
        CHECK(str_find(buf_str(&der), str_from(purposes[i][1])) < der.len);
        CHECK(str_find(buf_str(&der), str_from(purposes[i][2])) < der.len);
        CHECK(str_find(buf_str(&der), STR("force-command")) < der.len);
        CHECK(str_find(buf_str(&der), STR("permit-")) == der.len);
        buf_drop(&der);
        buf_drop(&why);
        buf_drop(&wire);
        reply_drop(&r);
    }
    CHECK(str_find(buf_str(&w.log), STR("forgejo ssh certificate issued purpose=treadmill-wake")) < w.log.len);
    world_close(&w);
}

TEST(a_job_the_rules_dont_name_is_refused_and_the_refusal_carries_its_claims) {
    struct world w;
    world_open(&w, true, true);
    struct {
        const char *name;
        struct job job;
    } refused[] = {
        {"another owner's repository", release_job},
        {"a repository name that only starts like ours", release_job},
        {"an owner name that only starts like ordos", release_job},
        {"an owner name that only starts like ix", release_job},
        {"a deeper repository path", release_job},
        {"a branch", release_job},
        {"a tag", release_job},
        {"a pull request ref", release_job},
        {"another workflow", release_job},
        {"the delivery workflow in a repository that isn't pipeline-templates", release_job},
        {"pipeline-templates' delivery on a push", release_job},
        {"a pull request", release_job},
        {"a pull request with the base's token", release_job},
        {"a schedule", release_job},
        {"no workflow claim", release_job},
        {"no event claim", release_job},
        {"a workflow claim that isn't text", release_job},
        {"no run id", release_job},
        {"a run id that isn't a name", release_job},
    };
    refused[0].job.repository = "stranger/at-home-tools";
    refused[1].job.repository = "romaine-life-evil/x";
    refused[2].job.repository = "ordosx/x";
    refused[3].job.repository = "ixx/x";
    refused[4].job.repository = "romaine-life/a/b";
    refused[5].job.ref = "refs/heads/feature";
    refused[6].job.ref = "refs/tags/v1.0.0";
    refused[7].job.ref = "refs/pull/12/head";
    refused[8].job.workflow = "checks.yaml";
    refused[9].job.workflow = "deliver.yml";
    refused[10].job.repository = "romaine-life/pipeline-templates";
    refused[10].job.workflow = "deliver.yml";
    refused[11].job.event_name = "pull_request";
    refused[12].job.event_name = "pull_request_target";
    refused[13].job.event_name = "schedule";
    refused[14].job.workflow = "";
    refused[15].job.event_name = "";
    refused[16].job.workflow_json = "[\"release/ci.yml\"]";
    refused[17].job.run_id = "";
    refused[18].job.run_id = "47 11";
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        buf_clear(&w.log);
        struct reply r;
        exchange(&w, &refused[i].job, audience, "at-update-release", &r);
        CHECK_EQ(r.status, 403);
        CHECK(str_eq(reply_str(&r, "reason"), STR("denied_claims")));
        if (r.status != 403) {
            (void)fprintf(stderr, "%s: %.*s\n", refused[i].name, (int)r.body.len, r.body.ptr);
        }
        // The refusal's log line shows the token's repository, so a rule can be corrected from it.
        struct buf line;
        buf_init(&line, alloc_heap());
        buf_format(&line, "repository=%s", refused[i].job.repository);
        CHECK(str_find(buf_str(&w.log), buf_str(&line)) < w.log.len);
        buf_drop(&line);
        reply_drop(&r);
    }
    world_close(&w);
}

// The repository rule is exact: the claim splits at its one '/', its owner equals a rule's owner,
// and its name is one or more of [A-Za-z0-9._-]; or the whole claim equals a rule's repository.
TEST(a_repository_matches_a_rule_exactly_or_not_at_all) {
    struct auth_forgejo_config c;
    CHECK(read_config(shipped, &c));
    struct auth_forgejo_claims job = {.repository = STR(""),
                                      .ref = STR("refs/heads/main"),
                                      .workflow = STR("release/ci.yml"),
                                      .event_name = STR("push"),
                                      .run_id = STR("1")};
    static const char *const taken[] = {
        "romaine-life/at-home-tools", "nelsong6/spt", "ordos/shows", "ix/ix", "ix/a", "ix/A.b_c-1", "ix/...", "ix/-",
    };
    for (size_t i = 0; i < sizeof taken / sizeof taken[0]; i++) {
        job.repository = str_from(taken[i]);
        CHECK(auth_forgejo_refusal(&c, &job) == nullptr);
    }
    static const char *const refused[] = {
        "",         "ix",         "ix/",      "/ix",        "/",         "ix//x",      "ix/a/b",    "ix/a/",
        "IX/a",     "Ix/a",       "ix /a",    "ix/a b",     "ix/a\n",    "ix/a+b",     "ix/a*",     "ix/\xc3\xa4",
        "ix\\a",    "ixx/a",      "xix/a",    "ix./a",      "*/a",       "ix/a:b",     "ix/a%2fb",  " ix/a",
        "ix/a\t",   "ordosx/x",   "nelsong/x", "stranger/x", "ix/a?",    "ix/a#",      "ix/@",      "romaine-life-evil/x",
    };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        job.repository = str_from(refused[i]);
        CHECK(auth_forgejo_refusal(&c, &job) != nullptr);
    }
    // A NUL inside the name is a character outside the set.
    static const char nul[] = {'i', 'x', '/', 'a', '\0', 'b'};
    job.repository = (str){nul, sizeof nul};
    CHECK(auth_forgejo_refusal(&c, &job) != nullptr);

    // repositories names one exactly: pipeline-templates' delivery, and nothing like it.
    job.workflow = STR("deliver.yml");
    job.event_name = STR("workflow_dispatch");
    job.repository = STR("romaine-life/pipeline-templates");
    CHECK(auth_forgejo_refusal(&c, &job) == nullptr);
    static const char *const near[] = {"romaine-life/pipeline-templates2", "romaine-life/Pipeline-templates",
                                       "romaine-life/pipeline-templates/x", "ix/pipeline-templates",
                                       "romaine-life/pipeline-template"};
    for (size_t i = 0; i < sizeof near / sizeof near[0]; i++) {
        job.repository = str_from(near[i]);
        CHECK(auth_forgejo_refusal(&c, &job) != nullptr);
    }
    decl_drop(&auth_forgejo_config_decl, &c);
}

TEST(a_pull_request_is_refused_whatever_the_rules_say_and_no_rules_refuse_every_job) {
    struct auth_forgejo_config c;
    CHECK(read_config(shipped, &c));
    struct auth_forgejo_claims job = {.repository = STR("ix/ix"),
                                      .ref = STR("refs/heads/main"),
                                      .workflow = STR("release/ci.yml"),
                                      .event_name = STR("push"),
                                      .run_id = STR("1")};
    CHECK(auth_forgejo_refusal(&c, &job) == nullptr);
    static const char *const prs[] = {"pull_request", "pull_request_target", "PULL_REQUEST", "Pull_Request_Review"};
    for (size_t i = 0; i < sizeof prs / sizeof prs[0]; i++) {
        job.event_name = str_from(prs[i]);
        CHECK(auth_forgejo_refusal(&c, &job) != nullptr);
    }
    decl_drop(&auth_forgejo_config_decl, &c);

    struct auth_forgejo_config none;
    CHECK(read_config("{\"issuer\":\"https://forgejo.test/api/actions\",\"audience\":\"a\",\"rules\":[]}", &none));
    CHECK(auth_forgejo_config_problem(&none) == nullptr);
    job.event_name = STR("push");
    CHECK(auth_forgejo_refusal(&none, &job) != nullptr);
    decl_drop(&auth_forgejo_config_decl, &none);
}

// A config whose rules can't be what they say stops the server; one field it doesn't know (as
// TypeScript's workflowRefs, which the C rules don't have) is refused rather than ignored.
TEST(a_rule_that_cant_be_read_as_written_is_refused) {
    static const char *const bad[] = {
        "{\"issuer\":\"http://forgejo.test\",\"audience\":\"a\",\"rules\":[]}",
        "{\"issuer\":\"https://forgejo.test/\",\"audience\":\"a\",\"rules\":[]}",
        "{\"issuer\":\"https://forgejo.test\",\"audience\":\"\",\"rules\":[]}",
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"refs\":[\"r\"],\"events\":[\"push\"],"
         "\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[],\"refs\":[\"r\"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix/x\"],\"refs\":[\"r\"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"i*\"],\"refs\":[\"r\"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"repositories\":[\"ix/a/b\"],"
         "\"refs\":[\"r\"],\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"repositories\":[\"ix\"],"
         "\"refs\":[\"r\"],\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[\" \"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[\"r\"],"
         "\"events\":[\"push\",\"pull_request\"],\"workflows\":[\"w\"]}]}"),
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(config_refused(bad[i]));
    }
    static const char *const unreadable[] = {
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[\"r\"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"],\"workflowRefs\":[\"x\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"repository\":\"ix/.*\",\"refs\":[\"r\"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],\"refs\":[\"r\"],"
         "\"events\":[\"push\"],\"workflows\":\"w\"}]}"),
        ("{\"issuer\":\"https://f.test\",\"audience\":\"a\",\"rules\":[{\"owners\":[\"ix\"],"
         "\"events\":[\"push\"],\"workflows\":[\"w\"]}]}"),
    };
    for (size_t i = 0; i < sizeof unreadable / sizeof unreadable[0]; i++) {
        CHECK(config_refused(unreadable[i]));
    }
    struct auth_forgejo_config c;
    CHECK(read_config(shipped, &c));
    CHECK(auth_forgejo_config_problem(&c) == nullptr);
    decl_drop(&auth_forgejo_config_decl, &c);
}

TEST(a_token_forgejo_didnt_sign_for_this_endpoint_is_refused_before_the_rules) {
    struct world w;
    world_open(&w, true, true);
    struct reply r;
    // Another audience.
    exchange(&w, &release_job, STR("https://auth.romaine.life"), "treadmill-wake", &r);
    CHECK_EQ(r.status, 401);
    CHECK(str_eq(reply_str(&r, "reason"), STR("denied_token")));
    reply_drop(&r);
    // Another issuer's key, under Forgejo's name.
    struct auth_signer *forged = nullptr;
    struct error err;
    CHECK_EQ(auth_signer_generate(forgejo, 2048, &forged, &err), status_ok);
    struct auth_signer *real = w.fake.signer;
    struct buf token;
    buf_init(&token, alloc_heap());
    job_token(forged, audience, &release_job, &token);
    struct buf bearer;
    buf_init(&bearer, alloc_heap());
    buf_format(&bearer, "Bearer %.*s", (int)token.len, token.ptr);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"purpose\":\"treadmill-wake\",\"public_key\":\"%.*s\"}", (int)w.user_line.len,
               w.user_line.ptr);
    call(&w, buf_str(&bearer), buf_str(&body), &r);
    CHECK_EQ(r.status, 401);
    CHECK(str_eq(reply_str(&r, "reason"), STR("denied_token")));
    reply_drop(&r);
    // No bearer at all.
    call(&w, STR(""), buf_str(&body), &r);
    CHECK_EQ(r.status, 401);
    CHECK(str_eq(reply_str(&r, "error"), STR("missing bearer token")));
    reply_drop(&r);
    CHECK(w.fake.signer == real);
    buf_drop(&body);
    buf_drop(&bearer);
    buf_drop(&token);
    auth_signer_free(forged);
    world_close(&w);
}

TEST(the_caller_chooses_only_an_ed25519_key_and_a_known_purpose) {
    struct world w;
    world_open(&w, true, true);
    struct reply r;
    exchange(&w, &release_job, audience, "shell", &r);
    CHECK_EQ(r.status, 400);
    CHECK(str_eq(reply_str(&r, "reason"), STR("denied_purpose")));
    reply_drop(&r);
    static const char *const bodies[] = {
        "[]",
        "not json",
        "{\"purpose\":\"treadmill-wake\"}",
        "{\"purpose\":\"treadmill-wake\",\"public_key\":7}",
        "{\"purpose\":\"treadmill-wake\",\"public_key\":\"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== x\"}",
    };
    for (size_t i = 0; i < sizeof bodies / sizeof bodies[0]; i++) {
        call(&w, STR("Bearer x"), str_from(bodies[i]), &r);
        CHECK_EQ(r.status, 400);
        CHECK(str_eq(reply_str(&r, "reason"), STR("denied_public_key")));
        reply_drop(&r);
    }
    // None of those read Forgejo: a caller's own mistake is its 400 before anything is fetched.
    CHECK_EQ(w.fake.reads, 0);
    world_close(&w);
}

TEST(without_the_ca_key_or_the_config_or_forgejo_no_certificate_is_issued) {
    struct world w;
    world_open(&w, true, false);
    struct reply r;
    exchange(&w, &release_job, audience, "treadmill-wake", &r);
    CHECK_EQ(r.status, 503);
    CHECK(str_eq(reply_str(&r, "reason"), STR("error_ca_unconfigured")));
    reply_drop(&r);
    world_close(&w);

    world_open(&w, false, true);
    exchange(&w, &release_job, audience, "treadmill-wake", &r);
    CHECK_EQ(r.status, 503);
    CHECK(str_eq(reply_str(&r, "reason"), STR("error_rules")));
    reply_drop(&r);
    world_close(&w);

    // Forgejo down: its outage, a 503 the job can wait out, with the keys' failure in its words;
    // and the same for the next request, while the failed read isn't due again.
    world_open(&w, true, true);
    w.fake.down = true;
    exchange(&w, &release_job, audience, "treadmill-wake", &r);
    CHECK_EQ(r.status, 503);
    CHECK(str_eq(reply_str(&r, "reason"), STR("error_issuer_unreachable")));
    CHECK(str_find(reply_str(&r, "error"), STR("couldn't be read")) < reply_str(&r, "error").len);
    reply_drop(&r);
    exchange(&w, &release_job, audience, "treadmill-wake", &r);
    CHECK_EQ(r.status, 503);
    CHECK(str_eq(reply_str(&r, "reason"), STR("error_issuer_unreachable")));
    CHECK(str_find(reply_str(&r, "error"), STR("couldn't be read")) < reply_str(&r, "error").len);
    reply_drop(&r);
    world_close(&w);

    // A discovery document naming keys over plain http: TypeScript's discovery failure, 503 too.
    world_open(&w, true, true);
    w.fake.http_keys = true;
    exchange(&w, &release_job, audience, "treadmill-wake", &r);
    CHECK_EQ(r.status, 503);
    CHECK(str_eq(reply_str(&r, "reason"), STR("error_issuer_unreachable")));
    CHECK(str_find(reply_str(&r, "error"), STR("no https jwks_uri")) < reply_str(&r, "error").len);
    reply_drop(&r);
    world_close(&w);
}

// Clocks the test sets: Forgejo's, signing, and auth's, checking.
static int64_t forgejo_now = 1'800'000'000;
static int64_t auth_now = 1'800'000'000;
static int64_t read_now(void *ctx) {
    return *(const int64_t *)ctx;
}

// The token's time is checked as TypeScript's jwtVerify checked it, with jose's clock tolerance of 0:
// a token is refused from its exp on, and before its nbf (which Forgejo sets to its iat).
TEST(a_job_token_is_taken_only_inside_its_time_with_no_tolerance) {
    struct world w;
    world_open(&w, true, true);
    auth_signer_set_clock(w.fake.signer, read_now, &forgejo_now);
    auth_forgejo_set_clock(w.exchange, read_now, &auth_now);
    struct reply r;
    const int64_t ttl = 300; // job_token's
    const struct {
        int64_t at; // auth's clock less Forgejo's
        uint16_t status;
    } cases[] = {{0, 200}, {ttl - 1, 200}, {ttl, 401}, {ttl + 30, 401}, {-1, 401}, {-30, 401}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        auth_now = forgejo_now + cases[i].at;
        exchange(&w, &release_job, audience, "treadmill-wake", &r);
        CHECK_EQ(r.status, cases[i].status);
        if (cases[i].status == 401) {
            CHECK(str_eq(reply_str(&r, "reason"), STR("denied_token")));
        }
        reply_drop(&r);
    }
    auth_now = forgejo_now;
    world_close(&w);
}

// Only RS256 is taken, as TypeScript's algorithms: ["RS256"]: a token signed ES256 with a key the
// issuer's key set holds is refused, because the set's EC keys are dropped.
TEST(an_es256_token_is_refused_even_with_its_key_in_forgejos_set) {
    struct world w;
    world_open(&w, true, true);
    int64_t now = platform_unix_ms() / 1000;
    struct buf header;
    buf_init(&header, alloc_heap());
    buf_put(&header, STR("{\"alg\":\"ES256\",\"kid\":\"ec1\",\"typ\":\"JWT\"}"));
    struct buf payload;
    buf_init(&payload, alloc_heap());
    buf_format(&payload,
               "{\"iss\":\"%.*s\",\"aud\":\"%.*s\",\"sub\":\"repo:ix/ix:ref:refs/heads/main\",\"iat\":%lld,"
               "\"exp\":%lld,\"repository\":\"ix/ix\",\"ref\":\"refs/heads/main\",\"workflow\":\"release/ci.yml\","
               "\"event_name\":\"push\",\"run_id\":\"1\"}",
               (int)forgejo.len, forgejo.ptr, (int)audience.len, audience.ptr, (long long)now, (long long)(now + 300));
    struct buf bearer;
    buf_init(&bearer, alloc_heap());
    buf_put(&bearer, STR("Bearer "));
    size_t signed_from = bearer.len;
    auth_base64_put(&bearer, buf_str(&header), true);
    buf_put_byte(&bearer, '.');
    auth_base64_put(&bearer, buf_str(&payload), true);
    uint8_t sig[64];
    size_t len = 0;
    str input = str_slice(buf_str(&bearer), signed_from, SIZE_MAX);
    CHECK_EQ(psa_sign_message(w.fake.ec.id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)input.ptr, input.len, sig,
                              sizeof sig, &len),
             PSA_SUCCESS);
    buf_put_byte(&bearer, '.');
    auth_base64_put(&bearer, (str){(const char *)sig, len}, true);
    struct buf body;
    buf_init(&body, alloc_heap());
    buf_format(&body, "{\"purpose\":\"treadmill-wake\",\"public_key\":\"%.*s\"}", (int)w.user_line.len,
               w.user_line.ptr);
    struct reply r;
    call(&w, buf_str(&bearer), buf_str(&body), &r);
    CHECK_EQ(r.status, 401);
    CHECK(str_eq(reply_str(&r, "reason"), STR("denied_token")));
    reply_drop(&r);
    buf_drop(&body);
    buf_drop(&bearer);
    buf_drop(&payload);
    buf_drop(&header);
    world_close(&w);
}
