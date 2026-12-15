// `romaine-auth import` (src/import.c, ORD-1174): a dump in pg_dump's plain format, built from the
// TypeScript service's schema (auth-service src/db/schema.ts), carried into the store, with what
// it must drop dropped and what it can't carry stopping it.
#include <test_harness.h>
#include <string.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static void test_dir(const char *name, struct buf *out) {
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-import-%s-%u", name, (unsigned)platform_process_id());
    buf_init(out, alloc_heap());
    platform_path_join(out, buf_str(&temp), buf_str(&leaf));
    struct error err;
    (void)platform_dir_remove_all(buf_str(out), &err);
    buf_drop(&leaf);
    buf_drop(&temp);
}

// The preamble and DDL pg_dump writes, which the import reads past.
#define DUMP_HEAD                                                                                                     \
    "--\n-- PostgreSQL database dump\n--\n\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n"              \
    "SELECT pg_catalog.set_config('search_path', '', false);\n\n"                                                     \
    "CREATE TABLE public.\"user\" (\n    id text NOT NULL,\n    email text NOT NULL\n);\n\n"                          \
    "--\n-- Data for Name: user; Type: TABLE DATA; Schema: public; Owner: auth\n--\n\n"

// Every table the TypeScript service has, with rows: two users (one name with an escaped tab and
// newline), an account, a device, a client (keyed by its client id, its lists as jsonb), an
// origin, a CLI grant, an Azure grant, a break-glass grant with a scope, an agent request, a key
// (its private half must never be read out), and rows of every table that is dropped. account's
// columns are in another order than schema.ts gives, since the import reads them by name.
static const char *const fixture_tables[] = {
    DUMP_HEAD,
    "COPY public.\"user\" (id, email, name, email_verified, image, role, apps, created_at, updated_at) FROM stdin;\n"
    "u1\tada@example.com\tAda\tt\t\\N\tadmin\t{\"grafana\": \"viewer\"}\t2026-05-01 12:34:56.789\t2026-05-02 00:00:00\n"
    "u2\tbob@example.com\tBob\\tthe\\nsecond\tf\thttps://img/b.png\tpending\t{}\t2024-02-29 23:59:59\t2024-02-29 23:59:59\n"
    "\\.\n\n",
    "COPY public.account (provider_id, id, user_id, account_id, access_token, refresh_token, id_token, "
    "access_token_expires_at, refresh_token_expires_at, scope, password, created_at, updated_at) FROM stdin;\n"
    "microsoft\ta1\tu1\tms-oid-1\tACCESS-TOKEN-1\tREFRESH-TOKEN-1\tID-TOKEN-1\t2026-05-01 13:34:56\t\\N\t"
    "openid,email\t\\N\t2026-05-01 12:34:56\t2026-05-01 12:34:56\n"
    "\\.\n\n",
    "COPY public.session (id, user_id, token, expires_at, ip_address, user_agent, created_at, updated_at) FROM stdin;\n"
    "s1\tu1\tSESSION-TOKEN-1\t2026-05-08 12:00:00\t10.0.0.1\tcurl\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n"
    "s2\tu2\tSESSION-TOKEN-2\t2026-05-08 12:00:00\t\\N\t\\N\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n"
    "\\.\n\n",
    "COPY public.verification (id, identifier, value, expires_at, created_at, updated_at) FROM stdin;\n"
    "v1\tstate\tVALUE\t2026-05-01 12:10:00\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n"
    "\\.\n\n",
    "COPY public.device (id, user_id, name, public_key_jwk, created_at, last_used_at, revoked_at) FROM stdin;\n"
    "d1\tu1\tnelson-pc\t{\"x\": \"AAA\", \"y\": \"BBB\", \"crv\": \"P-256\", \"kty\": \"EC\"}\t"
    "1999-12-31 18:00:00\t2026-05-01 12:34:56\t\\N\n"
    "\\.\n\n",
    "COPY public.oauth_client (id, client_id, client_secret, disabled, skip_consent, enable_end_session, "
    "subject_type, scopes, user_id, created_at, updated_at, name, uri, icon, contacts, tos, policy, software_id, "
    "software_version, software_statement, redirect_uris, post_logout_redirect_uris, token_endpoint_auth_method, "
    "grant_types, response_types, public, type, require_pkce, reference_id, metadata) FROM stdin;\n"
    "row-1\tgrafana\thashed-secret\tf\tt\tt\t\\N\t[\"openid\", \"email\", \"profile\"]\t\\N\t"
    "2026-05-01 12:34:56\t2026-05-01 12:34:56\tGrafana\thttps://grafana.romaine.life\t\\N\t\\N\t\\N\t\\N\t\\N\t"
    "\\N\t\\N\t[\"https://grafana.romaine.life/login/generic_oauth\"]\t[]\tclient_secret_post\t"
    "[\"authorization_code\", \"refresh_token\"]\t[\"code\"]\tf\tweb\tt\t\\N\t{\"managed\": true}\n"
    "\\.\n\n",
    "COPY public.oauth_access_token (id, token, client_id, session_id, user_id, reference_id, refresh_id, "
    "expires_at, created_at, scopes) FROM stdin;\n"
    "t1\tOAUTH-ACCESS-1\tgrafana\ts1\tu1\t\\N\t\\N\t2026-05-01 13:00:00\t2026-05-01 12:00:00\t[\"openid\"]\n"
    "\\.\n\n",
    "COPY public.oauth_refresh_token (id, token, client_id, session_id, user_id, reference_id, expires_at, "
    "created_at, revoked, auth_time, scopes) FROM stdin;\n"
    "r1\tOAUTH-REFRESH-1\tgrafana\ts1\tu1\t\\N\t2026-07-30 12:00:00\t2026-05-01 12:00:00\t\\N\t\\N\t[\"openid\"]\n"
    "\\.\n\n",
    "COPY public.oauth_consent (id, client_id, user_id, reference_id, scopes, created_at, updated_at) FROM stdin;\n"
    "c1\tgrafana\tu1\t\\N\t[\"openid\"]\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n"
    "\\.\n\n",
    "COPY public.jwks (id, public_key, private_key, created_at, expires_at) FROM stdin;\n"
    "kid-ts-1\t{\"e\":\"AQAB\",\"n\":\"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri\",\"kty\":\"RSA\",\"alg\":\"RS256\"}\t"
    "PRIVATE-KEY-MATERIAL\t2026-01-01 00:00:00\t\\N\n"
    "\\.\n\n",
    "COPY public.managed_origin (id, project, wildcard, created_at, updated_at) FROM stdin;\n"
    "o1\tkill-me\t*.kill-me.romaine.life\t2026-05-01 12:34:56\t2026-05-01 12:34:56\n"
    "\\.\n\n",
    "COPY public.cli_device_grant (id, device_code_hash, user_code_hash, exchange_code_hash, client_name, "
    "redirect_uri, state, code_challenge, code_challenge_method, status, approved_by_user_id, approved_by_email, "
    "created_at, expires_at, approved_at, consumed_at) FROM stdin;\n"
    "g1\tdch\tuch\t\\N\tromaine-auth\thttp://127.0.0.1:5555/cb\tst\tcc\tS256\tapproved\tu1\tada@example.com\t"
    "2026-05-01 12:34:56\t2026-05-01 12:44:56\t2026-05-01 12:35:56\t\\N\n"
    "\\.\n\n",
    "COPY public.azure_access_grant (id, machine_subject, device_name, session, reason, minutes, status, "
    "created_at, request_expires_at, decided_at, decided_by_email, grant_expires_at, revoked_at, last_token_at, "
    "token_count) FROM stdin;\n"
    "az1\tmachine:u1\tnelson-pc\t\\N\tfix the vault\t30\tapproved\t2026-05-01 12:34:56\t2026-05-01 12:44:56\t"
    "2026-05-01 12:35:00\tada@example.com\t2026-05-01 13:05:00\t\\N\t2026-05-01 12:40:00\t3\n"
    "\\.\n\n",
    "COPY public.break_glass_grant (id, machine_subject, device_name, session, reason, minutes, status, "
    "created_at, request_expires_at, decided_at, decided_by_email, grant_expires_at, revoked_at, last_token_at, "
    "token_count, scope) FROM stdin;\n"
    "bg1\tmachine:u1\tnelson-pc\tsess-9\tcluster down\t15\tpending\t2026-03-01 05:30:00-07:30\t"
    "2026-03-01 05:40:00-07:30\t\\N\t\\N\t\\N\t\\N\t\\N\t0\thome-cluster\n"
    "\\.\n\n",
    "COPY public.agent_device_request (id, machine_subject, pc_device, agent_name, public_key_jwk, status, "
    "created_at, request_expires_at, decided_at, decided_by_email, device_id) FROM stdin;\n"
    "ar1\tmachine:u1\tnelson-pc\tclaude\t{\"kty\": \"EC\"}\tapproved\t2026-05-01 12:34:56\t"
    "2026-05-01 12:44:56\t2026-05-01 12:36:00\tada@example.com\td1\n"
    "\\.\n\n",
    "COPY drizzle.__drizzle_migrations (id, hash, created_at) FROM stdin;\n"
    "1\tabc\t1714000000000\n"
    "\\.\n\n",
    "--\n-- PostgreSQL database dump complete\n--\n",
};

// The fixture, whole (C allows a literal only so long).
static str fixture(struct buf *out) {
    buf_init(out, alloc_heap());
    for (size_t i = 0; i < sizeof fixture_tables / sizeof fixture_tables[0]; i++) {
        buf_put(out, str_from(fixture_tables[i]));
    }
    return buf_str(out);
}

struct imported {
    struct buf dir;
    struct auth_store *store;
    struct buf keys;
    struct auth_import_counts counts;
    struct error err;
    uint32_t missing;
};

STATUS static enum status import_into(const char *name, str dump, struct imported *im) {
    test_dir(name, &im->dir);
    im->missing = 0;
    buf_init(&im->keys, alloc_heap());
    im->store = nullptr;
    if (auth_store_open(alloc_heap(), buf_str(&im->dir), &im->store, &im->err) != status_ok) {
        return status_failed;
    }
    return auth_import(im->store, dump, &im->keys, &im->counts, &im->err);
}

static void imported_drop(struct imported *im) {
    if (im->store != nullptr) {
        auth_store_close(im->store);
    }
    struct error err;
    (void)platform_dir_remove_all(buf_str(&im->dir), &err);
    buf_drop(&im->keys);
    buf_drop(&im->dir);
}

// A record, empty when it isn't there or couldn't be read, which im->missing counts.
static void *get(struct imported *im, enum auth_record r, str key) {
    void *msg = lang_new(alloc_heap(), auth_record_desc(r));
    uint64_t version = 0;
    bool found = false;
    if (auth_store_get(im->store, r, key, msg, &version, &found, &im->err) != status_ok || !found) {
        im->missing++;
    }
    return msg;
}

static bool contains(str s, const char *needle) {
    return str_find(s, str_from(needle)) < s.len;
}

TEST(the_fixture_dump_carries_every_record_and_drops_the_rest) {
    struct imported im;
    struct buf dump;
    CHECK_EQ(import_into("fixture", fixture(&dump), &im), status_ok);

    CHECK_EQ(im.counts.carried[auth_record_user], 2U);
    CHECK_EQ(im.counts.carried[auth_record_account], 1U);
    CHECK_EQ(im.counts.carried[auth_record_device], 1U);
    CHECK_EQ(im.counts.carried[auth_record_oauth_client], 1U);
    CHECK_EQ(im.counts.carried[auth_record_managed_origin], 1U);
    CHECK_EQ(im.counts.carried[auth_record_cli_grant], 1U);
    CHECK_EQ(im.counts.carried[auth_record_azure_grant], 1U);
    CHECK_EQ(im.counts.carried[auth_record_break_glass_grant], 1U);
    CHECK_EQ(im.counts.carried[auth_record_agent_device_request], 1U);
    CHECK_EQ(im.counts.previous_keys, 1U);

    struct buf summary;
    buf_init(&summary, alloc_heap());
    auth_import_summary(&im.counts, &summary);
    CHECK(contains(buf_str(&summary), "auth.user 2"));
    CHECK(contains(buf_str(&summary), "session 2"));
    CHECK(contains(buf_str(&summary), "oauth_refresh_token 1"));
    CHECK(contains(buf_str(&summary), "__drizzle_migrations 1"));
    buf_drop(&summary);

    struct auth_rec_user *ada = get(&im, auth_record_user, STR("u1"));
    CHECK_STR_EQ(ada->email, STR("ada@example.com"));
    CHECK(ada->email_verified);
    CHECK_EQ(ada->image.len, 0U);
    CHECK_STR_EQ(ada->role, STR("admin"));
    CHECK_STR_EQ(ada->apps, STR("{\"grafana\": \"viewer\"}"));
    CHECK_EQ(ada->created_ms, 1777638896789);
    CHECK_EQ(ada->updated_ms, 1777680000000);
    lang_free(alloc_heap(), &auth_rec_user_desc, ada);

    struct auth_rec_user *bob = get(&im, auth_record_user, STR("u2"));
    CHECK_STR_EQ(bob->name, STR("Bob\tthe\nsecond"));
    CHECK(!bob->email_verified);
    CHECK_STR_EQ(bob->image, STR("https://img/b.png"));
    CHECK_EQ(bob->created_ms, 1709251199000);
    lang_free(alloc_heap(), &auth_rec_user_desc, bob);

    struct auth_rec_account *acct = get(&im, auth_record_account, STR("a1"));
    CHECK_STR_EQ(acct->user, STR("u1"));
    CHECK_STR_EQ(acct->provider, STR("microsoft"));
    CHECK_STR_EQ(acct->account, STR("ms-oid-1"));
    CHECK_STR_EQ(acct->scope, STR("openid,email"));
    lang_free(alloc_heap(), &auth_rec_account_desc, acct);

    struct auth_rec_device *dev = get(&im, auth_record_device, STR("d1"));
    CHECK_STR_EQ(dev->name, STR("nelson-pc"));
    CHECK(contains(dev->public_key_jwk, "\"crv\": \"P-256\""));
    CHECK_EQ(dev->created_ms, 946663200000);
    CHECK_EQ(dev->last_used_ms, 1777638896000);
    CHECK_EQ(dev->revoked_ms, 0);
    lang_free(alloc_heap(), &auth_rec_device_desc, dev);

    // Keyed by its client id; its own row id kept in id.
    struct auth_rec_oauth_client *client = get(&im, auth_record_oauth_client, STR("grafana"));
    CHECK_STR_EQ(client->id, STR("row-1"));
    CHECK_STR_EQ(client->client_secret, STR("hashed-secret"));
    CHECK(!client->disabled);
    CHECK(client->skip_consent);
    CHECK(client->require_pkce);
    CHECK_EQ(client->scopes.len, 3U);
    CHECK_STR_EQ(client->scopes.items[2], STR("profile"));
    CHECK_EQ(client->redirect_uris.len, 1U);
    CHECK_STR_EQ(client->redirect_uris.items[0], STR("https://grafana.romaine.life/login/generic_oauth"));
    CHECK_EQ(client->post_logout_redirect_uris.len, 0U);
    CHECK_EQ(client->contacts.len, 0U);
    CHECK_EQ(client->grant_types.len, 2U);
    CHECK_STR_EQ(client->metadata, STR("{\"managed\": true}"));
    lang_free(alloc_heap(), &auth_rec_oauth_client_desc, client);

    struct auth_rec_managed_origin *origin = get(&im, auth_record_managed_origin, STR("o1"));
    CHECK_STR_EQ(origin->wildcard, STR("*.kill-me.romaine.life"));
    lang_free(alloc_heap(), &auth_rec_managed_origin_desc, origin);

    struct auth_rec_cli_grant *cli = get(&im, auth_record_cli_grant, STR("g1"));
    CHECK_STR_EQ(cli->status, STR("approved"));
    CHECK_STR_EQ(cli->approved_by_user, STR("u1"));
    CHECK_EQ(cli->expires_ms, 1777639496000);
    CHECK_EQ(cli->consumed_ms, 0);
    lang_free(alloc_heap(), &auth_rec_cli_grant_desc, cli);

    struct auth_rec_access_grant *az = get(&im, auth_record_azure_grant, STR("az1"));
    CHECK_EQ(az->minutes, 30);
    CHECK_EQ(az->token_count, 3);
    CHECK_EQ(az->session.len, 0U);
    CHECK_STR_EQ(az->decided_by_email, STR("ada@example.com"));
    lang_free(alloc_heap(), &auth_rec_access_grant_desc, az);

    // An offset is applied: 05:30 at -07:30 is 13:00 UTC.
    struct auth_rec_access_grant *bg = get(&im, auth_record_break_glass_grant, STR("bg1"));
    CHECK_STR_EQ(bg->scope, STR("home-cluster"));
    CHECK_STR_EQ(bg->session, STR("sess-9"));
    CHECK_EQ(bg->created_ms, 1772370000000);
    CHECK_EQ(bg->decided_ms, 0);
    lang_free(alloc_heap(), &auth_rec_access_grant_desc, bg);

    struct auth_rec_agent_device_request *ar = get(&im, auth_record_agent_device_request, STR("ar1"));
    CHECK_STR_EQ(ar->device, STR("d1"));
    CHECK_STR_EQ(ar->agent_name, STR("claude"));
    lang_free(alloc_heap(), &auth_rec_agent_device_request_desc, ar);

    // The key's public half, under its kid, and nothing of its private one.
    str keys = buf_str(&im.keys);
    CHECK_STR_EQ(keys, STR("[{\"kty\":\"RSA\",\"kid\":\"kid-ts-1\",\"n\":\"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri\","
                           "\"e\":\"AQAB\"}]"));
    CHECK(!contains(keys, "PRIVATE"));

    CHECK_EQ(im.missing, 0U);
    buf_drop(&dump);

    imported_drop(&im);
}

TEST(a_store_that_holds_records_is_refused) {
    struct imported im;
    struct buf dump;
    CHECK_EQ(import_into("twice", fixture(&dump), &im), status_ok);
    struct buf keys;
    buf_init(&keys, alloc_heap());
    struct auth_import_counts counts;
    CHECK_EQ(auth_import(im.store, buf_str(&dump), &keys, &counts, &im.err), status_failed);
    CHECK(contains(str_from(im.err.text), "already holds auth.user"));
    buf_drop(&keys);
    buf_drop(&dump);
    imported_drop(&im);
}

TEST(an_empty_dump_carries_nothing_and_no_keys) {
    struct imported im;
    CHECK_EQ(import_into("empty", STR(DUMP_HEAD), &im), status_ok);
    CHECK_STR_EQ(buf_str(&im.keys), STR("[]"));
    CHECK_EQ(im.counts.carried[auth_record_user], 0U);
    imported_drop(&im);
}

// Each dump stops the import, with the words its error must hold.
static void check_refused(const char *name, const char *dump, const char *says) {
    struct imported im;
    CHECK_EQ(import_into(name, str_from(dump), &im), status_failed);
    CHECK(contains(str_from(im.err.text), says));
    imported_drop(&im);
}

TEST(a_table_it_neither_carries_nor_drops_stops_it_when_it_has_rows) {
    check_refused("unknown",
                  "COPY public.passkey (id, user_id) FROM stdin;\np1\tu1\n\\.\n",
                  "passkey table has rows");
    // With no rows it is nothing lost.
    struct imported im;
    CHECK_EQ(import_into("unknown-empty", STR("COPY public.passkey (id, user_id) FROM stdin;\n\\.\n"), &im),
             status_ok);
    imported_drop(&im);
}

TEST(an_account_with_a_password_or_another_provider_stops_it) {
    check_refused("password",
                  "COPY public.account (id, user_id, account_id, provider_id, scope, password, created_at, updated_at) "
                  "FROM stdin;\na1\tu1\tx\tcredential\t\\N\t$scrypt$hash\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n\\.\n",
                  "password is set");
    check_refused("provider",
                  "COPY public.account (id, user_id, account_id, provider_id, scope, password, created_at, updated_at) "
                  "FROM stdin;\na1\tu1\tx\tgithub\t\\N\t\\N\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n\\.\n",
                  "isn't microsoft or google");
}

TEST(a_carried_table_missing_a_column_stops_it) {
    check_refused("column", "COPY public.managed_origin (id, project, created_at, updated_at) FROM stdin;\n\\.\n",
                  "no column wildcard");
}

TEST(a_bad_field_or_a_cut_dump_stops_it) {
    check_refused("time",
                  "COPY public.managed_origin (id, project, wildcard, created_at, updated_at) FROM stdin;\n"
                  "o1\tp\t*.p\tyesterday\t2026-05-01 12:00:00\n\\.\n",
                  "o1: created_at isn't a timestamp");
    check_refused("fields",
                  "COPY public.managed_origin (id, project, wildcard, created_at, updated_at) FROM stdin;\n"
                  "o1\tp\t*.p\n\\.\n",
                  "a row of 3 fields for 5 columns");
    check_refused("cut",
                  "COPY public.managed_origin (id, project, wildcard, created_at, updated_at) FROM stdin;\n"
                  "o1\tp\t*.p\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n",
                  "ends inside the managed_origin table");
    check_refused("twice",
                  "COPY public.managed_origin (id, project, wildcard, created_at, updated_at) FROM stdin;\n"
                  "o1\tp\t*.p\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n"
                  "o1\tq\t*.q\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n\\.\n",
                  "holds its key twice");
    check_refused("ec-key",
                  "COPY public.jwks (id, public_key, private_key, created_at, expires_at) FROM stdin;\n"
                  "k1\t{\"kty\":\"EC\",\"x\":\"a\"}\tsecret\t2026-01-01 00:00:00\t\\N\n\\.\n",
                  "isn't an RSA key");
}

TEST(the_command_needs_its_three_flags) {
    CHECK(auth_run((str[]){STR("import"), STR("--dump"), STR("x")}, 3) != 0);
    CHECK(auth_run((str[]){STR("import"), STR("--dump"), STR("x"), STR("--store"), STR("y"), STR("--keys"), STR("z")},
                   7) != 0);
}

TEST(a_break_glass_table_without_its_scope_stops_it) {
    check_refused("scope",
                  "COPY public.break_glass_grant (id, machine_subject, device_name, session, reason, minutes, status, "
                  "created_at, request_expires_at, decided_at, decided_by_email, grant_expires_at, revoked_at, "
                  "last_token_at, token_count) FROM stdin;\n\\.\n",
                  "no column scope");
}
