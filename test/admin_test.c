// An admin's actions (src/admin.c, ORD-1174 piece 7c), in-process: their tokens, enrolling a person,
// changing an account, revoking a device; and that no one else may.
#include <test_harness.h>

#include "../src/auth_internal.h"
#include "auth/records.h"
#include "auth_token.h"

static const str issuer = STR("https://auth.romaine.life");

static int64_t test_now;

static int64_t test_clock(void *ctx) {
    (void)ctx;
    return test_now;
}

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_trust *users;
    struct auth_sessions *sessions;
    struct auth_admin *admin;
    struct buf trusted;
};

// A slot's Tank: what it was sent, and what it answers.
static struct {
    struct buf url, bearer, json;
    uint16_t status;
    const char *content_type, *body;
} tank;

STATUS static enum status tank_post(void *ctx, str url, str bearer, str json, uint16_t *status,
                                    struct buf *content_type, struct buf *body, struct error *err) {
    (void)ctx;
    (void)err;
    buf_clear(&tank.url);
    buf_put(&tank.url, url);
    buf_clear(&tank.bearer);
    buf_put(&tank.bearer, bearer);
    buf_clear(&tank.json);
    buf_put(&tank.json, json);
    *status = tank.status;
    buf_put(content_type, str_from(tank.content_type));
    buf_put(body, str_from(tank.body));
    return status_ok;
}

static void world_open(struct world *w, const char *name) {
    *w = (struct world){};
    test_now = 1797000000;
    struct buf temp, leaf;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-admin-%s-%u", name, (unsigned)platform_process_id());
    buf_init(&w->dir, alloc_heap());
    platform_path_join(&w->dir, buf_str(&temp), buf_str(&leaf));
    buf_drop(&leaf);
    buf_drop(&temp);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    if (auth_store_open(alloc_heap(), buf_str(&w->dir), &w->store, &err) != status_ok ||
        auth_signer_generate(issuer, 2048, &w->signer, &err) != status_ok) {
        (void)fprintf(stderr, "no world: %s\n", err.text);
    }
    auth_signer_set_clock(w->signer, test_clock, nullptr);
    w->users = auth_trust_new(nullptr, nullptr);
    auth_trust_signer(w->users, w->signer, issuer);
    auth_trust_set_clock(w->users, test_clock, nullptr);
    buf_init(&w->trusted, alloc_heap());
    buf_put(&w->trusted, STR("https://homepage.romaine.life"));
    w->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = w->store,
                                                                    .signer = w->signer,
                                                                    .trusted = &w->trusted,
                                                                    .trusted_count = 1,
                                                                    .cookie_domain = STR("romaine.life")});
    auth_sessions_set_clock(w->sessions, test_clock, nullptr);
    w->admin = auth_admin_new(&(struct auth_admin_options){
        .store = w->store, .sessions = w->sessions, .signer = w->signer, .users = w->users, .tank = tank_post,
        .tank_ctx = &tank});
    auth_admin_set_clock(w->admin, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_admin_free(w->admin);
    auth_sessions_free(w->sessions);
    auth_trust_free(w->users);
    auth_signer_free(w->signer);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
    buf_drop(&w->trusted);
}

static bool has(str s, str part) {
    return str_find(s, part) < s.len;
}

static void put(struct world *w, enum auth_record r, const char *key, const void *msg) {
    struct auth_store_put p = {.record = r, .key = str_from(key), .msg = msg};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
}

static void put_user(struct world *w, const char *id, const char *email, const char *role) {
    struct auth_rec_user u = {.email = str_from(email),
                              .name = STR("Ada"),
                              .role = str_from(role),
                              .apps = STR("{\"homepage\":{\"theme\":\"dark\"}}")};
    put(w, auth_record_user, id, &u);
}

static void sign_in(struct world *w, const char *user, struct buf *cookie) {
    struct auth_server_answer a = {.status = 200};
    buf_init(&a.body, alloc_heap());
    struct error err;
    (void)auth_sessions_start(w->sessions, str_from(user), &a, &err);
    buf_init(cookie, alloc_heap());
    str rest = buf_str(&a.fields);
    size_t at = str_find(rest, STR("Set-Cookie: "));
    if (at < rest.len) {
        rest = str_slice(rest, at + 12, rest.len);
        buf_put(cookie, str_slice(rest, 0, str_find(rest, STR(";"))));
    }
    auth_server_answer_drop(&a);
}

static void call(struct world *w, enum auth_admin_route route, const char *id, str body, str cookie,
                 struct auth_server_answer *a) {
    auth_server_answer_drop(a);
    *a = (struct auth_server_answer){.status = 200, .content_type = STR("application/json")};
    buf_init(&a->body, alloc_heap());
    auth_admin_answer(w->admin, route, str_from(id),
                      &(struct auth_server_request){.method = STR("POST"), .body = body, .cookie = cookie}, a);
}

static bool sent_to(const struct auth_server_answer *a, const char *location) {
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "Location: %s\n", location);
    bool ok = a->status == 302 && has(buf_str(&a->fields), buf_str(&want));
    buf_drop(&want);
    return ok;
}

// The token in a token answer, checked as this issuer's, its claim name into value.
static bool token_claim(struct world *w, const struct auth_server_answer *a, const char *name, const char *value) {
    str body = buf_str(&a->body);
    str rest = str_slice(body, 10, body.len - 10);
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    struct error err;
    str claim = {};
    bool ok = auth_trust_check(w->users, str_slice(rest, 0, str_find(rest, STR("\""))), &t, &err) == status_ok &&
              auth_token_claim(&t, str_from(name), &claim) && str_eq(claim, str_from(value));
    auth_token_drop(&t);
    return ok;
}

TEST(an_admin_mints_their_own_bot_and_service_tokens_and_no_one_else_may) {
    struct world w;
    world_open(&w, "tokens");
    put_user(&w, "u-admin", "root@romaine.life", "admin");
    put_user(&w, "u-user", "bob@romaine.life", "user");
    struct buf admin, plain;
    sign_in(&w, "u-admin", &admin);
    sign_in(&w, "u-user", &plain);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());

    call(&w, auth_admin_bot_tokens, "", STR(""), STR(""), &a);
    CHECK(a.status == 401 && str_eq(buf_str(&a.body), STR("{\"error\":\"admin only\"}")));
    call(&w, auth_admin_bot_tokens, "", STR(""), buf_str(&plain), &a);
    CHECK_EQ(a.status, 403);

    call(&w, auth_admin_bot_tokens, "", STR(""), buf_str(&admin), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR(",\"expires_at\":1797086400,\"expires_in_hours\":24,\"purpose\":\"bot\"}")));
    CHECK(token_claim(&w, &a, "role", "admin") && token_claim(&w, &a, "purpose", "bot"));

    call(&w, auth_admin_service_tokens, "", STR(""), buf_str(&admin), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR("\"role\":\"service\",\"actor_email\":\"root@romaine.life\"}")));
    CHECK(token_claim(&w, &a, "role", "service") && token_claim(&w, &a, "actor_email", "root@romaine.life"));

    auth_server_answer_drop(&a);
    buf_drop(&plain);
    buf_drop(&admin);
    world_close(&w);
}

TEST(an_admin_enrolls_a_person_changes_an_account_and_revokes_a_device) {
    struct world w;
    world_open(&w, "console");
    put_user(&w, "u-admin", "root@romaine.life", "admin");
    put_user(&w, "u-user", "bob@romaine.life", "user");
    struct auth_rec_device dev = {.user = STR("u-user"), .name = STR("laptop"), .created_ms = 1};
    put(&w, auth_record_device, "d1", &dev);
    struct buf admin, plain;
    sign_in(&w, "u-admin", &admin);
    sign_in(&w, "u-user", &plain);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());

    call(&w, auth_admin_enroll, "", STR("email=Cy%40Example.com&role=user"), buf_str(&plain), &a);
    CHECK(a.status == 403 && str_eq(buf_str(&a.body), STR("forbidden")));
    call(&w, auth_admin_enroll, "", STR("email=Cy%40Example.com&role=user"), buf_str(&admin), &a);
    CHECK(sent_to(&a, "/admin?ok=enrolled%20cy@example.com"));
    call(&w, auth_admin_enroll, "", STR("email=cy%40example.com"), buf_str(&admin), &a);
    CHECK(a.status == 400 && str_eq(buf_str(&a.body), STR("insert failed (email likely already exists)")));
    call(&w, auth_admin_enroll, "", STR("email=x%40service.machine.romaine.life"), buf_str(&admin), &a);
    CHECK(a.status == 400 && str_eq(buf_str(&a.body), STR("email is in a reserved service-principal domain")));
    call(&w, auth_admin_enroll, "", STR("email=z%40example.com&role=owner"), buf_str(&admin), &a);
    CHECK(a.status == 400 && str_eq(buf_str(&a.body), STR("invalid role")));

    call(&w, auth_admin_user, "u-user", STR("name=Bob&role=admin&apps=%7B%22a%22%3A1%7D"), buf_str(&admin), &a);
    CHECK(sent_to(&a, "/admin?ok=updated"));
    struct auth_rec_user u = {};
    uint64_t version = 0;
    bool found = false;
    struct error err;
    (void)auth_store_get(w.store, auth_record_user, STR("u-user"), &u, &version, &found, &err);
    CHECK(found && str_eq(u.role, STR("admin")) && str_eq(u.apps, STR("{\"a\":1}")) && str_eq(u.name, STR("Bob")));
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    call(&w, auth_admin_user, "u-user", STR("name=Bob&apps=%7B"), buf_str(&admin), &a);
    CHECK(a.status == 400 && str_eq(buf_str(&a.body), STR("apps must be valid JSON")));
    call(&w, auth_admin_user, "nobody", STR("name=Bob"), buf_str(&admin), &a);
    CHECK_EQ(a.status, 404);

    call(&w, auth_admin_revoke, "d1", STR(""), buf_str(&admin), &a);
    CHECK(sent_to(&a, "/admin?ok=revoked%20laptop"));
    call(&w, auth_admin_revoke, "d1", STR(""), buf_str(&admin), &a);
    CHECK(a.status == 404 && str_eq(buf_str(&a.body), STR("no such device")));

    auth_server_answer_drop(&a);
    buf_drop(&plain);
    buf_drop(&admin);
    world_close(&w);
}

TEST(an_admin_grants_a_test_slot_its_model_through_its_tank) {
    struct world w;
    world_open(&w, "tank");
    buf_init(&tank.url, alloc_heap());
    buf_init(&tank.bearer, alloc_heap());
    buf_init(&tank.json, alloc_heap());
    tank.status = 200;
    tank.content_type = "application/json; charset=utf-8";
    tank.body = "{\"active\":true}";
    put_user(&w, "u-admin", "root@romaine.life", "admin");
    struct buf admin;
    sign_in(&w, "u-admin", &admin);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    const str request = STR("{\"session_id\":\"s:1\",\"session_scope\":\"tank-operator-slot-2\",\"mode\":\"chat\","
                            "\"model\":\"opus\",\"effort\":\"high\",\"low_model\":\"haiku\",\"low_effort\":\"low\","
                            "\"reason\":\" try it \",\"ttl_seconds\":\"600\"}");

    call(&w, auth_admin_tank_grant, "", request, STR(""), &a);
    CHECK(a.status == 401 && tank.url.len == 0);

    call(&w, auth_admin_tank_grant, "", request, buf_str(&admin), &a);
    CHECK(a.status == 200 && str_eq(buf_str(&a.body), STR("{\"status\":\"approved\",\"tank\":{\"active\":true}}")));
    CHECK(str_eq(buf_str(&tank.url), STR("http://tank-operator.tank-operator-slot-2.svc.cluster.local/api/internal/"
                                         "sessions/s%3A1/test-slot-model-approvals/grants")));
    CHECK(str_eq(buf_str(&tank.json), STR("{\"mode\":\"chat\",\"model\":\"opus\",\"effort\":\"high\","
                                          "\"request_event_id\":\"\",\"reason\":\"try it\",\"ttl_seconds\":600}")));
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    struct error err;
    str claim = {};
    CHECK(auth_trust_check(w.users, buf_str(&tank.bearer), &t, &err) == status_ok);
    CHECK(auth_token_claim(&t, STR("role"), &claim) && str_eq(claim, STR("service")));
    CHECK(auth_token_claim(&t, STR("purpose"), &claim) && str_eq(claim, STR("tank_test_slot_model_approval")));
    auth_token_drop(&t);

    tank.status = 409;
    tank.content_type = "text/plain";
    tank.body = "already granted";
    call(&w, auth_admin_tank_grant, "", request, buf_str(&admin), &a);
    CHECK(a.status == 502 && str_eq(buf_str(&a.body), STR("{\"error\":\"tank grant failed\",\"upstream_status\":409,"
                                                         "\"upstream_body\":\"already granted\"}")));

    call(&w, auth_admin_tank_grant, "",
         STR("{\"session_id\":\"s\",\"session_scope\":\"tank-operator-slot-2\",\"mode\":\"chat\",\"model\":\"haiku\","
             "\"effort\":\"low\",\"low_model\":\"haiku\",\"low_effort\":\"low\"}"),
         buf_str(&admin), &a);
    CHECK(a.status == 400 && has(buf_str(&a.body), STR("already match the low-cost test-slot baseline")));
    call(&w, auth_admin_tank_grant, "", STR("{\"session_id\":\"s\",\"session_scope\":\"default\"}"), buf_str(&admin),
         &a);
    CHECK(a.status == 400 && has(buf_str(&a.body), STR("tank-operator-slot-N")));

    auth_server_answer_drop(&a);
    buf_drop(&admin);
    buf_drop(&tank.json);
    buf_drop(&tank.bearer);
    buf_drop(&tank.url);
    world_close(&w);
}
