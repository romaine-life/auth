// The CLI's bot-token device flow (src/cli_device.c, ORD-1174 piece 7b), in-process: a requester
// asks, an admin approves in the browser, the requester polls for its bot token.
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
    struct auth_cli_device *cli;
    struct buf trusted;
};

static void world_open(struct world *w, const char *name) {
    *w = (struct world){};
    test_now = 1797000000;
    struct buf temp, leaf;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-cli-%s-%u", name, (unsigned)platform_process_id());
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
    w->cli = auth_cli_device_new(&(struct auth_cli_device_options){
        .store = w->store, .sessions = w->sessions, .signer = w->signer, .users = w->users, .public_url = issuer});
    auth_cli_device_set_clock(w->cli, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_cli_device_free(w->cli);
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

static void put_user(struct world *w, const char *id, const char *role) {
    struct auth_rec_user u = {.email = STR("ada@example.com"), .name = STR("Ada"), .role = str_from(role)};
    struct auth_store_put p = {.record = auth_record_user, .key = str_from(id), .msg = &u};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
}

// A browser signed in as user: its Cookie header, into cookie.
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

static void call(struct world *w, enum auth_cli_device_route route, str body, str cookie,
                 struct auth_server_answer *a) {
    auth_server_answer_drop(a);
    *a = (struct auth_server_answer){.status = 200, .content_type = STR("application/json")};
    buf_init(&a->body, alloc_heap());
    // The query too, for GET /cli, the page that reads one.
    auth_cli_device_answer(
        w->cli, route,
        &(struct auth_server_request){.method = STR("POST"), .query = body, .body = body, .cookie = cookie},
        a);
}

// The string value of key in a JSON answer, into out.
static void json_value(str body, const char *key, struct buf *out) {
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "\"%s\":\"", key);
    size_t at = str_find(body, buf_str(&want));
    buf_clear(out);
    if (at < body.len) {
        str rest = str_slice(body, at + want.len, body.len);
        buf_put(out, str_slice(rest, 0, str_find(rest, STR("\""))));
    }
    buf_drop(&want);
}

TEST(an_admin_approves_a_request_and_the_requester_gets_one_bot_token) {
    struct world w;
    world_open(&w, "flow");
    put_user(&w, "u-admin", "admin");
    put_user(&w, "u-user", "user");
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct buf device, user_code, form, body, admin, plain;
    buf_init(&device, alloc_heap());
    buf_init(&user_code, alloc_heap());
    buf_init(&form, alloc_heap());
    buf_init(&body, alloc_heap());

    call(&w, auth_cli_request,
         STR("{\"where_happening\":\" laptop\\n  shell \",\"intended_use\":\"deploy\",\"misc_identifier\":\"teapot\","
             "\"approval_inputs\":[\"environment_name\"]}"),
         STR(""), &a);
    CHECK_EQ(a.status, 200);
    json_value(buf_str(&a.body), "device_code", &device);
    json_value(buf_str(&a.body), "user_code", &user_code);
    CHECK_EQ(device.len, 43U);
    CHECK(user_code.len == 12 && str_starts_with(buf_str(&user_code), STR("VK-")));
    CHECK(has(buf_str(&a.body), STR("\"verification_uri\":\"https://auth.romaine.life/cli\"")));
    CHECK(has(buf_str(&a.body), STR("\"expires_in\":600,\"interval\":5}")));

    buf_format(&body, "{\"device_code\":\"%.*s\"}", (int)device.len, device.ptr);
    call(&w, auth_cli_token, buf_str(&body), STR(""), &a);
    CHECK(a.status == 400 && has(buf_str(&a.body), STR("\"error\":\"authorization_pending\",\"interval\":5")));

    // Lower case and without its dashes, the code is the same code.
    buf_put(&form, STR("decision=approve&environment_name=Loading%20Feature%21&user_code=vk"));
    buf_put(&form, str_slice(buf_str(&user_code), 3, 4));
    buf_put(&form, str_slice(buf_str(&user_code), 8, 4));
    call(&w, auth_cli_approve, buf_str(&form), STR(""), &a);
    CHECK(a.status == 401 && str_eq(buf_str(&a.body), STR("forbidden")));
    sign_in(&w, "u-user", &plain);
    call(&w, auth_cli_approve, buf_str(&form), buf_str(&plain), &a);
    CHECK(a.status == 403 && str_eq(buf_str(&a.body), STR("forbidden")));
    sign_in(&w, "u-admin", &admin);
    // The page the admin reviews it on: signed out, sent to sign in and back.
    struct buf review;
    buf_init(&review, alloc_heap());
    buf_format(&review, "user_code=%.*s", (int)user_code.len, user_code.ptr);
    call(&w, auth_cli_review, STR(""), STR(""), &a);
    CHECK(a.status == 200 && has(buf_str(&a.body), STR("Enter the code shown by the requester")));
    call(&w, auth_cli_review, buf_str(&review), STR(""), &a);
    CHECK(a.status == 302 &&
          has(buf_str(&a.fields), STR("Location: /pc-sign-in?callbackURL=%2Fcli%3Fuser_code%3DVK-")));
    call(&w, auth_cli_review, buf_str(&review), buf_str(&admin), &a);
    CHECK(a.status == 200 && has(buf_str(&a.body), STR("Review the request below before approving.")));
    CHECK(has(buf_str(&a.body), STR("<input readonly value=\"teapot\" />")));
    CHECK(has(buf_str(&a.body), STR("name=\"environment_name\" required")));
    buf_drop(&review);
    call(&w, auth_cli_approve, buf_str(&form), buf_str(&admin), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR("identified as &quot;teapot&quot;")));
    CHECK(has(buf_str(&a.body), STR("Environment name: &quot;loading-feature&quot;")));
    call(&w, auth_cli_approve, buf_str(&form), buf_str(&admin), &a);
    CHECK(a.status == 409 && has(buf_str(&a.body), STR("That request was already approved.")));

    call(&w, auth_cli_token, buf_str(&body), STR(""), &a);
    CHECK_EQ(a.status, 200);
    CHECK(has(buf_str(&a.body), STR("\"expires_in_hours\":24,\"purpose\":\"bot\","
                                    "\"approval_values\":{\"environment_name\":\"loading-feature\"}}")));
    struct buf token;
    buf_init(&token, alloc_heap());
    json_value(buf_str(&a.body), "token", &token);
    struct auth_token t;
    auth_token_init(&t, alloc_heap());
    struct error err;
    str claim = {};
    CHECK(auth_trust_check(w.users, buf_str(&token), &t, &err) == status_ok);
    CHECK(auth_token_claim(&t, STR("sub"), &claim) && str_eq(claim, STR("u-admin")));
    CHECK(auth_token_claim(&t, STR("role"), &claim) && str_eq(claim, STR("admin")));
    CHECK(auth_token_claim(&t, STR("purpose"), &claim) && str_eq(claim, STR("bot")));
    auth_token_drop(&t);
    buf_drop(&token);

    call(&w, auth_cli_token, buf_str(&body), STR(""), &a);
    CHECK(a.status == 400 && has(buf_str(&a.body), STR("\"error\":\"invalid_grant\"")));

    call(&w, auth_cli_guidance, STR(""), STR(""), &a);
    CHECK(has(buf_str(&a.body), STR("\"previous_misc_identifiers\":[\"teapot\"]}")));

    auth_server_answer_drop(&a);
    buf_drop(&admin);
    buf_drop(&plain);
    buf_drop(&body);
    buf_drop(&form);
    buf_drop(&user_code);
    buf_drop(&device);
    world_close(&w);
}
