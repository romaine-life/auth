// The pages (src/pages.c, ORD-1174 piece 8), in-process: the sign-in chooser carries a callbackURL
// on, and a signed-in browser goes straight to it; PC sign-in is tried unless paused or not served.
#include <ammon_test.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_sessions *sessions;
    struct auth_pages *pages;
    struct buf trusted;
};

static void world_open(struct world *w, const char *name, bool pc) {
    *w = (struct world){};
    struct buf temp, leaf;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-pages-%s-%u", name, (unsigned)platform_process_id());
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
    buf_init(&w->trusted, alloc_heap());
    buf_put(&w->trusted, STR("https://homepage.romaine.life"));
    w->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = w->store,
                                                                    .signer = w->signer,
                                                                    .trusted = &w->trusted,
                                                                    .trusted_count = 1,
                                                                    .cookie_domain = STR("romaine.life")});
    w->pages = auth_pages_new(&(struct auth_pages_options){.sessions = w->sessions, .issuer = issuer, .pc = pc});
}

static void world_close(struct world *w) {
    auth_pages_free(w->pages);
    auth_sessions_free(w->sessions);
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

static void sign_in(struct world *w, struct buf *cookie) {
    struct auth_rec_user u = {.email = STR("ada@romaine.life"), .name = STR("Ada"), .role = STR("user")};
    struct auth_store_put p = {.record = auth_record_user, .key = STR("u-ada"), .msg = &u};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    struct error err;
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
    struct auth_server_answer a = {.status = 200};
    buf_init(&a.body, alloc_heap());
    (void)auth_sessions_start(w->sessions, STR("u-ada"), &a, &err);
    str rest = buf_str(&a.fields);
    size_t at = str_find(rest, STR("Set-Cookie: "));
    if (at < rest.len) {
        rest = str_slice(rest, at + 12, rest.len);
        buf_put(cookie, str_slice(rest, 0, str_find(rest, STR(";"))));
    }
    auth_server_answer_drop(&a);
}

static void get(struct world *w, enum auth_page_route route, const char *query, str cookie,
                struct auth_server_answer *a) {
    auth_server_answer_drop(a);
    *a = (struct auth_server_answer){.status = 200, .content_type = STR("application/json")};
    buf_init(&a->body, alloc_heap());
    auth_pages_answer(w->pages, route,
                      &(struct auth_server_request){.method = STR("GET"), .query = str_from(query), .cookie = cookie},
                      a);
}

static bool sent_to(const struct auth_server_answer *a, str location) {
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_put(&want, STR("Location: "));
    buf_put(&want, location);
    buf_put(&want, STR("\n"));
    bool ok = a->status == 302 && has(buf_str(&a->fields), buf_str(&want));
    buf_drop(&want);
    return ok;
}

TEST(the_chooser_carries_a_callback_on_and_a_signed_in_browser_goes_to_it) {
    struct world w;
    world_open(&w, "landing", true);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    const str carried = STR("<input type=\"hidden\" name=\"callbackURL\" "
                            "value=\"/api/auth/oauth2/authorize?client_id=x&amp;state=y\">");
    const char *authorize = "callbackURL=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3Dx%26state%3Dy";

    get(&w, auth_page_landing, "", STR(""), &a);
    CHECK(a.status == 200 && str_eq(a.content_type, STR("text/html; charset=utf-8")));
    CHECK(has(buf_str(&a.body), STR("<title>Voight-Kampff — auth.romaine.life</title>")));
    CHECK(has(buf_str(&a.body), STR("action=\"/sign-in/google\"")) && !has(buf_str(&a.body), STR("{{")));
    CHECK(!has(buf_str(&a.body), STR("name=\"callbackURL\"")));
    CHECK(has(buf_str(&a.body), STR("data-code-url=\"https://pc.auth.romaine.life/api/auth/pc/code\"")));
    CHECK(has(buf_str(&a.body), STR("data-callback-url=\"/\"")));

    get(&w, auth_page_landing, authorize, STR(""), &a);
    CHECK(a.status == 200 && has(buf_str(&a.body), carried));
    CHECK(has(buf_str(&a.body), STR("data-callback-url=\"/api/auth/oauth2/authorize?client_id=x&amp;state=y\"")));

    get(&w, auth_page_landing, "callbackURL=https%3A%2F%2Fevil.example%2Fx", STR(""), &a);
    CHECK(a.status == 200 && !has(buf_str(&a.body), STR("evil.example")));

    get(&w, auth_page_landing, "", STR("pc-sign-in-paused=1"), &a);
    CHECK(a.status == 200 && !has(buf_str(&a.body), STR("id=\"pc-sign-in\"")));

    struct buf cookie;
    buf_init(&cookie, alloc_heap());
    sign_in(&w, &cookie);
    get(&w, auth_page_landing, authorize, buf_str(&cookie), &a);
    CHECK(sent_to(&a, STR("/api/auth/oauth2/authorize?client_id=x&state=y")));
    get(&w, auth_page_landing, "callbackURL=https%3A%2F%2Fhomepage.romaine.life%2F", buf_str(&cookie), &a);
    CHECK(sent_to(&a, STR("https://homepage.romaine.life/")));

    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(pc_sign_in_falls_back_to_microsoft_with_the_same_callback) {
    struct world w;
    world_open(&w, "pc", true);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct buf fallback;
    buf_init(&fallback, alloc_heap());
    buf_put(&fallback, STR("/sign-in/microsoft?callbackURL="));
    auth_query_escape(&fallback, STR("/after"));

    get(&w, auth_page_pc_sign_in, "callbackURL=%2Fafter", STR(""), &a);
    CHECK(a.status == 200 && has(buf_str(&a.body), STR("Subject Verification · This PC")));
    CHECK(has(buf_str(&a.body), STR("data-callback-url=\"/after\"")) && has(buf_str(&a.body), buf_str(&fallback)));

    get(&w, auth_page_pc_sign_in, "callbackURL=%2Fafter", STR("pc-sign-in-paused=1"), &a);
    CHECK(sent_to(&a, buf_str(&fallback)));
    world_close(&w);

    world_open(&w, "nopc", false);
    get(&w, auth_page_pc_sign_in, "callbackURL=%2Fafter", STR(""), &a);
    CHECK(sent_to(&a, buf_str(&fallback)));
    get(&w, auth_page_landing, "", STR(""), &a);
    CHECK(a.status == 200 && !has(buf_str(&a.body), STR("id=\"pc-sign-in\"")));

    buf_drop(&fallback);
    auth_server_answer_drop(&a);
    world_close(&w);
}
