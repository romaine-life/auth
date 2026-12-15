// The pages (src/pages.c, ORD-1174 piece 8), in-process: the sign-in chooser carries a callbackURL
// on, and a signed-in browser goes straight to it or sees its dashboard; PC sign-in is tried unless
// paused or not served.
#include <test_harness.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *signer;
    struct auth_trust *users;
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
    w->users = auth_trust_new(nullptr, nullptr);
    auth_trust_signer(w->users, w->signer, issuer);
    w->pages = auth_pages_new(&(struct auth_pages_options){
        .store = w->store, .sessions = w->sessions, .users = w->users, .issuer = issuer, .pc = pc});
}

static void world_close(struct world *w) {
    auth_pages_free(w->pages);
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

static void sign_in(struct world *w, struct buf *cookie) {
    struct auth_rec_user u = {.email = STR("ada@romaine.life"),
                              .name = STR("Ada Lovelace"),
                              .role = STR("admin"),
                              .apps = STR("{\"homepage\":{\"theme\":\"dark\"},\"glimmung\":{}}"),
                              .created_ms = 1741952538000};
    put(w, auth_record_user, "u-ada", &u);
    struct error err;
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
    str path = route == auth_page_landing ? STR("/") : route == auth_page_admin ? STR("/admin") : STR("/pc-sign-in");
    auth_pages_answer(w->pages, route,
                      &(struct auth_server_request){
                          .method = STR("GET"), .path = path, .query = str_from(query), .cookie = cookie},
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

TEST(a_signed_in_person_sees_their_accounts_sessions_apps_and_claims) {
    struct world w;
    world_open(&w, "dashboard", false);
    struct auth_rec_account mine = {.user = STR("u-ada"), .provider = STR("microsoft"), .created_ms = 1741952538000};
    struct auth_rec_account theirs = {.user = STR("u-bob"), .provider = STR("google"), .created_ms = 1741952538000};
    put(&w, auth_record_account, "a-1", &mine);
    put(&w, auth_record_account, "a-2", &theirs);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct buf cookie;
    buf_init(&cookie, alloc_heap());
    sign_in(&w, &cookie);

    get(&w, auth_page_landing, "", buf_str(&cookie), &a);
    str body = buf_str(&a.body);
    CHECK(a.status == 200 && has(body, STR("<title>Ada Lovelace — Voight-Kampff</title>")));
    CHECK(has(body, STR("ada@romaine.life · u-ada")) && has(body, STR("EXP·ADA-UAD")));
    CHECK(has(body, STR("14·03·2025")));
    CHECK(has(body, STR("Blade Runner")) && has(body, STR("href=\"/admin\">Tyrell Console")));
    CHECK(has(body, STR("1 linked")) && has(body, STR("enrolled 2025-03-14 · provider · microsoft")));
    CHECK(!has(body, STR("· google")));
    CHECK(has(body, STR("1 active")) && has(body, STR("UTC  ·  this session")));
    CHECK(has(body, STR("2 of 7 subdomains")) && has(body, STR("<span>1 prefs</span>")));
    CHECK(has(body, STR("<span class=\"k\">\"role\"</span><span class=\"p\">:</span> "
                        "<span class=\"s\">\"admin\"</span>")));
    CHECK(has(body, STR("data-claims=\"{\n  &quot;iss&quot;: &quot;https://auth.romaine.life&quot;,")));
    CHECK(has(body, STR("&quot;glimmung&quot;: {}")) && !has(body, STR("{{")));
    CHECK(has(body, STR("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.")));

    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_admin_console_lists_people_and_live_devices_and_a_grant_asked_for) {
    struct world w;
    world_open(&w, "admin", false);
    struct auth_rec_device laptop = {.user = STR("u-ada"), .name = STR("laptop"), .created_ms = 1741952538000};
    struct auth_rec_device gone = {.user = STR("u-ada"), .name = STR("old"), .revoked_ms = 1741952538000};
    struct auth_rec_device orphan = {.user = STR("u-nobody"), .name = STR("orphan")};
    put(&w, auth_record_device, "d-1", &laptop);
    put(&w, auth_record_device, "d-2", &gone);
    put(&w, auth_record_device, "d-3", &orphan);
    struct auth_server_answer a = {};
    buf_init(&a.body, alloc_heap());
    struct buf cookie, back;
    buf_init(&cookie, alloc_heap());
    buf_init(&back, alloc_heap());
    buf_put(&back, STR("/pc-sign-in?callbackURL="));
    auth_query_escape(&back, STR("/admin?ok=x"));

    get(&w, auth_page_admin, "ok=x", STR(""), &a);
    CHECK(sent_to(&a, buf_str(&back)));

    sign_in(&w, &cookie);
    get(&w, auth_page_admin, "ok=enrolled%20bob%40x", buf_str(&cookie), &a);
    str body = buf_str(&a.body);
    CHECK(a.status == 200 && has(body, STR("<title>Tyrell Console — Subjects</title>")) && !has(body, STR("{{")));
    CHECK(has(body, STR("<div class=\"admin-flash\">enrolled bob@x</div>")));
    CHECK(has(body, STR("1 on file")) && has(body, STR("action=\"/admin/users/u-ada\"")));
    CHECK(has(body, STR("<option value=\"admin\" selected>blade runner</option>")));
    CHECK(has(body, STR("1 registered")) && has(body, STR("action=\"/admin/devices/d-1/revoke\"")));
    CHECK(has(body, STR("laptop · ada@romaine.life")) && has(body, STR("<span>never</span>")));
    CHECK(!has(body, STR("orphan")) && !has(body, STR("Test-slot model")));
    CHECK(has(body, STR("id=\"mint-bot-token\"")) && has(body, STR("getElementById(\"test-slot-model-card\")")));

    get(&w, auth_page_admin,
        "intent=test-slot-model&session_id=s1&session_scope=tank-operator-slot-2&mode=chat&model=opus&effort=high"
        "&low_model=haiku&low_effort=low&ttl_seconds=600",
        buf_str(&cookie), &a);
    body = buf_str(&a.body);
    CHECK(a.status == 200 && has(body, STR("10m grant")));
    CHECK(has(body, STR("data-session-scope=\"tank-operator-slot-2\"")));
    CHECK(has(body, STR("<code>haiku</code> / <code>low</code>")));
    get(&w, auth_page_admin, "intent=test-slot-model&session_id=s1&session_scope=default", buf_str(&cookie), &a);
    CHECK(a.status == 200 && has(buf_str(&a.body), STR("tank-operator-slot-N test slot")));

    buf_drop(&back);
    buf_drop(&cookie);
    auth_server_answer_drop(&a);
    world_close(&w);
}
