// Signing in with Microsoft or Google (src/signin.c, ORD-1174 piece 5), in-process: the providers
// are signers of the test's own, published at the providers' keys URLs by a fake fetch, and their
// token endpoints a fake post that answers what the test set. The browser's side is what Better
// Auth's was: the authorize URL's query, the callback's redirect, /api/auth/error?error=<code>.
#include <test_harness.h>
#include <serve.h>
#include <string.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static const str issuer = STR("https://auth.romaine.life");
static const str ms_keys = STR("https://login.microsoftonline.com/common/discovery/v2.0/keys");
static const str google_keys = STR("https://www.googleapis.com/oauth2/v3/certs");
// The consumers tenant: personal Microsoft accounts'.
static const str consumers = STR("9188040d-6c67-4c5b-b112-36a304b66dad");
static const str ms_client = STR("ms-client-id");
static const str google_client = STR("google-client-id.apps.googleusercontent.com");
static const str state_cookie = STR("__Secure-better-auth.state");

static int64_t test_now;

static int64_t test_clock(void *ctx) {
    (void)ctx;
    return test_now;
}

struct world {
    struct buf dir;
    struct auth_store *store;
    struct auth_signer *auth;      // auth's own: the sessions' tokens
    struct auth_signer *microsoft; // the consumers tenant's issuer
    struct auth_signer *google;
    struct auth_trust *providers;
    struct auth_sessions *sessions;
    struct auth_signin *signin;
    struct buf trusted;
    // The token endpoint: what it was sent, and what it answers.
    uint32_t posts;
    struct buf posted_url;
    struct buf posted_form;
    uint16_t status;
    struct buf answer;
    // The log, every line's message and fields.
    struct buf log;
};

STATUS static enum status fetch(void *ctx, str url, struct buf *out, struct error *err) {
    struct world *w = ctx;
    if (str_eq(url, ms_keys)) {
        auth_signer_jwks(w->microsoft, out);
    } else if (str_eq(url, google_keys)) {
        auth_signer_jwks(w->google, out);
    } else {
        error_set(err, "no keys at %.*s", (int)url.len, url.ptr);
        return status_failed;
    }
    return status_ok;
}

STATUS static enum status post(void *ctx, str url, str form, uint16_t *status, struct buf *body, struct error *err) {
    (void)err;
    struct world *w = ctx;
    w->posts++;
    buf_clear(&w->posted_url);
    buf_put(&w->posted_url, url);
    buf_clear(&w->posted_form);
    buf_put(&w->posted_form, form);
    *status = w->status;
    buf_put(body, buf_str(&w->answer));
    return status_ok;
}

static void record_log(void *ctx, enum logline_level level, str msg, const struct logline_field *fields,
                       size_t count) {
    (void)level;
    struct world *w = ctx;
    buf_put(&w->log, msg);
    for (size_t i = 0; i < count; i++) {
        buf_put_byte(&w->log, ' ');
        buf_put(&w->log, fields[i].key);
        buf_put_byte(&w->log, '=');
        buf_put(&w->log, fields[i].value);
    }
    buf_put_byte(&w->log, '\n');
}

static void world_open(struct world *w, const char *name) {
    *w = (struct world){.status = 200};
    test_now = 1797000000;
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-signin-%s-%u", name, (unsigned)platform_process_id());
    buf_init(&w->dir, alloc_heap());
    platform_path_join(&w->dir, buf_str(&temp), buf_str(&leaf));
    buf_drop(&leaf);
    buf_drop(&temp);
    buf_init(&w->posted_url, alloc_heap());
    buf_init(&w->posted_form, alloc_heap());
    buf_init(&w->answer, alloc_heap());
    buf_init(&w->log, alloc_heap());
    struct buf ms_iss;
    buf_init(&ms_iss, alloc_heap());
    buf_format(&ms_iss, "https://login.microsoftonline.com/%.*s/v2.0", (int)consumers.len, consumers.ptr);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    if (auth_store_open(alloc_heap(), buf_str(&w->dir), &w->store, &err) != status_ok ||
        auth_signer_generate(issuer, 2048, &w->auth, &err) != status_ok ||
        auth_signer_generate(buf_str(&ms_iss), 2048, &w->microsoft, &err) != status_ok ||
        auth_signer_generate(STR("https://accounts.google.com"), 2048, &w->google, &err) != status_ok) {
        (void)fprintf(stderr, "no world: %s\n", err.text);
    }
    buf_drop(&ms_iss);
    auth_signer_set_clock(w->auth, test_clock, nullptr);
    auth_signer_set_clock(w->microsoft, test_clock, nullptr);
    auth_signer_set_clock(w->google, test_clock, nullptr);
    // As the server trusts them.
    w->providers = auth_trust_new(fetch, w);
    auth_trust_set_clock(w->providers, test_clock, nullptr);
    auth_trust_tenant_issuer(w->providers, STR("https://login.microsoftonline.com/{tid}/v2.0"), ms_client, ms_keys);
    auth_trust_issuer(w->providers, STR("https://accounts.google.com"), google_client, google_keys);
    auth_trust_issuer(w->providers, STR("accounts.google.com"), google_client, google_keys);
    buf_init(&w->trusted, alloc_heap());
    buf_put(&w->trusted, STR("https://homepage.romaine.life"));
    w->sessions = auth_sessions_new(&(struct auth_sessions_options){.store = w->store,
                                                                    .signer = w->auth,
                                                                    .trusted = &w->trusted,
                                                                    .trusted_count = 1,
                                                                    .cookie_domain = STR("romaine.life"),
                                                                    .log = record_log,
                                                                    .log_ctx = w});
    auth_sessions_set_clock(w->sessions, test_clock, nullptr);
    const struct auth_signin_provider providers[] = {
        {.name = STR("microsoft"),
         .client_id = ms_client,
         .client_secret = STR("ms secret&=1"),
         .authorize_url = STR("https://login.microsoftonline.com/common/oauth2/v2.0/authorize"),
         .token_url = STR("https://login.microsoftonline.com/common/oauth2/v2.0/token"),
         .scope = STR("openid profile email User.Read offline_access"),
         .prompt = STR("select_account"),
         .microsoft = true},
        {.name = STR("google"),
         .client_id = google_client,
         .client_secret = STR("google-secret"),
         .authorize_url = STR("https://accounts.google.com/o/oauth2/v2/auth"),
         .token_url = STR("https://oauth2.googleapis.com/token"),
         .scope = STR("email profile openid"),
         .extra = STR("include_granted_scopes=true")},
    };
    w->signin = auth_signin_new(&(struct auth_signin_options){.store = w->store,
                                                              .sessions = w->sessions,
                                                              .trust = w->providers,
                                                              .public_url = issuer,
                                                              .providers = providers,
                                                              .provider_count = 2,
                                                              .post = post,
                                                              .post_ctx = w,
                                                              .log = record_log,
                                                              .log_ctx = w});
    auth_signin_set_clock(w->signin, test_clock, nullptr);
}

static void world_close(struct world *w) {
    auth_signin_free(w->signin);
    auth_sessions_free(w->sessions);
    auth_trust_free(w->providers);
    auth_signer_free(w->google);
    auth_signer_free(w->microsoft);
    auth_signer_free(w->auth);
    auth_store_close(w->store);
    struct error err;
    (void)platform_dir_remove_all(buf_str(&w->dir), &err);
    buf_drop(&w->dir);
    buf_drop(&w->trusted);
    buf_drop(&w->posted_url);
    buf_drop(&w->posted_form);
    buf_drop(&w->answer);
    buf_drop(&w->log);
}

static bool has(str s, const char *part) {
    return str_find(s, str_from(part)) < s.len;
}

static bool holds(str s, str part) {
    return str_find(s, part) < s.len;
}

// The value of an answer's nth header called name, false when it has fewer.
static bool field(const struct auth_server_answer *a, const char *name, size_t nth, str *value) {
    str rest = buf_str(&a->fields);
    str want = str_from(name);
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = nl < rest.len ? str_slice(rest, nl + 1, rest.len) : (str){};
        size_t colon = str_find(line, STR(": "));
        if (str_eq(str_slice(line, 0, colon), want)) {
            if (nth == 0) {
                *value = str_slice(line, colon + 2, line.len);
                return true;
            }
            nth--;
        }
    }
    return false;
}

static void answer_init(struct auth_server_answer *a) {
    *a = (struct auth_server_answer){.status = 200, .content_type = STR("application/json")};
    buf_init(&a->body, alloc_heap());
}

static void answer_clear(struct auth_server_answer *a) {
    a->status = 200;
    a->content_type = STR("application/json");
    buf_clear(&a->body);
    buf_clear(&a->fields);
}

// A flow as the browser has it once sent to the provider.
struct flow {
    struct buf location;  // the authorize URL
    struct buf state;     // its state
    struct buf nonce;     // its nonce
    struct buf challenge; // its code_challenge
    struct buf verifier;  // the state cookie's value
};

static void flow_drop(struct flow *f) {
    buf_drop(&f->location);
    buf_drop(&f->state);
    buf_drop(&f->nonce);
    buf_drop(&f->challenge);
    buf_drop(&f->verifier);
}

// The authorize URL's query parameter name, into out (cleared); false when it has none.
static bool param(const struct flow *f, const char *name, struct buf *out) {
    str loc = buf_str(&f->location);
    size_t q = str_find(loc, STR("?"));
    buf_clear(out);
    return q < loc.len && serve_query_get(str_slice(loc, q + 1, loc.len), str_from(name), out);
}

// Starts a sign-in at provider by method with query, its answer into a; the flow into f when it
// was sent to the provider.
static void begin(struct world *w, const char *provider, const char *method, const char *query,
                  struct auth_server_answer *a, struct flow *f) {
    answer_clear(a);
    struct buf path;
    buf_init(&path, alloc_heap());
    buf_format(&path, "/sign-in/%s", provider);
    auth_signin_answer(w->signin, auth_signin_start, str_from(provider),
                       &(struct auth_server_request){
                           .method = str_from(method), .path = buf_str(&path), .query = str_from(query)},
                       a);
    buf_drop(&path);
    buf_init(&f->location, alloc_heap());
    buf_init(&f->state, alloc_heap());
    buf_init(&f->nonce, alloc_heap());
    buf_init(&f->challenge, alloc_heap());
    buf_init(&f->verifier, alloc_heap());
    str v = {};
    if (a->status != 302 || !field(a, "Location", 0, &v)) {
        return;
    }
    buf_put(&f->location, v);
    (void)param(f, "state", &f->state);
    (void)param(f, "nonce", &f->nonce);
    (void)param(f, "code_challenge", &f->challenge);
    if (field(a, "Set-Cookie", 0, &v)) {
        size_t eq = str_find(v, STR("="));
        size_t semi = str_find(v, STR(";"));
        buf_put(&f->verifier, str_slice(v, eq + 1, semi - eq - 1));
    }
}

// An id_token from signer for sub, to aud, with nonce and claims (strings, then JSON values).
static void id_token(struct auth_signer *signer, const char *sub, str aud, str nonce, const struct auth_pair *claims,
                     size_t count, const struct auth_pair *json, size_t json_count, struct buf *out) {
    struct auth_pair all[8];
    all[0] = (struct auth_pair){STR("nonce"), nonce};
    for (size_t i = 0; i < count; i++) {
        all[i + 1] = claims[i];
    }
    int64_t exp = 0;
    struct error err;
    buf_init(out, alloc_heap());
    CHECK(auth_signer_sign_json(signer, str_from(sub), aud, 3600, all, count + 1, json, json_count, out, &exp, &err) ==
          status_ok);
}

// The token endpoint's answer: 200 with id_token and scope.
static void answer_with(struct world *w, str token) {
    buf_clear(&w->answer);
    buf_put(&w->answer, STR("{\"access_token\":\"at\",\"refresh_token\":\"rt\",\"scope\":\"openid email profile\","
                            "\"token_type\":\"Bearer\",\"id_token\":\""));
    buf_put(&w->answer, token);
    buf_put(&w->answer, STR("\"}"));
    w->status = 200;
}

// The provider's callback at provider with query, the browser presenting cookie, into a.
static void callback(struct world *w, const char *provider, str query, str cookie, struct auth_server_answer *a) {
    answer_clear(a);
    auth_signin_answer(w->signin, auth_signin_callback, str_from(provider),
                       &(struct auth_server_request){.method = STR("GET"), .query = query, .cookie = cookie}, a);
}

// The callback for f with code, from the browser that started it.
static void finish(struct world *w, const char *provider, const struct flow *f, struct auth_server_answer *a) {
    struct buf query, cookie;
    buf_init(&query, alloc_heap());
    buf_init(&cookie, alloc_heap());
    buf_put(&query, STR("code=the-code&state="));
    auth_query_escape(&query, buf_str(&f->state));
    buf_put(&cookie, STR("theme=dark; "));
    buf_put(&cookie, state_cookie);
    buf_put_byte(&cookie, '=');
    buf_put(&cookie, buf_str(&f->verifier));
    callback(w, provider, buf_str(&query), buf_str(&cookie), a);
    buf_drop(&cookie);
    buf_drop(&query);
}

// Where a refused callback sends the browser.
static bool refused(const struct auth_server_answer *a, const char *code) {
    str location = {};
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "https://auth.romaine.life/api/auth/error?error=%s", code);
    bool is = a->status == 302 && field(a, "Location", 0, &location) && str_eq(location, buf_str(&want));
    buf_drop(&want);
    return is;
}

static bool count_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    (void)msg;
    (*(uint32_t *)ctx)++;
    return true;
}

static uint32_t count(struct world *w, enum auth_record r) {
    uint32_t n = 0;
    struct error err;
    (void)auth_store_each(w->store, r, STR(""), count_each, &n, &err);
    return n;
}

// msg at key, over what is there (read into old, a message of r's type).
static void put(struct world *w, enum auth_record r, const char *key, const void *msg, void *old) {
    uint64_t version = 0;
    bool found = false;
    struct error err;
    (void)auth_store_get(w->store, r, str_from(key), old, &version, &found, &err);
    lang_clear(alloc_heap(), auth_record_desc(r), old);
    struct auth_store_put p = {.record = r, .key = str_from(key), .version = version, .msg = msg};
    enum house_result result;
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)auth_store_change(w->store, &p, 1, &result, &why, &err);
    buf_drop(&why);
}

static void put_user(struct world *w, const char *id, const char *email, bool verified) {
    struct auth_rec_user u = {.email = str_from(email),
                              .name = STR("Ada"),
                              .email_verified = verified,
                              .role = STR("user"),
                              .apps = STR("{\"fzt\":{}}"),
                              .created_ms = 1700000000123,
                              .updated_ms = 1700000000456};
    struct auth_rec_user old = {};
    put(w, auth_record_user, id, &u, &old);
}

static void put_account(struct world *w, const char *id, const char *user, const char *provider, const char *sub) {
    struct auth_rec_account a = {.user = str_from(user), .provider = str_from(provider), .account = str_from(sub)};
    struct auth_rec_account old = {};
    put(w, auth_record_account, id, &a, &old);
}

struct account_find {
    str provider;
    str sub;
    struct buf user;
    struct buf scope;
    uint32_t found;
};

static bool account_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct account_find *f = ctx;
    const struct auth_rec_account *a = msg;
    if (str_eq(a->provider, f->provider) && str_eq(a->account, f->sub)) {
        buf_clear(&f->user);
        buf_put(&f->user, a->user);
        buf_clear(&f->scope);
        buf_put(&f->scope, a->scope);
        f->found++;
    }
    return true;
}

// The user an account of (provider, sub) belongs to, into user; how many such accounts there are.
static uint32_t account_user(struct world *w, const char *provider, const char *sub, struct buf *user,
                             struct buf *scope) {
    struct account_find f = {.provider = str_from(provider), .sub = str_from(sub)};
    buf_init(&f.user, alloc_heap());
    buf_init(&f.scope, alloc_heap());
    struct error err;
    (void)auth_store_each(w->store, auth_record_account, STR(""), account_each, &f, &err);
    buf_init(user, alloc_heap());
    buf_put(user, buf_str(&f.user));
    if (scope != nullptr) {
        buf_init(scope, alloc_heap());
        buf_put(scope, buf_str(&f.scope));
    }
    buf_drop(&f.scope);
    buf_drop(&f.user);
    return f.found;
}

// The user at id, into u (to clear); false when there's none.
static bool user_at(struct world *w, str id, struct auth_rec_user *u) {
    uint64_t version = 0;
    bool found = false;
    struct error err;
    *u = (struct auth_rec_user){};
    (void)auth_store_get(w->store, auth_record_user, id, u, &version, &found, &err);
    return found;
}

// Signs in at provider as sub with the claims given, ending at a.
static void sign_in(struct world *w, const char *provider, const char *sub, const struct auth_pair *claims,
                    size_t count, const struct auth_pair *json, size_t json_count, struct auth_server_answer *a) {
    struct flow f;
    begin(w, provider, "GET", "", a, &f);
    CHECK_EQ(a->status, 302);
    bool ms = str_eq(str_from(provider), STR("microsoft"));
    struct buf token;
    id_token(ms ? w->microsoft : w->google, sub, ms ? ms_client : google_client, buf_str(&f.nonce), claims, count,
             json, json_count, &token);
    answer_with(w, buf_str(&token));
    finish(w, provider, &f, a);
    buf_drop(&token);
    flow_drop(&f);
}

TEST(a_new_person_signs_in_with_microsoft_and_waits_for_approval) {
    struct world w;
    world_open(&w, "new");
    struct auth_server_answer a;
    answer_init(&a);
    struct flow f;
    begin(&w, "microsoft", "GET", "callbackURL=https%3A%2F%2Fhomepage.romaine.life%2Fapps%3Fx%3D1", &a, &f);
    CHECK_EQ(a.status, 302);

    // Sent to Microsoft with Better Auth's parameters, the PKCE challenge of the cookie's verifier,
    // and a nonce.
    CHECK(str_starts_with(buf_str(&f.location), STR("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?")));
    struct buf v;
    buf_init(&v, alloc_heap());
    CHECK(param(&f, "response_type", &v) && str_eq(buf_str(&v), STR("code")));
    CHECK(param(&f, "client_id", &v) && str_eq(buf_str(&v), ms_client));
    CHECK(param(&f, "scope", &v) && str_eq(buf_str(&v), STR("openid profile email User.Read offline_access")));
    CHECK(param(&f, "redirect_uri", &v) &&
          str_eq(buf_str(&v), STR("https://auth.romaine.life/api/auth/callback/microsoft")));
    CHECK(param(&f, "prompt", &v) && str_eq(buf_str(&v), STR("select_account")));
    CHECK(param(&f, "code_challenge_method", &v) && str_eq(buf_str(&v), STR("S256")));
    CHECK(!param(&f, "include_granted_scopes", &v));
    CHECK_EQ(f.state.len, 43U);
    CHECK_EQ(f.nonce.len, 43U);
    CHECK_EQ(f.verifier.len, 43U);
    struct buf challenge;
    buf_init(&challenge, alloc_heap());
    struct error err;
    CHECK(auth_hash_key(buf_str(&f.verifier), &challenge, &err) == status_ok);
    CHECK(str_eq(buf_str(&challenge), buf_str(&f.challenge)));
    buf_drop(&challenge);
    str cookie = {};
    CHECK(field(&a, "Set-Cookie", 0, &cookie));
    CHECK(str_ends_with(cookie, STR("; Max-Age=300; Path=/; HttpOnly; Secure; SameSite=Lax")));
    CHECK(str_starts_with(cookie, STR("__Secure-better-auth.state=")));
    CHECK_EQ(count(&w, auth_record_sign_in), 1U);

    // Microsoft says the email is the person's verified primary one.
    const struct auth_pair claims[] = {{STR("email"), STR("New.Person@Outlook.com")},
                                       {STR("name"), STR("New Person")},
                                       {STR("tid"), consumers}};
    const struct auth_pair json[] = {{STR("verified_primary_email"), STR("[\"New.Person@Outlook.com\"]")}};
    struct buf token;
    id_token(w.microsoft, "ms-sub-1", ms_client, buf_str(&f.nonce), claims, 3, json, 1, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK_EQ(a.status, 302);
    str location = {};
    CHECK(field(&a, "Location", 0, &location) && str_eq(location, STR("https://homepage.romaine.life/apps?x=1")));

    // The code was redeemed with the verifier, at the token URL, and nowhere else.
    CHECK_EQ(w.posts, 1U);
    CHECK(str_eq(buf_str(&w.posted_url), STR("https://login.microsoftonline.com/common/oauth2/v2.0/token")));
    str form = buf_str(&w.posted_form);
    CHECK(has(form, "grant_type=authorization_code"));
    CHECK(has(form, "code=the-code"));
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_put(&want, STR("code_verifier="));
    buf_put(&want, buf_str(&f.verifier));
    CHECK(holds(form, buf_str(&want)));
    buf_drop(&want);
    CHECK(has(form, "redirect_uri=https%3A%2F%2Fauth.romaine.life%2Fapi%2Fauth%2Fcallback%2Fmicrosoft"));
    CHECK(has(form, "client_id=ms-client-id"));
    CHECK(has(form, "client_secret=ms+secret%26%3D1"));

    // The state cookie is cleared and a session's set.
    CHECK(field(&a, "Set-Cookie", 0, &cookie) && str_starts_with(cookie, STR("__Secure-better-auth.state=; Max-Age=0")));
    CHECK(field(&a, "Set-Cookie", 1, &cookie) && str_starts_with(cookie, STR("__Secure-better-auth.session_token=")));
    CHECK_EQ(count(&w, auth_record_session), 1U);
    CHECK_EQ(count(&w, auth_record_sign_in), 0U);

    // A pending user, with the account the provider's sub names.
    struct buf user, scope;
    CHECK_EQ(account_user(&w, "microsoft", "ms-sub-1", &user, &scope), 1U);
    CHECK_EQ(user.len, 32U);
    CHECK(str_eq(buf_str(&scope), STR("openid,email,profile")));
    struct auth_rec_user u;
    CHECK(user_at(&w, buf_str(&user), &u));
    CHECK(str_eq(u.email, STR("new.person@outlook.com")));
    CHECK(str_eq(u.name, STR("New Person")));
    CHECK(u.email_verified);
    CHECK(str_eq(u.role, STR("pending")));
    CHECK(str_eq(u.apps, STR("{}")));
    CHECK(str_eq(u.image, STR("")));
    CHECK_EQ(u.created_ms, 1797000000000);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    CHECK(has(buf_str(&w.log), "user created provider=microsoft user="));

    // Nothing secret reached the log.
    str log = buf_str(&w.log);
    CHECK(!holds(log, buf_str(&f.state)));
    CHECK(!holds(log, buf_str(&f.verifier)));
    CHECK(!has(log, "the-code"));
    CHECK(!has(log, "secret"));
    buf_drop(&scope);
    buf_drop(&user);
    buf_drop(&token);
    buf_drop(&v);
    flow_drop(&f);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_flow_is_used_once_by_the_browser_that_started_it_within_ten_minutes) {
    struct world w;
    world_open(&w, "once");
    struct auth_server_answer a;
    answer_init(&a);
    const struct auth_pair claims[] = {{STR("email"), STR("ada@example.com")}};
    const struct auth_pair json[] = {{STR("email_verified"), STR("true")}};

    // No state, or one that was never given.
    callback(&w, "google", STR("code=c"), STR(""), &a);
    CHECK(refused(&a, "state_not_found"));
    callback(&w, "google", STR("code=c&state=made-up"), STR("__Secure-better-auth.state=x"), &a);
    CHECK(refused(&a, "state_mismatch"));

    // Another browser's (no cookie, or another verifier), and then not even its own: it was spent.
    struct flow f;
    begin(&w, "google", "GET", "", &a, &f);
    struct buf query;
    buf_init(&query, alloc_heap());
    buf_put(&query, STR("code=c&state="));
    buf_put(&query, buf_str(&f.state));
    callback(&w, "google", buf_str(&query), STR(""), &a);
    CHECK(refused(&a, "state_mismatch"));
    finish(&w, "google", &f, &a);
    CHECK(refused(&a, "state_mismatch"));
    flow_drop(&f);
    begin(&w, "google", "GET", "", &a, &f);
    buf_clear(&query);
    buf_put(&query, STR("code=c&state="));
    buf_put(&query, buf_str(&f.state));
    callback(&w, "google", buf_str(&query), STR("__Secure-better-auth.state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
             &a);
    CHECK(refused(&a, "state_mismatch"));
    flow_drop(&f);

    // Another provider's callback.
    begin(&w, "google", "GET", "", &a, &f);
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "state_mismatch"));
    flow_drop(&f);

    // Ten minutes on.
    begin(&w, "google", "GET", "", &a, &f);
    test_now += 600;
    finish(&w, "google", &f, &a);
    CHECK(refused(&a, "state_mismatch"));
    flow_drop(&f);

    // The provider's own refusal, and no code.
    begin(&w, "google", "GET", "", &a, &f);
    buf_clear(&query);
    buf_put(&query, STR("error=access_denied&error_description=the+user+said+no&state="));
    buf_put(&query, buf_str(&f.state));
    struct buf cookie;
    buf_init(&cookie, alloc_heap());
    buf_put(&cookie, state_cookie);
    buf_put_byte(&cookie, '=');
    buf_put(&cookie, buf_str(&f.verifier));
    callback(&w, "google", buf_str(&query), buf_str(&cookie), &a);
    CHECK(refused(&a, "access_denied"));
    flow_drop(&f);
    begin(&w, "google", "GET", "", &a, &f);
    buf_clear(&query);
    buf_put(&query, STR("state="));
    buf_put(&query, buf_str(&f.state));
    buf_clear(&cookie);
    buf_put(&cookie, state_cookie);
    buf_put_byte(&cookie, '=');
    buf_put(&cookie, buf_str(&f.verifier));
    callback(&w, "google", buf_str(&query), buf_str(&cookie), &a);
    CHECK(refused(&a, "no_code"));
    flow_drop(&f);
    CHECK_EQ(w.posts, 0U);

    // The one that works, once.
    begin(&w, "google", "GET", "", &a, &f);
    test_now += 599;
    struct buf token;
    id_token(w.google, "g-1", google_client, buf_str(&f.nonce), claims, 1, json, 1, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "google", &f, &a);
    str location = {};
    CHECK(a.status == 302 && field(&a, "Location", 0, &location) && str_eq(location, STR("/")));
    CHECK_EQ(count(&w, auth_record_session), 1U);
    finish(&w, "google", &f, &a);
    CHECK(refused(&a, "state_mismatch"));
    CHECK_EQ(w.posts, 1U);
    CHECK_EQ(count(&w, auth_record_session), 1U);
    CHECK_EQ(count(&w, auth_record_sign_in), 0U);
    // Each refusal cleared the browser's state cookie.
    str cleared = {};
    CHECK(field(&a, "Set-Cookie", 0, &cleared) && str_starts_with(cleared, STR("__Secure-better-auth.state=; Max-Age=0")));
    buf_drop(&token);
    buf_drop(&cookie);
    buf_drop(&query);
    flow_drop(&f);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(only_an_id_token_the_provider_signed_for_this_sign_in_is_taken) {
    struct world w;
    world_open(&w, "token");
    struct auth_server_answer a;
    answer_init(&a);
    const struct auth_pair claims[] = {{STR("email"), STR("ada@example.com")}, {STR("tid"), consumers}};
    struct flow f;
    struct buf token;

    // Another sign-in's nonce.
    begin(&w, "microsoft", "GET", "", &a, &f);
    id_token(w.microsoft, "ms-1", ms_client, STR("another-nonce"), claims, 2, nullptr, 0, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    CHECK(has(buf_str(&w.log), "nonce"));
    buf_drop(&token);
    flow_drop(&f);

    // Another client's (Google's client id at Microsoft).
    begin(&w, "microsoft", "GET", "", &a, &f);
    id_token(w.microsoft, "ms-1", google_client, buf_str(&f.nonce), claims, 2, nullptr, 0, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    buf_drop(&token);
    flow_drop(&f);

    // Google's token at Microsoft's callback.
    begin(&w, "microsoft", "GET", "", &a, &f);
    id_token(w.google, "g-1", google_client, buf_str(&f.nonce), claims, 1, nullptr, 0, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    buf_drop(&token);
    flow_drop(&f);

    // A tid that isn't its issuer's tenant.
    begin(&w, "microsoft", "GET", "", &a, &f);
    const struct auth_pair other_tenant[] = {{STR("email"), STR("ada@example.com")},
                                             {STR("tid"), STR("72f988bf-86f1-41af-91ab-2d7cd011db47")}};
    id_token(w.microsoft, "ms-1", ms_client, buf_str(&f.nonce), other_tenant, 2, nullptr, 0, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    buf_drop(&token);
    flow_drop(&f);

    // An issuer no provider is (auth's own key).
    begin(&w, "microsoft", "GET", "", &a, &f);
    id_token(w.auth, "ms-1", ms_client, buf_str(&f.nonce), claims, 2, nullptr, 0, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    buf_drop(&token);
    flow_drop(&f);

    // A token that isn't one, and the token endpoint's refusal.
    begin(&w, "microsoft", "GET", "", &a, &f);
    answer_with(&w, STR("not.a.jwt"));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    flow_drop(&f);
    begin(&w, "microsoft", "GET", "", &a, &f);
    buf_clear(&w.answer);
    buf_put(&w.answer, STR("{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS70008: the code the-code\"}"));
    w.status = 400;
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "invalid_code"));
    CHECK(has(buf_str(&w.log), "the token endpoint answered HTTP 400: invalid_grant"));
    CHECK(!has(buf_str(&w.log), "AADSTS70008"));
    flow_drop(&f);
    begin(&w, "microsoft", "GET", "", &a, &f);
    buf_clear(&w.answer);
    buf_put(&w.answer, STR("{\"access_token\":\"at\"}"));
    w.status = 200;
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "invalid_code"));
    flow_drop(&f);

    CHECK_EQ(count(&w, auth_record_user), 0U);
    CHECK_EQ(count(&w, auth_record_account), 0U);
    CHECK_EQ(count(&w, auth_record_session), 0U);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(an_expired_id_token_is_refused) {
    struct world w;
    world_open(&w, "expired");
    struct auth_server_answer a;
    answer_init(&a);
    const struct auth_pair claims[] = {{STR("email"), STR("ada@example.com")}, {STR("tid"), consumers}};
    struct flow f;
    begin(&w, "microsoft", "GET", "", &a, &f);
    // Signed an hour and a bit before the flow began: exp is past by more than the leeway.
    test_now -= 3600 + 61;
    struct buf token;
    id_token(w.microsoft, "ms-1", ms_client, buf_str(&f.nonce), claims, 2, nullptr, 0, &token);
    test_now += 3600 + 61;
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(refused(&a, "unable_to_get_user_info"));
    CHECK_EQ(count(&w, auth_record_user), 0U);
    buf_drop(&token);
    flow_drop(&f);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(an_email_links_a_new_provider_only_when_both_sides_say_it_is_verified) {
    struct world w;
    world_open(&w, "link");
    struct auth_server_answer a;
    answer_init(&a);
    put_user(&w, "ada", "ada@example.com", true);
    put_user(&w, "bob", "bob@example.com", false);
    put_user(&w, "cat", "cat@example.com", true);

    // Google says Ada's email is verified, in another case: linked to Ada.
    const struct auth_pair ada[] = {{STR("email"), STR("Ada@Example.com")}};
    const struct auth_pair verified[] = {{STR("email_verified"), STR("true")}};
    sign_in(&w, "google", "g-ada", ada, 1, verified, 1, &a);
    CHECK_EQ(a.status, 302);
    struct buf user;
    CHECK_EQ(account_user(&w, "google", "g-ada", &user, nullptr), 1U);
    CHECK(str_eq(buf_str(&user), STR("ada")));
    buf_drop(&user);
    CHECK_EQ(count(&w, auth_record_user), 3U);
    CHECK(has(buf_str(&w.log), "provider account linked provider=google user=ada"));

    // Again, now by the account, whatever the email says: no second account.
    const struct auth_pair moved[] = {{STR("email"), STR("ada@elsewhere.example")}};
    sign_in(&w, "google", "g-ada", moved, 1, nullptr, 0, &a);
    CHECK_EQ(a.status, 302);
    CHECK_EQ(account_user(&w, "google", "g-ada", &user, nullptr), 1U);
    buf_drop(&user);
    CHECK_EQ(count(&w, auth_record_account), 1U);
    CHECK_EQ(count(&w, auth_record_session), 2U);

    // Bob's own email isn't verified: not linked, though Google says it is.
    const struct auth_pair bob[] = {{STR("email"), STR("bob@example.com")}};
    sign_in(&w, "google", "g-bob", bob, 1, verified, 1, &a);
    CHECK(refused(&a, "account_not_linked"));
    // Google doesn't say Cat's is: not linked.
    const struct auth_pair cat[] = {{STR("email"), STR("cat@example.com")}};
    const struct auth_pair unverified[] = {{STR("email_verified"), STR("false")}};
    sign_in(&w, "google", "g-cat", cat, 1, unverified, 1, &a);
    CHECK(refused(&a, "account_not_linked"));
    // Microsoft names it, but not among the verified ones: not linked.
    const struct auth_pair cat_ms[] = {{STR("email"), STR("cat@example.com")}, {STR("tid"), consumers}};
    const struct auth_pair other_verified[] = {{STR("verified_secondary_email"), STR("[\"cat@other.example\"]")}};
    sign_in(&w, "microsoft", "ms-cat", cat_ms, 2, other_verified, 1, &a);
    CHECK(refused(&a, "account_not_linked"));
    CHECK_EQ(count(&w, auth_record_account), 1U);
    CHECK_EQ(count(&w, auth_record_user), 3U);
    CHECK_EQ(count(&w, auth_record_session), 2U);

    // Microsoft's verified secondary email is Cat's: linked.
    const struct auth_pair cat_verified[] = {{STR("verified_secondary_email"), STR("[\"cat@example.com\"]")}};
    sign_in(&w, "microsoft", "ms-cat", cat_ms, 2, cat_verified, 1, &a);
    CHECK_EQ(a.status, 302);
    CHECK_EQ(account_user(&w, "microsoft", "ms-cat", &user, nullptr), 1U);
    CHECK(str_eq(buf_str(&user), STR("cat")));
    buf_drop(&user);

    // A user with an account already, whose email the provider now says is verified, is marked so.
    put_account(&w, "acct-bob", "bob", "microsoft", "ms-bob");
    const struct auth_pair bob_ms[] = {{STR("email"), STR("bob@example.com")}, {STR("tid"), consumers}};
    sign_in(&w, "microsoft", "ms-bob", bob_ms, 2, verified, 1, &a);
    CHECK_EQ(a.status, 302);
    struct auth_rec_user u;
    CHECK(user_at(&w, STR("bob"), &u));
    CHECK(u.email_verified);
    CHECK(str_eq(u.role, STR("user")));
    CHECK(str_eq(u.apps, STR("{\"fzt\":{}}")));
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);

    // An account whose user is gone signs no one in.
    put_account(&w, "acct-gone", "gone", "google", "g-gone");
    sign_in(&w, "google", "g-gone", ada, 1, verified, 1, &a);
    CHECK(refused(&a, "internal_server_error"));
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(no_user_is_made_without_an_email_or_with_a_service_ones) {
    struct world w;
    world_open(&w, "email");
    struct auth_server_answer a;
    answer_init(&a);
    const struct auth_pair verified[] = {{STR("email_verified"), STR("true")}};
    const struct auth_pair none[] = {{STR("name"), STR("No Email")}};
    sign_in(&w, "google", "g-1", none, 1, verified, 1, &a);
    CHECK(refused(&a, "email_not_found"));
    const struct auth_pair service[] = {{STR("email"), STR("runner@service.tank.romaine.life")}};
    sign_in(&w, "google", "g-2", service, 1, verified, 1, &a);
    CHECK(refused(&a, "unable_to_create_user"));
    CHECK(has(buf_str(&w.log), "reserved service domain"));
    CHECK_EQ(count(&w, auth_record_user), 0U);
    CHECK_EQ(count(&w, auth_record_account), 0U);
    CHECK_EQ(count(&w, auth_record_session), 0U);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(a_sign_in_lands_only_on_a_page_auth_trusts) {
    struct world w;
    world_open(&w, "land");
    struct auth_server_answer a;
    answer_init(&a);
    struct flow f;
    const char *untrusted[] = {"callbackURL=https%3A%2F%2Fevil.example%2F", "callbackURL=%2F%2Fevil.example",
                               "callbackURL=%2F%5Cevil.example", "callbackURL=https%3A%2F%2Fhomepage.romaine.life.evil.example%2F",
                               "callbackURL=javascript%3Aalert(1)"};
    for (size_t i = 0; i < sizeof untrusted / sizeof untrusted[0]; i++) {
        begin(&w, "google", "GET", untrusted[i], &a, &f);
        CHECK_EQ(a.status, 403);
        CHECK(!field(&a, "Set-Cookie", 0, &(str){}));
        flow_drop(&f);
    }
    CHECK_EQ(count(&w, auth_record_sign_in), 0U);

    // A path here, kept as given.
    begin(&w, "google", "GET", "callbackURL=%2Fadmin%3Ftab%3Dusers", &a, &f);
    CHECK_EQ(a.status, 302);
    struct buf v;
    buf_init(&v, alloc_heap());
    // Google's: our client at auth.romaine.life's registered callback (the one the shared Google
    // client lists, which auth-next takes over at cutover), no prompt unless asked, and
    // include_granted_scopes.
    CHECK(str_starts_with(buf_str(&f.location), STR("https://accounts.google.com/o/oauth2/v2/auth?")));
    CHECK(!param(&f, "prompt", &v));
    CHECK(param(&f, "include_granted_scopes", &v) && str_eq(buf_str(&v), STR("true")));
    CHECK(param(&f, "scope", &v) && str_eq(buf_str(&v), STR("email profile openid")));
    CHECK(param(&f, "response_type", &v) && str_eq(buf_str(&v), STR("code")));
    CHECK(param(&f, "client_id", &v) && str_eq(buf_str(&v), google_client));
    CHECK(param(&f, "redirect_uri", &v) &&
          str_eq(buf_str(&v), STR("https://auth.romaine.life/api/auth/callback/google")));
    CHECK(param(&f, "code_challenge_method", &v) && str_eq(buf_str(&v), STR("S256")));
    CHECK(param(&f, "nonce", &v) && v.len > 0);
    struct buf token;
    const struct auth_pair claims[] = {{STR("email"), STR("ada@example.com")}};
    const struct auth_pair verified[] = {{STR("email_verified"), STR("true")}};
    id_token(w.google, "g-1", google_client, buf_str(&f.nonce), claims, 1, verified, 1, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "google", &f, &a);
    str location = {};
    CHECK(field(&a, "Location", 0, &location) && str_eq(location, STR("/admin?tab=users")));
    buf_drop(&token);
    flow_drop(&f);

    // A POST (the sign-in page's buttons) lands on /, whatever the query says; a prompt is passed on.
    begin(&w, "microsoft", "POST", "callbackURL=https%3A%2F%2Fevil.example%2F&prompt=consent", &a, &f);
    CHECK_EQ(a.status, 302);
    CHECK(param(&f, "prompt", &v) && str_eq(buf_str(&v), STR("consent")));
    const struct auth_pair ms[] = {{STR("email"), STR("max@example.com")}, {STR("tid"), consumers}};
    id_token(w.microsoft, "ms-1", ms_client, buf_str(&f.nonce), ms, 2, nullptr, 0, &token);
    answer_with(&w, buf_str(&token));
    finish(&w, "microsoft", &f, &a);
    CHECK(field(&a, "Location", 0, &location) && str_eq(location, STR("/")));
    buf_drop(&token);
    flow_drop(&f);

    // A provider that isn't set up.
    begin(&w, "github", "GET", "", &a, &f);
    CHECK_EQ(a.status, 503);
    flow_drop(&f);
    buf_drop(&v);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_sweep_deletes_only_expired_sign_ins) {
    struct world w;
    world_open(&w, "sweep");
    struct auth_server_answer a;
    answer_init(&a);
    struct flow f;
    begin(&w, "google", "GET", "", &a, &f);
    flow_drop(&f);
    test_now += 300;
    begin(&w, "google", "GET", "", &a, &f);
    flow_drop(&f);
    test_now += 300;
    uint32_t removed = 0;
    struct error err;
    CHECK(auth_signin_sweep(w.signin, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(count(&w, auth_record_sign_in), 1U);
    test_now += 299;
    CHECK(auth_signin_sweep(w.signin, &removed, &err) == status_ok);
    CHECK_EQ(removed, 0U);
    test_now += 1;
    CHECK(auth_signin_sweep(w.signin, &removed, &err) == status_ok);
    CHECK_EQ(removed, 1U);
    CHECK_EQ(count(&w, auth_record_sign_in), 0U);
    auth_server_answer_drop(&a);
    world_close(&w);
}

TEST(the_error_page_names_only_a_plain_code) {
    struct world w;
    world_open(&w, "error");
    struct auth_server_answer a;
    answer_init(&a);
    auth_signin_answer(w.signin, auth_signin_error, STR(""),
                       &(struct auth_server_request){.method = STR("GET"), .query = STR("error=account_not_linked")},
                       &a);
    CHECK_EQ(a.status, 200);
    CHECK(str_eq(buf_str(&a.body), STR("Sign-in didn't finish: account_not_linked.\n")));
    answer_clear(&a);
    auth_signin_answer(w.signin, auth_signin_error, STR(""),
                       &(struct auth_server_request){.method = STR("GET"), .query = STR("error=%3Cscript%3E")}, &a);
    CHECK(str_eq(buf_str(&a.body), STR("Sign-in didn't finish.\n")));
    auth_server_answer_drop(&a);
    world_close(&w);
}
