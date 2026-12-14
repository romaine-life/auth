// The pages (ORD-1174 piece 8; auth-service's server-rendered HTML in src/server.ts): templates in
// assets/, built in with #embed, with the same look. A template's {{name}} is filled with text,
// escaped for HTML; {{!name}} with markup, as it is. Every page is the shell (assets/shell.html:
// the top bar, the footer, the stylesheet and the page script) around its own <main>.
//
// - GET /: signed out, the sign-in chooser, which first tries this PC's key (pc_sign_in.c) unless
//   PC sign-in is paused or not served. A callbackURL (a path here or a trusted origin's URL, as
//   the OIDC provider's authorize sends a browser that must sign in) goes on with the chooser's
//   buttons and the PC attempt; signed in, the browser goes straight to it. Signed in with none, the
//   dashboard: who the person is, their accounts, their live sessions, their apps and their claims.
// - GET /pc-sign-in?callbackURL=: the page a Microsoft-only client's browser waits on while this
//   PC's key is tried, falling back to /sign-in/microsoft with the same callbackURL.
#include "auth/records.h"
#include "auth_internal.h"

#include <buildinfo.h>
#include <stdio.h>
#include <yyjson.h>

static const char pages_shell[] = {
#embed "../assets/shell.html"
};
static const char pages_style[] = {
#embed "../assets/style.css"
};
static const char pages_script[] = {
#embed "../assets/page.js"
};
static const char pages_iris[] = {
#embed "../assets/iris.svg"
};
static const char pages_landing_html[] = {
#embed "../assets/landing.html"
};
static const char pages_pc_html[] = {
#embed "../assets/pc-sign-in.html"
};
static const char pages_pc_attempt[] = {
#embed "../assets/pc-attempt.html"
};
static const char pages_pc_script[] = {
#embed "../assets/pc-sign-in.js"
};
static const char pages_dashboard_html[] = {
#embed "../assets/dashboard.html"
};
static const char pages_logo_microsoft[] = {
#embed "../assets/logo-microsoft.svg"
};
static const char pages_logo_google[] = {
#embed "../assets/logo-google.svg"
};
static const char pages_icon_key[] = {
#embed "../assets/icon-key.svg"
};
static const char pages_icon_clock[] = {
#embed "../assets/icon-clock.svg"
};
static const char pages_decision_html[] = {
#embed "../assets/decision.html"
};
static const char pages_iris_mini[] = {
#embed "../assets/iris-mini.svg"
};
static const char pages_admin_html[] = {
#embed "../assets/admin.html"
};
static const char pages_admin_test_slot[] = {
#embed "../assets/admin-test-slot.js"
};
static const char pages_admin_bot_token[] = {
#embed "../assets/admin-bot-token.js"
};
static const char pages_admin_service_token[] = {
#embed "../assets/admin-service-token.js"
};

#define PAGES_ASSET(name) ((str){(name), sizeof(name)})
#define PAGES_TITLE "Voight-Kampff — auth.romaine.life"

struct auth_pages {
    struct auth_store *store;
    struct auth_sessions *sessions;
    struct auth_trust *users; // the admin console takes an admin bearer token too
    struct buf issuer;   // the claims' iss, with no trailing slash
    struct buf code_url; // PC sign-in's code on the PC host, or "" when PC sign-in isn't served
    auth_devices_log_fn *log;
    void *log_ctx;
};

struct auth_pages *auth_pages_new(const struct auth_pages_options *o) {
    struct auth_pages *p = ALLOC(alloc_heap(), struct auth_pages, 1);
    *p = (struct auth_pages){
        .store = o->store, .sessions = o->sessions, .users = o->users, .log = o->log, .log_ctx = o->log_ctx};
    buf_init(&p->issuer, alloc_heap());
    str issuer = o->issuer;
    while (issuer.len > 0 && issuer.ptr[issuer.len - 1] == '/') {
        issuer.len--;
    }
    buf_put(&p->issuer, issuer);
    buf_init(&p->code_url, alloc_heap());
    if (o->pc) {
        // https://auth.romaine.life's PC host is https://pc.auth.romaine.life.
        str origin = auth_origin_of(o->public_url.len > 0 ? o->public_url : o->issuer);
        size_t scheme = str_find(origin, STR("://"));
        if (scheme < origin.len) {
            buf_put(&p->code_url, str_slice(origin, 0, scheme + 3));
            buf_put(&p->code_url, STR("pc."));
            buf_put(&p->code_url, str_slice(origin, scheme + 3, SIZE_MAX));
            buf_put(&p->code_url, STR(AUTH_PC_CODE_PATH));
        }
    }
    return p;
}

void auth_pages_free(struct auth_pages *p) {
    if (p == nullptr) {
        return;
    }
    buf_drop(&p->code_url);
    buf_drop(&p->issuer);
    ALLOC_DROP(alloc_heap(), p, 1);
}

struct pages_field {
    const char *name;
    str value;
};

void auth_pages_escape(struct buf *out, str s) {
    for (size_t i = 0; i < s.len; i++) {
        switch (s.ptr[i]) {
        case '&':
            buf_put(out, STR("&amp;"));
            break;
        case '<':
            buf_put(out, STR("&lt;"));
            break;
        case '>':
            buf_put(out, STR("&gt;"));
            break;
        case '"':
            buf_put(out, STR("&quot;"));
            break;
        case '\'':
            buf_put(out, STR("&#39;"));
            break;
        default:
            buf_put_byte(out, s.ptr[i]);
        }
    }
}

// tmpl onto out with its {{name}}s and {{!name}}s filled from fields. A name no field fills is the
// template's mistake, and faults.
static void pages_fill(struct buf *out, str tmpl, const struct pages_field *fields, size_t n) {
    for (;;) {
        size_t open = str_find(tmpl, STR("{{"));
        buf_put(out, str_slice(tmpl, 0, open));
        if (open == tmpl.len) {
            return;
        }
        str rest = str_slice(tmpl, open + 2, SIZE_MAX);
        size_t close = str_find(rest, STR("}}"));
        if (close == rest.len) {
            fault("auth: a page's {{ is never closed");
        }
        str name = str_slice(rest, 0, close);
        bool as_is = name.len > 0 && name.ptr[0] == '!';
        if (as_is) {
            name = str_slice(name, 1, SIZE_MAX);
        }
        size_t i = 0;
        while (i < n && !str_eq(name, str_from(fields[i].name))) {
            i++;
        }
        if (i == n) {
            fault("auth: a page names {{%.*s}}, which nothing fills", (int)name.len, name.ptr);
        }
        if (as_is) {
            buf_put(out, fields[i].value);
        } else {
            auth_pages_escape(out, fields[i].value);
        }
        tmpl = str_slice(rest, close + 2, SIZE_MAX);
    }
}

// The shell around main, with scripts after its footer, as the answer.
static void pages_page(struct auth_server_answer *out, str title, str main, str scripts) {
    str build = buildinfo_tag();
    const struct pages_field fields[] = {
        {"title", title},
        {"style", PAGES_ASSET(pages_style)},
        {"main", main},
        {"build", build.len > 0 ? build : STR("dev")},
        {"script", PAGES_ASSET(pages_script)},
        {"scripts", scripts},
    };
    out->status = 200;
    out->content_type = STR("text/html; charset=utf-8");
    buf_clear(&out->body);
    pages_fill(&out->body, PAGES_ASSET(pages_shell), fields, sizeof fields / sizeof fields[0]);
}

void auth_pages_decision(struct auth_server_answer *out, uint16_t status, const struct auth_page_decision *d) {
    struct buf main;
    buf_init(&main, alloc_heap());
    const struct pages_field fields[] = {
        {"iris", PAGES_ASSET(pages_iris)}, {"heading", d->heading}, {"subtitle", d->subtitle},
        {"message", d->message},           {"grid", d->grid},       {"actions", d->actions},
    };
    pages_fill(&main, PAGES_ASSET(pages_decision_html), fields, sizeof fields / sizeof fields[0]);
    pages_page(out, d->title, buf_str(&main), STR(""));
    out->status = status;
    buf_drop(&main);
}

static void pages_text(struct auth_server_answer *out, uint16_t status, str text) {
    out->status = status;
    out->content_type = STR("text/plain; charset=utf-8");
    buf_clear(&out->body);
    buf_put(&out->body, text);
}

static void pages_redirect(struct auth_server_answer *out, str location) {
    out->status = 302;
    out->content_type = STR("");
    buf_clear(&out->body);
    auth_answer_field(out, STR("Location"), location);
}

// req's callbackURL when it is one a browser may be sent to, else "/".
static void pages_callback(struct auth_pages *p, const struct auth_server_request *req, struct buf *out) {
    if (!serve_query_get(req->query, STR("callbackURL"), out) || out->len == 0 ||
        !auth_sessions_callback_ok(p->sessions, buf_str(out))) {
        buf_clear(out);
        buf_put(out, STR("/"));
    }
}

// Whether this browser's PC sign-in is to be tried: it is served, and not paused by a sign-out.
static bool pages_try_pc(struct auth_pages *p, const struct auth_server_request *req) {
    str paused = {};
    return p->code_url.len > 0 &&
           !(auth_cookie_value(req->cookie, STR(AUTH_PC_PAUSED_COOKIE), &paused) && str_eq(paused, STR("1")));
}

// The element and script that try PC sign-in, onto out: a failure goes to fallback, or with ""
// reveals the chooser the page holds.
static void pages_pc_attempt_put(struct auth_pages *p, str callback, str fallback, struct buf *out) {
    const struct pages_field fields[] = {
        {"code_url", buf_str(&p->code_url)},
        {"callback", callback},
        {"fallback", fallback},
        {"script", PAGES_ASSET(pages_pc_script)},
    };
    pages_fill(out, PAGES_ASSET(pages_pc_attempt), fields, sizeof fields / sizeof fields[0]);
}

static void pages_log(struct auth_pages *p, const char *msg, str error) {
    if (p->log != nullptr) {
        const struct logline_field fields[] = {{STR("error"), error}};
        p->log(p->log_ctx, logline_level_error, str_from(msg), fields, 1);
    }
}


// ---- the signed-in dashboard (piece 8b)

// The *.romaine.life apps the dashboard's tiles name (ROMAINE_APPS): a tile is granted when the
// person's apps JSON has its name as a key.
static const struct {
    const char *host;
    const char *name;
} pages_apps[] = {
    {"homepage.romaine.life", "homepage"},
    {"workout.romaine.life", "kill-me"},
    {"investing.romaine.life", "investing"},
    {"diagrams.romaine.life", "diagrams"},
    {"tank.romaine.life", "tank-operator"},
    {"fzt-frontend.home.romaine.life", "fzt-frontend"},
    {"glimmung.romaine.life", "glimmung"},
};

// t (Unix ms) as YYYY-MM-DD, with " HH:MM" when time.
static void pages_date(struct buf *out, int64_t ms, bool time) {
    int64_t year = 0;
    int month = 0, day = 0, hour = 0, minute = 0, second = 0;
    auth_civil(ms / 1000, &year, &month, &day, &hour, &minute, &second);
    buf_format(out, "%04lld-%02d-%02d", (long long)year, month, day);
    if (time) {
        buf_format(out, " %02d:%02d", hour, minute);
    }
}

// The dashboard's accounts, as rows; the first is the primary.
struct pages_accounts {
    str user;
    size_t count;
    struct buf rows;
};

static bool pages_account_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    struct pages_accounts *a = ctx;
    const struct auth_rec_account *acc = msg;
    if (!str_eq(acc->user, a->user)) {
        return true;
    }
    str icon = str_eq(acc->provider, STR("microsoft")) ? PAGES_ASSET(pages_logo_microsoft)
               : str_eq(acc->provider, STR("google"))  ? PAGES_ASSET(pages_logo_google)
                                                       : PAGES_ASSET(pages_icon_key);
    buf_put(&a->rows, STR("\n                  <div class=\"row\">\n                    <span class=\"row-icon\">"));
    buf_put(&a->rows, icon);
    buf_put(&a->rows, STR("</span>\n                    <div class=\"row-main\">\n"
                          "                      <div class=\"row-primary\">"));
    auth_pages_escape(&a->rows, acc->provider);
    buf_put(&a->rows, STR("</div>\n                      <div class=\"row-secondary\">enrolled "));
    pages_date(&a->rows, acc->created_ms, false);
    buf_put(&a->rows, STR(" · provider · "));
    auth_pages_escape(&a->rows, acc->provider);
    buf_put(&a->rows, STR("</div>\n                    </div>\n"));
    buf_put(&a->rows, a->count == 0 ? STR("                    <span class=\"pill current\">primary</span>")
                                    : STR("                    <span class=\"pill\">linked</span>"));
    buf_put(&a->rows, STR("\n                  </div>\n                "));
    a->count++;
    return true;
}

// The person's live sessions, the five newest.
#define PAGES_SESSIONS 5
struct pages_sessions {
    str user;
    str current;
    int64_t now_ms;
    size_t count;
    struct {
        int64_t created_ms;
        bool current;
    } top[PAGES_SESSIONS];
};

static bool pages_session_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct pages_sessions *s = ctx;
    const struct auth_rec_session *rec = msg;
    if (!str_eq(rec->user, s->user) || rec->expires_ms <= s->now_ms) {
        return true;
    }
    // Into place, newest first; past the fifth it falls off.
    size_t at = s->count;
    while (at > 0 && s->top[at - 1].created_ms < rec->created_ms) {
        if (at < PAGES_SESSIONS) {
            s->top[at] = s->top[at - 1];
        }
        at--;
    }
    if (at < PAGES_SESSIONS) {
        s->top[at].created_ms = rec->created_ms;
        s->top[at].current = str_eq(key, s->current);
        if (s->count < PAGES_SESSIONS) {
            s->count++;
        }
    }
    return true;
}

static void pages_session_rows(const struct pages_sessions *s, struct buf *out) {
    if (s->count == 0) {
        buf_put(out, STR("<div class=\"empty\">no recorded sessions</div>"));
    }
    for (size_t i = 0; i < s->count; i++) {
        buf_put(out, STR("\n                  <div class=\"row\">\n                    <span class=\"row-icon\">"));
        buf_put(out, PAGES_ASSET(pages_icon_clock));
        buf_put(out, STR("</span>\n                    <div class=\"row-main\">\n"
                         "                      <div class=\"row-primary\">"));
        pages_date(out, s->top[i].created_ms, true);
        buf_put(out, s->top[i].current ? STR(" UTC  ·  this session") : STR(" UTC"));
        buf_put(out, STR("</div>\n                      <div class=\"row-secondary\">—</div>\n"
                         "                    </div>\n"));
        buf_put(out, s->top[i].current ? STR("                    <span class=\"pill current\">current</span>")
                                       : STR("                    <span class=\"pill\">past</span>"));
        buf_put(out, STR("\n                  </div>\n                "));
    }
}

// The apps tiles onto out, and how many are granted.
static size_t pages_app_tiles(yyjson_val *apps, struct buf *out) {
    size_t granted = 0;
    for (size_t i = 0; i < sizeof pages_apps / sizeof pages_apps[0]; i++) {
        yyjson_val *v = yyjson_obj_get(apps, pages_apps[i].name);
        str host = str_from(pages_apps[i].host);
        size_t prefs = yyjson_is_obj(v) ? yyjson_obj_size(v) : 0;
        granted += v != nullptr;
        buf_put(out, v != nullptr ? STR("\n                  <a class=\"app-tile granted\" href=\"https://")
                                  : STR("\n                  <a class=\"app-tile\" href=\"https://"));
        buf_put(out, host);
        buf_put(out, STR("\">\n                    <span class=\"app-name\">"));
        buf_put(out, str_from(pages_apps[i].name));
        buf_put(out, STR("</span>\n                    <span class=\"app-host\"><strong>"));
        buf_put(out, str_slice(host, 0, str_find(host, STR("."))));
        buf_put(out, STR("</strong>.romaine.life</span>\n                    <div class=\"app-foot\">\n"));
        buf_put(out, v != nullptr ? STR("                      <span class=\"ok\">● granted</span>\n")
                                  : STR("                      <span class=\"\">○ no prefs</span>\n"));
        if (prefs > 0) {
            buf_format(out, "                      <span>%zu prefs</span>\n", prefs);
        } else {
            buf_put(out, STR("                      <span>— prefs</span>\n"));
        }
        buf_put(out, STR("                    </div>\n                  </a>\n                "));
    }
    return granted;
}

// prettyClaims and JSON.stringify(v, null, 2) in one: v as JSON indented by two spaces, as markup
// with its keys and values coloured when html, else as plain JSON.
static void pages_claims(struct buf *out, yyjson_val *v, size_t indent, bool html) {
    if (yyjson_is_null(v) || yyjson_is_bool(v) || yyjson_is_num(v)) {
        if (html) {
            buf_put(out, yyjson_is_bool(v) ? STR("<span class=\"b\">") : STR("<span class=\"n\">"));
        }
        auth_json_write_value(out, v);
        if (html) {
            buf_put(out, STR("</span>"));
        }
    } else if (yyjson_is_str(v)) {
        str s = {yyjson_get_str(v), yyjson_get_len(v)};
        if (html) {
            buf_put(out, STR("<span class=\"s\">\""));
            auth_pages_escape(out, s);
            buf_put(out, STR("\"</span>"));
        } else {
            auth_json_string(out, s);
        }
    } else if (yyjson_get_len(v) == 0) {
        buf_put(out, yyjson_is_arr(v) ? STR("[]") : STR("{}"));
    } else {
        bool arr = yyjson_is_arr(v);
        buf_put(out, arr ? STR("[\n") : STR("{\n"));
        size_t idx = 0, max = 0;
        yyjson_val *key = nullptr, *item = nullptr;
        if (arr) {
            yyjson_arr_foreach(v, idx, max, item) {
                buf_format(out, "%*s", (int)(indent * 2 + 2), "");
                pages_claims(out, item, indent + 1, html);
                buf_put(out, idx + 1 < max ? STR(",\n") : STR("\n"));
            }
        } else {
            yyjson_obj_foreach(v, idx, max, key, item) {
                buf_format(out, "%*s", (int)(indent * 2 + 2), "");
                str k = {yyjson_get_str(key), yyjson_get_len(key)};
                if (html) {
                    buf_put(out, STR("<span class=\"k\">\""));
                    auth_pages_escape(out, k);
                    buf_put(out, STR("\"</span><span class=\"p\">:</span> "));
                } else {
                    auth_json_string(out, k);
                    buf_put(out, STR(": "));
                }
                pages_claims(out, item, indent + 1, html);
                buf_put(out, idx + 1 < max ? STR(",\n") : STR("\n"));
            }
        }
        if (indent > 0) {
            buf_format(out, "%*s", (int)(indent * 2), "");
        }
        buf_put(out, arr ? STR("]") : STR("}"));
    }
}

// fakeJwt: the claims as a JWT's first two parts, a decorative signature, broken every 64 characters.
static void pages_fake_jwt(str claims, struct buf *out) {
    struct buf jwt;
    buf_init(&jwt, alloc_heap());
    const str header = STR("{\"alg\":\"RS256\",\"typ\":\"JWT\"}");
    auth_base64(&jwt, (const uint8_t *)header.ptr, header.len, true);
    buf_put_byte(&jwt, '.');
    auth_base64(&jwt, (const uint8_t *)claims.ptr, claims.len, true);
    buf_put(&jwt, STR(".qV1F9b7yK3v2hN8r5sP1xZmL0aW3oI4cT6gQ7B8nE2dM_Y9jK1pR4sV8tU3wX5yA0bC2eF7gH9iJ"));
    str rest = buf_str(&jwt);
    while (rest.len >= 64) {
        buf_put(out, str_slice(rest, 0, 64));
        buf_put_byte(out, '\n');
        rest = str_slice(rest, 64, SIZE_MAX);
    }
    buf_put(out, rest);
    buf_drop(&jwt);
}

// EXP·<the name's first three letters>-<the id's first three characters but dashes>, upper case.
static void pages_nexus_id(str name, str id, struct buf *out) {
    buf_put(out, STR("EXP·"));
    size_t n = 0;
    for (size_t i = 0; i < name.len && n < 3; i++) {
        char ch = name.ptr[i];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
            buf_put_byte(out, (char)(ch >= 'a' ? ch - 32 : ch));
            n++;
        }
    }
    if (name.len == 0) {
        buf_put(out, STR("SUB"));
        n = 3;
    }
    for (; n < 3; n++) {
        buf_put_byte(out, 'X');
    }
    buf_put_byte(out, '-');
    n = 0;
    for (size_t i = 0; i < id.len && n < 3; i++) {
        char ch = id.ptr[i];
        if (ch != '-') {
            buf_put_byte(out, (char)(ch >= 'a' && ch <= 'z' ? ch - 32 : ch));
            n++;
        }
    }
    for (; n < 3; n++) {
        buf_put_byte(out, '0');
    }
}

static void pages_dashboard(struct auth_pages *p, const struct auth_signed_in *in, const struct auth_rec_user *u,
                            struct auth_server_answer *out) {
    str role = u->role.len > 0 ? u->role : STR("user");
    bool admin = str_eq(role, STR("admin"));
    bool pending = str_eq(role, STR("pending"));
    struct buf apps_json, claims, claims_attr, pretty, jwt, nexus_id, nexus_inc, tiles, session_rows, main, title;
    struct buf *bufs[] = {&apps_json, &claims, &claims_attr, &pretty, &jwt, &nexus_id, &nexus_inc,
                          &tiles, &session_rows, &main, &title};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    if (!auth_json_canonical(u->apps, &apps_json) || !str_starts_with(buf_str(&apps_json), STR("{"))) {
        buf_clear(&apps_json);
        buf_put(&apps_json, STR("{}"));
    }
    struct auth_json j;
    auth_json_begin(&j, &claims);
    auth_json_str(&j, "iss", buf_str(&p->issuer));
    auth_json_str(&j, "sub", buf_str(&in->user));
    auth_json_str(&j, "aud", STR("romaine.life"));
    auth_json_i64(&j, "iat", in->created_ms / 1000);
    auth_json_i64(&j, "exp", in->expires_ms / 1000);
    auth_json_str(&j, "email", u->email);
    auth_json_str(&j, "name", u->name);
    auth_json_bool(&j, "email_verified", u->email_verified);
    auth_json_str(&j, "role", role);
    auth_json_raw(&j, "apps", buf_str(&apps_json));
    auth_json_end(&j);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)claims.ptr, claims.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = yyjson_doc_get_root(doc);
    pages_claims(&claims_attr, root, 0, false);
    pages_claims(&pretty, root, 0, true);
    size_t granted = pages_app_tiles(yyjson_obj_get(root, "apps"), &tiles);
    pages_fake_jwt(buf_str(&claims), &jwt);
    yyjson_doc_free(doc);

    pages_nexus_id(u->name, buf_str(&in->user), &nexus_id);
    int64_t year = 0;
    int month = 0, day = 0, hour = 0, minute = 0, second = 0;
    auth_civil(u->created_ms / 1000, &year, &month, &day, &hour, &minute, &second);
    buf_format(&nexus_inc, "%02d·%02d·%04lld", day, month, (long long)year);

    struct pages_accounts accounts = {.user = buf_str(&in->user)};
    buf_init(&accounts.rows, alloc_heap());
    struct pages_sessions sessions = {
        .user = buf_str(&in->user), .current = buf_str(&in->session), .now_ms = platform_unix_ms()};
    struct error err;
    if (auth_store_each(p->store, auth_record_account, STR(""), pages_account_each, &accounts, &err) != status_ok ||
        auth_store_each(p->store, auth_record_session, STR(""), pages_session_each, &sessions, &err) != status_ok) {
        pages_log(p, "the dashboard failed", str_from(err.text));
        pages_text(out, 500, STR("internal error\n"));
    } else {
        if (accounts.count == 0) {
            buf_put(&accounts.rows, STR("<div class=\"empty\">no linked accounts</div>"));
        }
        pages_session_rows(&sessions, &session_rows);
        char account_count[24], session_count[24], granted_count[24], app_count[24];
        (void)snprintf(account_count, sizeof account_count, "%zu", accounts.count);
        (void)snprintf(session_count, sizeof session_count, "%zu", sessions.count);
        (void)snprintf(granted_count, sizeof granted_count, "%zu", granted);
        (void)snprintf(app_count, sizeof app_count, "%zu", sizeof pages_apps / sizeof pages_apps[0]);
        const struct pages_field fields[] = {
            {"iris_mini", PAGES_ASSET(pages_iris_mini)},
            {"name", u->name},
            {"email", u->email},
            {"id", buf_str(&in->user)},
            {"nexus_id", buf_str(&nexus_id)},
            {"nexus_inc", buf_str(&nexus_inc)},
            {"status", pending ? STR("awaiting blade-runner review") : STR("subject verified · empathy confirmed")},
            {"role_class", admin ? STR("is-admin") : pending ? STR("is-pending") : STR("")},
            {"role_label", admin ? STR("Blade Runner") : pending ? STR("Awaiting Review") : STR("Citizen")},
            {"admin", admin ? STR("<a class=\"admin-btn\" href=\"/admin\">Tyrell Console</a>") : STR("")},
            {"pending", pending ? STR("<div class=\"pending-callout\">\n            Authentication accepted, but the "
                                      "registry does not yet recognize you as a romaine.life subject. A blade runner "
                                      "must promote your status before downstream apps will admit you.\n"
                                      "          </div>")
                                : STR("")},
            {"account_count", str_from(account_count)},
            {"accounts", buf_str(&accounts.rows)},
            {"session_count", str_from(session_count)},
            {"sessions", buf_str(&session_rows)},
            {"granted_count", str_from(granted_count)},
            {"app_count", str_from(app_count)},
            {"apps", buf_str(&tiles)},
            {"claims", buf_str(&claims_attr)},
            {"claims_pretty", buf_str(&pretty)},
            {"jwt", buf_str(&jwt)},
        };
        pages_fill(&main, PAGES_ASSET(pages_dashboard_html), fields, sizeof fields / sizeof fields[0]);
        buf_put(&title, u->name);
        buf_put(&title, STR(" — Voight-Kampff"));
        pages_page(out, buf_str(&title), buf_str(&main), STR(""));
    }
    buf_drop(&accounts.rows);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}

// ---- the admin console (piece 8c)

// A card on the console, and what it is ordered by: people newest first, devices by name.
struct pages_card {
    int64_t created_ms;
    struct buf key; // a person's id and email ("id\nemail"), or a device's name
    struct buf html;
};

struct pages_cards {
    struct pages_card *items;
    size_t len, cap;
};

static struct pages_card *pages_card_add(struct pages_cards *c) {
    if (c->len == c->cap) {
        size_t cap = c->cap == 0 ? 16 : c->cap * 2;
        c->items = c->cap == 0 ? ALLOC(alloc_heap(), struct pages_card, cap)
                               : ALLOC_RESIZE(alloc_heap(), c->items, c->cap, cap);
        c->cap = cap;
    }
    struct pages_card *card = &c->items[c->len++];
    *card = (struct pages_card){};
    buf_init(&card->key, alloc_heap());
    buf_init(&card->html, alloc_heap());
    return card;
}

static void pages_cards_drop(struct pages_cards *c) {
    for (size_t i = 0; i < c->len; i++) {
        buf_drop(&c->items[i].key);
        buf_drop(&c->items[i].html);
    }
    if (c->items != nullptr) {
        ALLOC_DROP(alloc_heap(), c->items, c->cap);
    }
}

// Whether card a goes before card b: by created_ms, newest first, or by key when by_key.
static bool pages_card_before(const struct pages_card *a, const struct pages_card *b, bool by_key) {
    if (!by_key) {
        return a->created_ms > b->created_ms;
    }
    str x = buf_str(&a->key), y = buf_str(&b->key);
    for (size_t i = 0; i < x.len && i < y.len; i++) {
        if (x.ptr[i] != y.ptr[i]) {
            return (unsigned char)x.ptr[i] < (unsigned char)y.ptr[i];
        }
    }
    return x.len < y.len;
}

static void pages_cards_sort(struct pages_cards *c, bool by_key) {
    for (size_t i = 1; i < c->len; i++) {
        struct pages_card card = c->items[i];
        size_t at = i;
        while (at > 0 && pages_card_before(&card, &c->items[at - 1], by_key)) {
            c->items[at] = c->items[at - 1];
            at--;
        }
        c->items[at] = card;
    }
}

static void pages_option(struct buf *out, const char *value, const char *label, str role) {
    buf_format(out, "<option value=\"%s\" %s>%s</option>", value, str_eq(role, str_from(value)) ? "selected" : "",
               label);
}

static bool pages_user_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct pages_cards *c = ctx;
    const struct auth_rec_user *u = msg;
    struct pages_card *card = pages_card_add(c);
    card->created_ms = u->created_ms;
    buf_put(&card->key, key);
    buf_put_byte(&card->key, '\n');
    buf_put(&card->key, u->email);
    struct buf *h = &card->html;
    buf_put(h, STR("\n                  <form class=\"admin-card\" method=\"POST\" action=\"/admin/users/"));
    auth_pages_escape(h, key);
    buf_put(h, STR("\">\n                    <div class=\"admin-head\">\n"
                   "                      <span class=\"email\">"));
    auth_pages_escape(h, u->email);
    buf_put(h, STR("</span>\n                      <span class=\"since\">"));
    pages_date(h, u->created_ms, false);
    buf_put(h, STR("</span>\n                    </div>\n                    <div class=\"admin-grid\">\n"
                   "                      <label>Name</label>\n                      <input name=\"name\" value=\""));
    auth_pages_escape(h, u->name);
    buf_put(h, STR("\" />\n                      <label>Role</label>\n                      <select name=\"role\">\n"
                   "                        "));
    if (auth_sessions_service_email(u->email)) {
        pages_option(h, "service", "machine / service", u->role);
        pages_option(h, "pending", "disabled", u->role);
    } else {
        buf_put(h, STR("\n                          "));
        pages_option(h, "user", "citizen", u->role);
        buf_put(h, STR("\n                          "));
        pages_option(h, "admin", "blade runner", u->role);
    }
    buf_put(h, STR("\n                      </select>\n                      <label>Apps</label>\n"
                   "                      <textarea name=\"apps\" rows=\"2\">"));
    auth_pages_escape(h, u->apps);
    buf_put(h, STR("</textarea>\n                    </div>\n                    <div class=\"admin-actions\">\n"
                   "                      <button class=\"admin-btn\" type=\"submit\">Update</button>\n"
                   "                    </div>\n                  </form>\n                "));
    return true;
}

// The live devices, each with its person's email; a device whose person is gone isn't shown.
struct pages_devices {
    const struct pages_cards *users;
    struct pages_cards cards;
};

static bool pages_device_each(void *ctx, str key, uint64_t version, const void *msg) {
    (void)version;
    struct pages_devices *d = ctx;
    const struct auth_rec_device *dev = msg;
    str email = {};
    bool found = false;
    for (size_t i = 0; i < d->users->len && !found; i++) {
        str k = buf_str(&d->users->items[i].key);
        size_t nl = str_find(k, STR("\n"));
        if (str_eq(str_slice(k, 0, nl), dev->user)) {
            email = str_slice(k, nl + 1, SIZE_MAX);
            found = true;
        }
    }
    if (dev->revoked_ms != 0 || !found) {
        return true;
    }
    struct pages_card *card = pages_card_add(&d->cards);
    buf_put(&card->key, dev->name);
    struct buf *h = &card->html;
    buf_put(h, STR("\n                  <form class=\"admin-card\" method=\"POST\" action=\"/admin/devices/"));
    auth_pages_escape(h, key);
    buf_put(h, STR("/revoke\">\n                    <div class=\"admin-head\">\n"
                   "                      <span class=\"email\">"));
    auth_pages_escape(h, dev->name);
    buf_put(h, STR(" · "));
    auth_pages_escape(h, email);
    buf_put(h, STR("</span>\n                      <span class=\"since\">"));
    pages_date(h, dev->created_ms, false);
    buf_put(h, STR("</span>\n                    </div>\n                    <div class=\"admin-grid\">\n"
                   "                      <label>Last used</label>\n                      <span>"));
    if (dev->last_used_ms != 0) {
        pages_date(h, dev->last_used_ms, true);
        buf_put(h, STR(" UTC"));
    } else {
        buf_put(h, STR("never"));
    }
    buf_put(h, STR("</span>\n                    </div>\n                    <div class=\"admin-actions\">\n"
                   "                      <button class=\"admin-btn\" type=\"submit\">Revoke</button>\n"
                   "                    </div>\n                  </form>\n                "));
    return true;
}

static void pages_cards_put(const struct pages_cards *c, const char *empty, struct buf *out) {
    if (c->len == 0) {
        buf_format(out, "<div class=\"empty\">%s</div>", empty);
        return;
    }
    buf_put(out, STR("<div class=\"admin-list\">\n                "));
    for (size_t i = 0; i < c->len; i++) {
        buf_put(out, buf_str(&c->items[i].html));
    }
    buf_put(out, STR("\n              </div>"));
}

// testSlotModelApprovalSection: with ?intent=test-slot-model, the grant the link asks an admin for,
// read as the grant route reads its body, or why it can't be.
static void pages_tank_section(const struct auth_server_request *req, struct buf *out) {
    static const char *const names[] = {"session_id", "session_scope", "mode",   "provider",
                                        "model",      "effort",        "low_model", "low_effort",
                                        "reason",     "request_event_id", "ttl_seconds"};
    struct buf value, json;
    buf_init(&value, alloc_heap());
    buf_init(&json, alloc_heap());
    if (!serve_query_get(req->query, STR("intent"), &value) ||
        !str_eq(auth_trim_space(buf_str(&value)), STR("test-slot-model"))) {
        buf_drop(&json);
        buf_drop(&value);
        return;
    }
    struct auth_json j;
    auth_json_begin(&j, &json);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        buf_clear(&value);
        (void)serve_query_get(req->query, str_from(names[i]), &value);
        auth_json_str(&j, names[i], buf_str(&value));
    }
    auth_json_end(&j);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)json.ptr, json.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    struct auth_admin_grant g = {};
    const char *bad = auth_admin_grant_read(yyjson_doc_get_root(doc), &g);
    buf_put(out, STR("\n      <section class=\"section col-span-2\">\n        <div class=\"section-head\">\n"
                     "          <span class=\"title\"><span class=\"sigil\">//</span>Test-slot model</span>\n"));
    if (bad != nullptr) {
        buf_put(out, STR("          <span class=\"count\">invalid request</span>\n        </div>\n"
                         "        <div class=\"section-body\">\n          <div class=\"admin-card\">\n"
                         "            <p class=\"bot-token-lede\">"));
        auth_pages_escape(out, str_from(bad));
        buf_put(out, STR("</p>\n          </div>\n        </div>\n      </section>\n    "));
    } else {
        // Math.round(ttl / 60).
        buf_format(out, "        <span class=\"count\">%lldm grant</span>\n      </div>\n",
                   (long long)((g.ttl + 30) / 60));
        buf_put(out, STR("      <div class=\"section-body\">\n        <div\n          class=\"admin-card\"\n"
                         "          id=\"test-slot-model-card\"\n"));
        const struct {
            const char *attr;
            str value;
        } data[] = {{"session-id", g.session_id}, {"session-scope", g.scope},     {"mode", g.mode},
                    {"provider", g.provider},     {"model", g.model},             {"effort", g.effort},
                    {"low-model", g.low_model},   {"low-effort", g.low_effort},   {"reason", g.reason},
                    {"request-event-id", g.event}};
        for (size_t i = 0; i < sizeof data / sizeof data[0]; i++) {
            buf_format(out, "          data-%s=\"", data[i].attr);
            auth_pages_escape(out, data[i].value);
            buf_put(out, STR("\"\n"));
        }
        buf_format(out, "          data-ttl-seconds=\"%lld\"\n        >\n", (long long)g.ttl);
        buf_put(out, STR("          <div class=\"admin-head\">\n            <span class=\"email\">"));
        auth_pages_escape(out, g.model);
        buf_put(out, STR(" / "));
        auth_pages_escape(out, g.effort);
        buf_put(out, STR("</span>\n            <span class=\"since\">"));
        auth_pages_escape(out, g.scope);
        buf_put(out, STR(" / session "));
        auth_pages_escape(out, g.session_id);
        buf_put(out, STR("</span>\n          </div>\n          <p class=\"bot-token-lede\">\n"
                         "            Approve this Tank test-slot session to use a model or reasoning\n"
                         "            effort above the low-cost baseline. The baseline for this request is\n"
                         "            <code>"));
        auth_pages_escape(out, g.low_model);
        buf_put(out, STR("</code> / <code>"));
        auth_pages_escape(out, g.low_effort);
        buf_put(out, STR("</code>.\n            auth will mint a short-lived service JWT internally, call Tank's\n"
                         "            grant endpoint, and return only the grant status here.\n          </p>\n"
                         "          "));
        if (g.reason.len > 0) {
            buf_put(out, STR("<p class=\"bot-token-lede\"><code>reason</code> "));
            auth_pages_escape(out, g.reason);
            buf_put(out, STR("</p>"));
        }
        buf_put(out, STR("\n          <div class=\"admin-actions\">\n"
                         "            <button class=\"admin-btn\" id=\"approve-test-slot-model\" type=\"button\">\n"
                         "              Approve test-slot model\n            </button>\n          </div>\n"
                         "          <div class=\"bot-token-result\" id=\"test-slot-model-result\" "
                         "style=\"display:none\">\n"
                         "            <div class=\"bot-token-meta\" id=\"test-slot-model-meta\"></div>\n"
                         "          </div>\n"
                         "          <div class=\"bot-token-error\" id=\"test-slot-model-error\" style=\"display:none\">"
                         "</div>\n        </div>\n      </div>\n    </section>\n  "));
    }
    yyjson_doc_free(doc);
    buf_drop(&json);
    buf_drop(&value);
}

// GET /admin: an admin's console. Signed out, the browser signs in first and comes back here; a
// person who isn't an admin is refused.
static void pages_admin(struct auth_pages *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    struct buf user, email, flash, tank, users_html, devices_html, main, scripts, back;
    struct buf *bufs[] = {&user, &email, &flash, &tank, &users_html, &devices_html, &main, &scripts, &back};
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_init(bufs[i], alloc_heap());
    }
    struct pages_cards users = {};
    struct pages_devices devices = {.users = &users};
    struct error err;
    uint16_t gate = auth_admin_gate(p->store, p->sessions, p->users, req, out, &user, &email, &err);
    if (gate == 302) {
        // adminLoginRedirectPath: PC sign-in first, then back to this same page.
        buf_put(&back, req->path);
        if (req->query.len > 0) {
            buf_put_byte(&back, '?');
            buf_put(&back, req->query);
        }
        buf_put(&main, STR("/pc-sign-in?callbackURL="));
        auth_query_escape(&main, buf_str(&back));
        pages_redirect(out, buf_str(&main));
    } else if (gate == 403) {
        pages_text(out, 403, STR("forbidden"));
    } else if (gate != 0 ||
               auth_store_each(p->store, auth_record_user, STR(""), pages_user_each, &users, &err) != status_ok ||
               auth_store_each(p->store, auth_record_device, STR(""), pages_device_each, &devices, &err) !=
                   status_ok) {
        pages_log(p, "the admin console failed", str_from(err.text));
        pages_text(out, 500, STR("internal error\n"));
    } else {
        pages_cards_sort(&users, false);
        pages_cards_sort(&devices.cards, true);
        pages_cards_put(&users, "no subjects on file", &users_html);
        pages_cards_put(&devices.cards, "no devices registered", &devices_html);
        if (serve_query_get(req->query, STR("ok"), &back) && back.len > 0) {
            buf_put(&flash, STR("<div class=\"admin-flash\">"));
            auth_pages_escape(&flash, buf_str(&back));
            buf_put(&flash, STR("</div>"));
        }
        pages_tank_section(req, &tank);
        char user_count[24], device_count[24];
        (void)snprintf(user_count, sizeof user_count, "%zu", users.len);
        (void)snprintf(device_count, sizeof device_count, "%zu", devices.cards.len);
        const struct pages_field fields[] = {
            {"iris_mini", PAGES_ASSET(pages_iris_mini)},
            {"flash", buf_str(&flash)},
            {"tank", buf_str(&tank)},
            {"user_count", str_from(user_count)},
            {"users", buf_str(&users_html)},
            {"device_count", str_from(device_count)},
            {"devices", buf_str(&devices_html)},
        };
        pages_fill(&main, PAGES_ASSET(pages_admin_html), fields, sizeof fields / sizeof fields[0]);
        const str parts[] = {PAGES_ASSET(pages_admin_test_slot), PAGES_ASSET(pages_admin_bot_token),
                             PAGES_ASSET(pages_admin_service_token)};
        for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++) {
            buf_put(&scripts, STR("\n    <script>"));
            buf_put(&scripts, parts[i]);
            buf_put(&scripts, STR("</script>"));
        }
        pages_page(out, STR("Tyrell Console — Subjects"), buf_str(&main), buf_str(&scripts));
    }
    pages_cards_drop(&devices.cards);
    pages_cards_drop(&users);
    for (size_t i = 0; i < sizeof bufs / sizeof bufs[0]; i++) {
        buf_drop(bufs[i]);
    }
}
static void pages_landing(struct auth_pages *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    struct buf callback, main, pc, carry;
    buf_init(&callback, alloc_heap());
    buf_init(&main, alloc_heap());
    buf_init(&pc, alloc_heap());
    buf_init(&carry, alloc_heap());
    struct auth_signed_in in = {};
    buf_init(&in.user, alloc_heap());
    buf_init(&in.session, alloc_heap());
    struct auth_rec_user u = {};
    pages_callback(p, req, &callback);
    bool found = false;
    uint64_t version = 0;
    struct error err;
    if (auth_sessions_signed_in(p->sessions, req, out, &in, &found, &err) != status_ok ||
        (found && auth_store_get(p->store, auth_record_user, buf_str(&in.user), &u, &version, &found, &err) !=
                      status_ok)) {
        pages_log(p, "the sign-in page failed", str_from(err.text));
        pages_text(out, 500, STR("internal error\n"));
    } else if (found && !str_eq(buf_str(&callback), STR("/"))) {
        pages_redirect(out, buf_str(&callback));
    } else if (found) {
        pages_dashboard(p, &in, &u, out);
    } else {
        if (pages_try_pc(p, req)) {
            pages_pc_attempt_put(p, buf_str(&callback), STR(""), &pc);
        }
        if (!str_eq(buf_str(&callback), STR("/"))) {
            buf_put(&carry, STR("<input type=\"hidden\" name=\"callbackURL\" value=\""));
            auth_pages_escape(&carry, buf_str(&callback));
            buf_put(&carry, STR("\">"));
        }
        const struct pages_field fields[] = {
            {"pc", buf_str(&pc)},
            {"iris", PAGES_ASSET(pages_iris)},
            {"carry", buf_str(&carry)},
        };
        pages_fill(&main, PAGES_ASSET(pages_landing_html), fields, sizeof fields / sizeof fields[0]);
        pages_page(out, STR(PAGES_TITLE), buf_str(&main), STR(""));
    }
    buf_drop(&carry);
    buf_drop(&pc);
    buf_drop(&main);
    lang_clear(alloc_heap(), &auth_rec_user_desc, &u);
    buf_drop(&in.session);
    buf_drop(&in.user);
    buf_drop(&callback);
}

static void pages_pc_sign_in(struct auth_pages *p, const struct auth_server_request *req,
                             struct auth_server_answer *out) {
    struct buf callback, fallback, main, pc;
    buf_init(&callback, alloc_heap());
    buf_init(&fallback, alloc_heap());
    buf_init(&main, alloc_heap());
    buf_init(&pc, alloc_heap());
    pages_callback(p, req, &callback);
    buf_put(&fallback, STR("/sign-in/microsoft?callbackURL="));
    auth_query_escape(&fallback, buf_str(&callback));
    if (!pages_try_pc(p, req)) {
        pages_redirect(out, buf_str(&fallback));
    } else {
        pages_pc_attempt_put(p, buf_str(&callback), buf_str(&fallback), &pc);
        const struct pages_field fields[] = {
            {"pc", buf_str(&pc)},
            {"iris", PAGES_ASSET(pages_iris)},
            {"fallback", buf_str(&fallback)},
        };
        pages_fill(&main, PAGES_ASSET(pages_pc_html), fields, sizeof fields / sizeof fields[0]);
        pages_page(out, STR(PAGES_TITLE), buf_str(&main), STR(""));
    }
    buf_drop(&pc);
    buf_drop(&main);
    buf_drop(&fallback);
    buf_drop(&callback);
}

void auth_pages_answer(struct auth_pages *p, enum auth_page_route route, const struct auth_server_request *req,
                       struct auth_server_answer *out) {
    switch (route) {
    case auth_page_landing:
        pages_landing(p, req, out);
        break;
    case auth_page_admin:
        pages_admin(p, req, out);
        break;
    case auth_page_pc_sign_in:
        pages_pc_sign_in(p, req, out);
        break;
    }
}
