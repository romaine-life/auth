// The pages (ORD-1174 piece 8; auth-service's server-rendered HTML in src/server.ts): templates in
// assets/, built in with #embed, with the same look. A template's {{name}} is filled with text,
// escaped for HTML; {{!name}} with markup, as it is. Every page is the shell (assets/shell.html:
// the top bar, the footer, the stylesheet and the page script) around its own <main>.
//
// - GET /: signed out, the sign-in chooser, which first tries this PC's key (pc_sign_in.c) unless
//   PC sign-in is paused or not served. A callbackURL (a path here or a trusted origin's URL, as
//   the OIDC provider's authorize sends a browser that must sign in) goes on with the chooser's
//   buttons and the PC attempt; signed in, the browser goes straight to it.
// - GET /pc-sign-in?callbackURL=: the page a Microsoft-only client's browser waits on while this
//   PC's key is tried, falling back to /sign-in/microsoft with the same callbackURL.
#include "auth_internal.h"

#include <buildinfo.h>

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

#define PAGES_ASSET(name) ((str){(name), sizeof(name)})
#define PAGES_TITLE "Voight-Kampff — auth.romaine.life"

struct auth_pages {
    struct auth_sessions *sessions;
    struct buf code_url; // PC sign-in's code on the PC host, or "" when PC sign-in isn't served
    auth_devices_log_fn *log;
    void *log_ctx;
};

struct auth_pages *auth_pages_new(const struct auth_pages_options *o) {
    struct auth_pages *p = ALLOC(alloc_heap(), struct auth_pages, 1);
    *p = (struct auth_pages){.sessions = o->sessions, .log = o->log, .log_ctx = o->log_ctx};
    buf_init(&p->code_url, alloc_heap());
    if (o->pc) {
        // https://auth.romaine.life's PC host is https://pc.auth.romaine.life.
        str origin = auth_origin_of(o->issuer);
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
    ALLOC_DROP(alloc_heap(), p, 1);
}

struct pages_field {
    const char *name;
    str value;
};

static void pages_escape(struct buf *out, str s) {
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
            pages_escape(out, fields[i].value);
        }
        tmpl = str_slice(rest, close + 2, SIZE_MAX);
    }
}

// The shell around main, as the answer.
static void pages_page(struct auth_server_answer *out, str title, str main) {
    str build = buildinfo_tag();
    const struct pages_field fields[] = {
        {"title", title},
        {"style", PAGES_ASSET(pages_style)},
        {"main", main},
        {"build", build.len > 0 ? build : STR("dev")},
        {"script", PAGES_ASSET(pages_script)},
    };
    out->status = 200;
    out->content_type = STR("text/html; charset=utf-8");
    buf_clear(&out->body);
    pages_fill(&out->body, PAGES_ASSET(pages_shell), fields, sizeof fields / sizeof fields[0]);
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

static void pages_landing(struct auth_pages *p, const struct auth_server_request *req, struct auth_server_answer *out) {
    struct buf callback, user, role, main, pc, carry;
    buf_init(&callback, alloc_heap());
    buf_init(&user, alloc_heap());
    buf_init(&role, alloc_heap());
    buf_init(&main, alloc_heap());
    buf_init(&pc, alloc_heap());
    buf_init(&carry, alloc_heap());
    pages_callback(p, req, &callback);
    bool found = false;
    struct error err;
    if (auth_sessions_user(p->sessions, req, out, &user, &role, &found, &err) != status_ok) {
        pages_log(p, "the sign-in page failed", str_from(err.text));
        pages_text(out, 500, STR("internal error\n"));
    } else if (found && !str_eq(buf_str(&callback), STR("/"))) {
        pages_redirect(out, buf_str(&callback));
    } else if (found) {
        // The signed-in dashboard is piece 8b's.
        pages_text(out, 404, STR("not found\n"));
    } else {
        if (pages_try_pc(p, req)) {
            pages_pc_attempt_put(p, buf_str(&callback), STR(""), &pc);
        }
        if (!str_eq(buf_str(&callback), STR("/"))) {
            buf_put(&carry, STR("<input type=\"hidden\" name=\"callbackURL\" value=\""));
            pages_escape(&carry, buf_str(&callback));
            buf_put(&carry, STR("\">"));
        }
        const struct pages_field fields[] = {
            {"pc", buf_str(&pc)},
            {"iris", PAGES_ASSET(pages_iris)},
            {"carry", buf_str(&carry)},
        };
        pages_fill(&main, PAGES_ASSET(pages_landing_html), fields, sizeof fields / sizeof fields[0]);
        pages_page(out, STR(PAGES_TITLE), buf_str(&main));
    }
    buf_drop(&carry);
    buf_drop(&pc);
    buf_drop(&main);
    buf_drop(&role);
    buf_drop(&user);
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
        pages_page(out, STR(PAGES_TITLE), buf_str(&main));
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
    case auth_page_pc_sign_in:
        pages_pc_sign_in(p, req, out);
        break;
    }
}
