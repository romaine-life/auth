// `romaine-auth import` (ORD-1174, piece 3b): the TypeScript service's Postgres, as pg_dump writes it
// in its plain format (COPY ... FROM stdin blocks), into auth's records, once, into an empty store.
//
// What it carries, each record keyed by the TypeScript row's id (an OAuth client by its client id):
// users, accounts (whose sign-in it is, not the provider's tokens), devices, OAuth clients, managed
// origins, CLI grants, Azure and break-glass grants, and agent device requests.
//
// What it drops, by design: sessions, verifications, OAuth access and refresh tokens and consents
// (everyone signs in, and consents, once more at cutover), providers' tokens (no app reads them;
// the account page alone showed them), and drizzle's migration bookkeeping. Of the jwks table it
// reads only each key's id and public JWK, which it writes out as the config's previous_keys, so
// tokens the TypeScript service signed still check until they run out (seven days at most,
// mint-jwt-helpers.ts MAX_TTL_SECONDS). The private key column is never read: the cloud signs
// with a key of its own (make-key). continue_request is dropped too: a session's ask to go on after
// its PRs land (AGT-83), a decision nothing reads since the TypeScript service took the continue
// kind out (AUT-17, auth 3e5e1ba), its table left behind only because the service made it at
// startup and never dropped it; a pending one expired in thirty minutes, and auth has no such kind.
//
// Any other table with rows stops the import, as does a carried table missing a column it reads, an
// account at a provider other than Microsoft or Google, or one that holds a password: each would be
// data lost without a word.
//
// It goes into a store folder that is missing or empty, and refuses any other before it opens the
// store, so a refused import leaves the folder's files as they were. An import that stops part way
// leaves what it put: it is run again into a new folder, which takes the store's place only once an
// import into it has succeeded.
#include <string.h>
#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"

#define IMPORT_MAX_COLUMNS 64U

// The tables the import knows, and what it does with each.
enum import_kind : uint8_t {
    import_carry,
    import_keys,
    import_drop,
};

struct import_table {
    const char *name;
    enum import_kind kind;
};

static const struct import_table import_tables[] = {
    {"user", import_carry},
    {"account", import_carry},
    {"device", import_carry},
    {"oauth_client", import_carry},
    {"managed_origin", import_carry},
    {"cli_device_grant", import_carry},
    {"azure_access_grant", import_carry},
    {"break_glass_grant", import_carry},
    {"agent_device_request", import_carry},
    {"jwks", import_keys},
    {"session", import_drop},
    {"verification", import_drop},
    {"oauth_access_token", import_drop},
    {"oauth_refresh_token", import_drop},
    {"oauth_consent", import_drop},
    {"continue_request", import_drop},
    {"__drizzle_migrations", import_drop},
};
#define IMPORT_TABLE_COUNT (sizeof import_tables / sizeof import_tables[0])
static_assert(IMPORT_TABLE_COUNT == AUTH_IMPORT_TABLES, "auth_import_counts.dropped is one per table");

// One COPY block's header: its table and columns.
struct import_copy {
    str table;
    const struct import_table *known;
    size_t index;
    str columns[IMPORT_MAX_COLUMNS];
    size_t column_count;
};

// One row of it: its fields as the dump writes them (escaped; \N for NULL).
struct import_row {
    const struct import_copy *copy;
    str fields[IMPORT_MAX_COLUMNS];
    size_t count;
    str id;
};

struct import_run {
    struct auth_store *store;
    struct auth_import_counts *counts;
    struct buf *previous_keys;
    size_t keys;
};

// ---- the dump's text

// A name as the dump writes it: schema-qualified, perhaps quoted ("public"."user").
static str import_unquote(str name) {
    size_t dot = str_find(name, STR("."));
    if (dot < name.len) {
        name = str_slice(name, dot + 1, name.len);
    }
    if (name.len >= 2 && name.ptr[0] == '"' && name.ptr[name.len - 1] == '"') {
        name = str_slice(name, 1, name.len - 2);
    }
    return name;
}

// "COPY public.account (id, user_id, ...) FROM stdin;"
STATUS static enum status import_header(str line, struct import_copy *c, struct error *err) {
    *c = (struct import_copy){};
    str rest = str_slice(line, 5, line.len);
    size_t open = str_find(rest, STR(" ("));
    size_t close = str_find(rest, STR(") FROM stdin;"));
    if (open >= rest.len || close >= rest.len || close < open) {
        error_set(err, "the dump's line \"%.*s\" isn't a COPY ... FROM stdin; header", (int)line.len, line.ptr);
        return status_failed;
    }
    c->table = import_unquote(str_slice(rest, 0, open));
    for (size_t i = 0; i < IMPORT_TABLE_COUNT; i++) {
        if (str_eq(c->table, str_from(import_tables[i].name))) {
            c->known = &import_tables[i];
            c->index = i;
        }
    }
    str list = str_slice(rest, open + 2, close - open - 2);
    while (list.len > 0) {
        size_t comma = str_find(list, STR(", "));
        if (c->column_count == IMPORT_MAX_COLUMNS) {
            error_set(err, "the dump's %.*s table has more than %u columns", (int)c->table.len, c->table.ptr,
                      IMPORT_MAX_COLUMNS);
            return status_failed;
        }
        c->columns[c->column_count++] = import_unquote(str_slice(list, 0, comma));
        list = comma < list.len ? str_slice(list, comma + 2, list.len) : (str){};
    }
    return status_ok;
}

static void import_split(str line, struct import_row *r) {
    r->count = 0;
    while (r->count < IMPORT_MAX_COLUMNS) {
        size_t tab = str_find(line, STR("\t"));
        r->fields[r->count++] = str_slice(line, 0, tab);
        if (tab >= line.len) {
            break;
        }
        line = str_slice(line, tab + 1, line.len);
    }
}

static bool import_column(const struct import_row *r, const char *name, str *raw) {
    str want = str_from(name);
    for (size_t i = 0; i < r->copy->column_count && i < r->count; i++) {
        if (str_eq(r->copy->columns[i], want)) {
            *raw = r->fields[i];
            return true;
        }
    }
    return false;
}

// A field of COPY's text format, unescaped into out (cleared first): \b \f \n \r \t \v, \ and
// one to three octal digits, \x and one or two hex digits, and any other character after a
// backslash as itself.
static void import_unescape(str raw, struct buf *out) {
    buf_clear(out);
    for (size_t i = 0; i < raw.len; i++) {
        char c = raw.ptr[i];
        if (c != '\\' || i + 1 == raw.len) {
            buf_put_byte(out, c);
            continue;
        }
        char e = raw.ptr[++i];
        switch (e) {
        case 'b': buf_put_byte(out, '\b'); break;
        case 'f': buf_put_byte(out, '\f'); break;
        case 'n': buf_put_byte(out, '\n'); break;
        case 'r': buf_put_byte(out, '\r'); break;
        case 't': buf_put_byte(out, '\t'); break;
        case 'v': buf_put_byte(out, '\v'); break;
        case 'x': {
            int v = 0;
            size_t n = 0;
            while (n < 2 && i + 1 < raw.len && hex_digit_value(raw.ptr[i + 1]) >= 0) {
                v = v * 16 + hex_digit_value(raw.ptr[++i]);
                n++;
            }
            buf_put_byte(out, n > 0 ? (char)v : 'x');
            break;
        }
        default:
            if (e >= '0' && e <= '7') {
                int v = e - '0';
                for (size_t n = 1; n < 3 && i + 1 < raw.len && raw.ptr[i + 1] >= '0' && raw.ptr[i + 1] <= '7'; n++) {
                    v = v * 8 + (raw.ptr[++i] - '0');
                }
                buf_put_byte(out, (char)v);
            } else {
                buf_put_byte(out, e);
            }
        }
    }
}

// ---- one field, typed

struct import_field {
    struct import_row *row;
    struct buf text;
    struct error *err;
};

// A column's text, a copy the message's lang_clear frees: empty for NULL.
static str import_text(struct import_field *f, const char *column) {
    str raw = {};
    if (!import_column(f->row, column, &raw) || str_eq(raw, STR("\\N"))) {
        return (str){};
    }
    import_unescape(raw, &f->text);
    return lang_str_copy(alloc_heap(), buf_str(&f->text));
}

static bool import_is_null(struct import_field *f, const char *column) {
    str raw = {};
    return !import_column(f->row, column, &raw) || str_eq(raw, STR("\\N"));
}

static bool import_bool(struct import_field *f, const char *column) {
    str raw = {};
    return import_column(f->row, column, &raw) && str_eq(raw, STR("t"));
}

STATUS static enum status import_fail(struct import_field *f, const char *column, const char *what) {
    error_set(f->err, "the dump's %.*s row %.*s: %s %s", (int)f->row->copy->table.len, f->row->copy->table.ptr,
              (int)f->row->id.len, f->row->id.ptr, column, what);
    return status_failed;
}

static bool import_digits(str s, size_t at, size_t n, int64_t *out) {
    if (at + n > s.len) {
        return false;
    }
    int64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s.ptr[at + i];
        if (c < '0' || c > '9') {
            return false;
        }
        v = v * 10 + (c - '0');
    }
    *out = v;
    return true;
}

// A timestamp as Postgres writes one, "2026-05-01 12:34:56.123456", with an offset ("+00",
// "-07:30") when the column has a time zone, into ms since 1970 UTC; 0 for NULL. A column without
// one holds UTC, as the TypeScript service wrote it.
STATUS static enum status import_ms(struct import_field *f, const char *column, int64_t *ms) {
    *ms = 0;
    if (import_is_null(f, column)) {
        return status_ok;
    }
    str raw = {};
    (void)import_column(f->row, column, &raw);
    int64_t y = 0;
    int64_t mo = 0;
    int64_t d = 0;
    int64_t h = 0;
    int64_t mi = 0;
    int64_t s = 0;
    if (!import_digits(raw, 0, 4, &y) || raw.len < 19 || raw.ptr[4] != '-' || !import_digits(raw, 5, 2, &mo) ||
        raw.ptr[7] != '-' || !import_digits(raw, 8, 2, &d) || (raw.ptr[10] != ' ' && raw.ptr[10] != 'T') ||
        !import_digits(raw, 11, 2, &h) || raw.ptr[13] != ':' || !import_digits(raw, 14, 2, &mi) ||
        raw.ptr[16] != ':' || !import_digits(raw, 17, 2, &s) || mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 ||
        mi > 59 || s > 60) {
        return import_fail(f, column, "isn't a timestamp");
    }
    size_t at = 19;
    int64_t frac_ms = 0;
    if (at < raw.len && raw.ptr[at] == '.') {
        at++;
        int64_t scale = 100;
        while (at < raw.len && raw.ptr[at] >= '0' && raw.ptr[at] <= '9') {
            frac_ms += (raw.ptr[at] - '0') * scale;
            scale /= 10;
            at++;
        }
    }
    int64_t offset_s = 0;
    if (at < raw.len && (raw.ptr[at] == '+' || raw.ptr[at] == '-')) {
        int64_t sign = raw.ptr[at] == '-' ? -1 : 1;
        int64_t oh = 0;
        int64_t om = 0;
        if (!import_digits(raw, at + 1, 2, &oh)) {
            return import_fail(f, column, "has an offset that isn't +HH");
        }
        at += 3;
        if (at < raw.len && raw.ptr[at] == ':') {
            if (!import_digits(raw, at + 1, 2, &om)) {
                return import_fail(f, column, "has an offset that isn't +HH:MM");
            }
            at += 3;
        }
        offset_s = sign * (oh * 3600 + om * 60);
    }
    if (at != raw.len) {
        return import_fail(f, column, "has more after its timestamp");
    }
    int64_t secs = date_days(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - offset_s;
    *ms = secs * 1000 + frac_ms;
    return status_ok;
}

STATUS static enum status import_i32(struct import_field *f, const char *column, int32_t *out) {
    *out = 0;
    if (import_is_null(f, column)) {
        return status_ok;
    }
    str raw = {};
    (void)import_column(f->row, column, &raw);
    int64_t v = 0;
    bool negative = raw.len > 0 && raw.ptr[0] == '-';
    str digits = negative ? str_slice(raw, 1, raw.len) : raw;
    if (digits.len == 0 || digits.len > 10 || !import_digits(digits, 0, digits.len, &v) ||
        (negative ? -v < INT32_MIN : v > INT32_MAX)) {
        return import_fail(f, column, "isn't a 32-bit integer");
    }
    *out = (int32_t)(negative ? -v : v);
    return status_ok;
}

// A jsonb array of strings, each pushed onto list; nothing for NULL.
STATUS static enum status import_strs(struct import_field *f, const char *column, struct lang_strs *list) {
    if (import_is_null(f, column)) {
        return status_ok;
    }
    str raw = {};
    (void)import_column(f->row, column, &raw);
    import_unescape(raw, &f->text);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)f->text.ptr, f->text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    if (!yyjson_is_arr(root)) {
        yyjson_doc_free(doc);
        return import_fail(f, column, "isn't a JSON array");
    }
    yyjson_arr_iter it;
    yyjson_arr_iter_init(root, &it);
    for (yyjson_val *v = yyjson_arr_iter_next(&it); v != nullptr; v = yyjson_arr_iter_next(&it)) {
        if (!yyjson_is_str(v)) {
            yyjson_doc_free(doc);
            return import_fail(f, column, "holds an item that isn't a string");
        }
        lang_strs_push(alloc_heap(), list, (str){yyjson_get_str(v), yyjson_get_len(v)});
    }
    yyjson_doc_free(doc);
    return status_ok;
}

// ---- records

// The columns each carried table must have: the dump's schema is the TypeScript service's
// (src/db/schema.ts), and a column gone from it would otherwise import as empty without a word.
static const char *const import_user_columns[] = {"id", "email", "name", "email_verified", "image",
                                                  "role", "apps", "created_at", "updated_at", nullptr};
static const char *const import_account_columns[] = {"id", "user_id", "account_id", "provider_id", "scope",
                                                     "password", "created_at", "updated_at", nullptr};
static const char *const import_device_columns[] = {"id", "user_id", "name", "public_key_jwk", "created_at",
                                                    "last_used_at", "revoked_at", nullptr};
static const char *const import_client_columns[] = {
    "id", "client_id", "client_secret", "disabled", "skip_consent", "enable_end_session", "subject_type", "scopes",
    "user_id", "created_at", "updated_at", "name", "uri", "icon", "contacts", "tos", "policy", "software_id",
    "software_version", "software_statement", "redirect_uris", "post_logout_redirect_uris",
    "token_endpoint_auth_method", "grant_types", "response_types", "public", "type", "require_pkce", "reference_id",
    "metadata", nullptr};
static const char *const import_origin_columns[] = {"id", "project", "wildcard", "created_at", "updated_at",
                                                    nullptr};
static const char *const import_cli_columns[] = {
    "id", "device_code_hash", "user_code_hash", "exchange_code_hash", "client_name", "redirect_uri", "state",
    "code_challenge", "code_challenge_method", "status", "approved_by_user_id", "approved_by_email", "created_at",
    "expires_at", "approved_at", "consumed_at", nullptr};
static const char *const import_grant_columns[] = {
    "id", "machine_subject", "device_name", "session", "reason", "minutes", "status", "created_at",
    "request_expires_at", "decided_at", "decided_by_email", "grant_expires_at", "revoked_at", "last_token_at",
    "token_count", nullptr};
static const char *const import_break_glass_columns[] = {
    "id", "machine_subject", "device_name", "session", "reason", "minutes", "status", "created_at",
    "request_expires_at", "decided_at", "decided_by_email", "grant_expires_at", "revoked_at", "last_token_at",
    "token_count", "scope", nullptr};
static const char *const import_agent_columns[] = {
    "id", "machine_subject", "pc_device", "agent_name", "public_key_jwk", "status", "created_at",
    "request_expires_at", "decided_at", "decided_by_email", "device_id", nullptr};
static const char *const import_jwks_columns[] = {"id", "public_key", nullptr};

static const char *const *import_columns_of(str table) {
    static const struct {
        const char *table;
        const char *const *columns;
    } all[] = {
        {"user", import_user_columns},
        {"account", import_account_columns},
        {"device", import_device_columns},
        {"oauth_client", import_client_columns},
        {"managed_origin", import_origin_columns},
        {"cli_device_grant", import_cli_columns},
        {"azure_access_grant", import_grant_columns},
        {"break_glass_grant", import_break_glass_columns},
        {"agent_device_request", import_agent_columns},
        {"jwks", import_jwks_columns},
    };
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        if (str_eq(table, str_from(all[i].table))) {
            return all[i].columns;
        }
    }
    return nullptr;
}

STATUS static enum status import_check_columns(const struct import_copy *c, struct error *err) {
    const char *const *want = import_columns_of(c->table);
    for (size_t i = 0; want != nullptr && want[i] != nullptr; i++) {
        bool found = false;
        for (size_t j = 0; j < c->column_count; j++) {
            found = found || str_eq(c->columns[j], str_from(want[i]));
        }
        if (!found) {
            error_set(err, "the dump's %.*s table has no column %s, which the import carries", (int)c->table.len,
                      c->table.ptr, want[i]);
            return status_failed;
        }
    }
    return status_ok;
}

STATUS static enum status import_put(struct import_run *run, enum auth_record r, str key, const void *msg,
                                     struct error *err) {
    struct auth_store_put put = {.record = r, .key = key, .version = 0, .msg = msg};
    enum house_result result = HOUSE_DONE;
    struct buf why;
    buf_init(&why, alloc_heap());
    enum status st = auth_store_change(run->store, &put, 1, &result, &why, err);
    if (st == status_ok && result != HOUSE_DONE) {
        str type = auth_record_type(r);
        error_set(err, "the store refused %.*s %.*s%s: %.*s", (int)type.len, type.ptr, (int)key.len, key.ptr,
                  result == HOUSE_STALE ? " (the dump holds its key twice)" : "", (int)why.len, why.ptr);
        st = status_failed;
    }
    buf_drop(&why);
    if (st == status_ok) {
        run->counts->carried[r]++;
    }
    return st;
}

STATUS static enum status import_user(struct import_run *run, struct import_field *f) {
    struct auth_rec_user m = {
        .email = import_text(f, "email"),
        .name = import_text(f, "name"),
        .email_verified = import_bool(f, "email_verified"),
        .image = import_text(f, "image"),
        .role = import_text(f, "role"),
        .apps = import_text(f, "apps"),
    };
    enum status st = import_ms(f, "created_at", &m.created_ms);
    st = st == status_ok ? import_ms(f, "updated_at", &m.updated_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_user, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_user_desc, &m);
    return st;
}

STATUS static enum status import_account(struct import_run *run, struct import_field *f) {
    if (!import_is_null(f, "password")) {
        return import_fail(f, "password", "is set: the cloud signs in only through Microsoft and Google");
    }
    struct auth_rec_account m = {
        .user = import_text(f, "user_id"),
        .provider = import_text(f, "provider_id"),
        .account = import_text(f, "account_id"),
        .scope = import_text(f, "scope"),
    };
    enum status st = status_ok;
    if (!str_eq(m.provider, STR("microsoft")) && !str_eq(m.provider, STR("google"))) {
        st = import_fail(f, "provider_id", "isn't microsoft or google");
    }
    st = st == status_ok ? import_ms(f, "created_at", &m.created_ms) : st;
    st = st == status_ok ? import_ms(f, "updated_at", &m.updated_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_account, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_account_desc, &m);
    return st;
}

STATUS static enum status import_device(struct import_run *run, struct import_field *f) {
    struct auth_rec_device m = {
        .user = import_text(f, "user_id"),
        .name = import_text(f, "name"),
        .public_key_jwk = import_text(f, "public_key_jwk"),
    };
    enum status st = import_ms(f, "created_at", &m.created_ms);
    st = st == status_ok ? import_ms(f, "last_used_at", &m.last_used_ms) : st;
    st = st == status_ok ? import_ms(f, "revoked_at", &m.revoked_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_device, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_device_desc, &m);
    return st;
}

STATUS static enum status import_client(struct import_run *run, struct import_field *f) {
    struct auth_rec_oauth_client m = {
        .id = import_text(f, "id"),
        .client_secret = import_text(f, "client_secret"),
        .disabled = import_bool(f, "disabled"),
        .skip_consent = import_bool(f, "skip_consent"),
        .enable_end_session = import_bool(f, "enable_end_session"),
        .subject_type = import_text(f, "subject_type"),
        .user = import_text(f, "user_id"),
        .name = import_text(f, "name"),
        .uri = import_text(f, "uri"),
        .icon = import_text(f, "icon"),
        .tos = import_text(f, "tos"),
        .policy = import_text(f, "policy"),
        .software_id = import_text(f, "software_id"),
        .software_version = import_text(f, "software_version"),
        .software_statement = import_text(f, "software_statement"),
        .token_endpoint_auth_method = import_text(f, "token_endpoint_auth_method"),
        .public = import_bool(f, "public"),
        .type = import_text(f, "type"),
        .require_pkce = import_bool(f, "require_pkce"),
        .reference_id = import_text(f, "reference_id"),
        .metadata = import_text(f, "metadata"),
    };
    str client_id = import_text(f, "client_id");
    enum status st = client_id.len > 0 ? status_ok : import_fail(f, "client_id", "is empty");
    st = st == status_ok ? import_strs(f, "scopes", &m.scopes) : st;
    st = st == status_ok ? import_strs(f, "contacts", &m.contacts) : st;
    st = st == status_ok ? import_strs(f, "redirect_uris", &m.redirect_uris) : st;
    st = st == status_ok ? import_strs(f, "post_logout_redirect_uris", &m.post_logout_redirect_uris) : st;
    st = st == status_ok ? import_strs(f, "grant_types", &m.grant_types) : st;
    st = st == status_ok ? import_strs(f, "response_types", &m.response_types) : st;
    st = st == status_ok ? import_ms(f, "created_at", &m.created_ms) : st;
    st = st == status_ok ? import_ms(f, "updated_at", &m.updated_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_oauth_client, client_id, &m, f->err) : st;
    lang_str_drop(alloc_heap(), &client_id);
    lang_clear(alloc_heap(), &auth_rec_oauth_client_desc, &m);
    return st;
}

STATUS static enum status import_origin(struct import_run *run, struct import_field *f) {
    struct auth_rec_managed_origin m = {
        .project = import_text(f, "project"),
        .wildcard = import_text(f, "wildcard"),
    };
    enum status st = import_ms(f, "created_at", &m.created_ms);
    st = st == status_ok ? import_ms(f, "updated_at", &m.updated_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_managed_origin, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_managed_origin_desc, &m);
    return st;
}

STATUS static enum status import_cli(struct import_run *run, struct import_field *f) {
    struct auth_rec_cli_grant m = {
        .device_code_hash = import_text(f, "device_code_hash"),
        .user_code_hash = import_text(f, "user_code_hash"),
        .exchange_code_hash = import_text(f, "exchange_code_hash"),
        .client_name = import_text(f, "client_name"),
        .redirect_uri = import_text(f, "redirect_uri"),
        .state = import_text(f, "state"),
        .code_challenge = import_text(f, "code_challenge"),
        .code_challenge_method = import_text(f, "code_challenge_method"),
        .status = import_text(f, "status"),
        .approved_by_user = import_text(f, "approved_by_user_id"),
        .approved_by_email = import_text(f, "approved_by_email"),
    };
    enum status st = import_ms(f, "created_at", &m.created_ms);
    st = st == status_ok ? import_ms(f, "expires_at", &m.expires_ms) : st;
    st = st == status_ok ? import_ms(f, "approved_at", &m.approved_ms) : st;
    st = st == status_ok ? import_ms(f, "consumed_at", &m.consumed_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_cli_grant, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_cli_grant_desc, &m);
    return st;
}

// An Azure or a break-glass grant: the same record, a break-glass one with its scope.
STATUS static enum status import_grant(struct import_run *run, struct import_field *f, enum auth_record r) {
    struct auth_rec_access_grant m = {
        .machine_subject = import_text(f, "machine_subject"),
        .device_name = import_text(f, "device_name"),
        .session = import_text(f, "session"),
        .reason = import_text(f, "reason"),
        .status = import_text(f, "status"),
        .decided_by_email = import_text(f, "decided_by_email"),
        .scope = r == auth_record_break_glass_grant ? import_text(f, "scope") : (str){},
    };
    enum status st = import_i32(f, "minutes", &m.minutes);
    st = st == status_ok ? import_i32(f, "token_count", &m.token_count) : st;
    st = st == status_ok ? import_ms(f, "created_at", &m.created_ms) : st;
    st = st == status_ok ? import_ms(f, "request_expires_at", &m.request_expires_ms) : st;
    st = st == status_ok ? import_ms(f, "decided_at", &m.decided_ms) : st;
    st = st == status_ok ? import_ms(f, "grant_expires_at", &m.grant_expires_ms) : st;
    st = st == status_ok ? import_ms(f, "revoked_at", &m.revoked_ms) : st;
    st = st == status_ok ? import_ms(f, "last_token_at", &m.last_token_ms) : st;
    st = st == status_ok ? import_put(run, r, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_access_grant_desc, &m);
    return st;
}

STATUS static enum status import_agent(struct import_run *run, struct import_field *f) {
    struct auth_rec_agent_device_request m = {
        .machine_subject = import_text(f, "machine_subject"),
        .pc_device = import_text(f, "pc_device"),
        .agent_name = import_text(f, "agent_name"),
        .public_key_jwk = import_text(f, "public_key_jwk"),
        .status = import_text(f, "status"),
        .decided_by_email = import_text(f, "decided_by_email"),
        .device = import_text(f, "device_id"),
    };
    enum status st = import_ms(f, "created_at", &m.created_ms);
    st = st == status_ok ? import_ms(f, "request_expires_at", &m.request_expires_ms) : st;
    st = st == status_ok ? import_ms(f, "decided_at", &m.decided_ms) : st;
    st = st == status_ok ? import_put(run, auth_record_agent_device_request, f->row->id, &m, f->err) : st;
    lang_clear(alloc_heap(), &auth_rec_agent_device_request_desc, &m);
    return st;
}

// A jwks row's public half, as one of the config's previous_keys: its id is the kid the TypeScript
// service published it under. Only id and public_key are read.
STATUS static enum status import_key(struct import_run *run, struct import_field *f) {
    str raw = {};
    (void)import_column(f->row, "public_key", &raw);
    import_unescape(raw, &f->text);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_doc *doc = yyjson_read_opts((char *)f->text.ptr, f->text.len, YYJSON_READ_NOFLAG, &alc, nullptr);
    yyjson_val *root = doc != nullptr ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val *kty = yyjson_obj_get(root, "kty");
    yyjson_val *n = yyjson_obj_get(root, "n");
    yyjson_val *e = yyjson_obj_get(root, "e");
    enum status st = status_ok;
    if (!yyjson_is_obj(root)) {
        st = import_fail(f, "public_key", "isn't a JSON object");
    } else if (!yyjson_is_str(kty) || strcmp(yyjson_get_str(kty), "RSA") != 0) {
        st = import_fail(f, "public_key", "isn't an RSA key, and the TypeScript service signs with RS256");
    } else if (!yyjson_is_str(n) || !yyjson_is_str(e) || yyjson_get_len(n) == 0 || yyjson_get_len(e) == 0) {
        st = import_fail(f, "public_key", "has no n or e");
    }
    if (st == status_ok) {
        buf_put_byte(run->previous_keys, run->keys == 0 ? '[' : ',');
        struct auth_json j;
        auth_json_begin(&j, run->previous_keys);
        auth_json_str(&j, "kty", STR("RSA"));
        auth_json_str(&j, "kid", f->row->id);
        auth_json_str(&j, "n", (str){yyjson_get_str(n), yyjson_get_len(n)});
        auth_json_str(&j, "e", (str){yyjson_get_str(e), yyjson_get_len(e)});
        auth_json_end(&j);
        run->keys++;
        run->counts->previous_keys++;
    }
    yyjson_doc_free(doc);
    return st;
}

STATUS static enum status import_one(struct import_run *run, struct import_row *row, struct error *err) {
    struct import_field f = {.row = row, .err = err};
    buf_init(&f.text, alloc_heap());
    str raw_id = {};
    (void)import_column(row, "id", &raw_id);
    struct buf id;
    buf_init(&id, alloc_heap());
    import_unescape(raw_id, &id);
    row->id = buf_str(&id);
    enum status st = status_ok;
    str t = row->copy->table;
    if (row->id.len == 0) {
        st = import_fail(&f, "id", "is empty");
    } else if (str_eq(t, STR("user"))) {
        st = import_user(run, &f);
    } else if (str_eq(t, STR("account"))) {
        st = import_account(run, &f);
    } else if (str_eq(t, STR("device"))) {
        st = import_device(run, &f);
    } else if (str_eq(t, STR("oauth_client"))) {
        st = import_client(run, &f);
    } else if (str_eq(t, STR("managed_origin"))) {
        st = import_origin(run, &f);
    } else if (str_eq(t, STR("cli_device_grant"))) {
        st = import_cli(run, &f);
    } else if (str_eq(t, STR("azure_access_grant"))) {
        st = import_grant(run, &f, auth_record_azure_grant);
    } else if (str_eq(t, STR("break_glass_grant"))) {
        st = import_grant(run, &f, auth_record_break_glass_grant);
    } else if (str_eq(t, STR("agent_device_request"))) {
        st = import_agent(run, &f);
    } else if (str_eq(t, STR("jwks"))) {
        st = import_key(run, &f);
    }
    buf_drop(&id);
    buf_drop(&f.text);
    return st;
}

static bool import_any(void *ctx, str key, uint64_t version, const void *msg) {
    (void)key;
    (void)version;
    (void)msg;
    *(bool *)ctx = true;
    return false;
}

STATUS enum status auth_import(struct auth_store *store, str dump, struct buf *previous_keys,
                               struct auth_import_counts *counts, struct error *err) {
    *counts = (struct auth_import_counts){};
    for (uint32_t r = 0; r < AUTH_RECORD_COUNT; r++) {
        bool any = false;
        if (auth_store_each(store, (enum auth_record)r, STR(""), import_any, &any, err) != status_ok) {
            return status_failed;
        }
        if (any) {
            str type = auth_record_type((enum auth_record)r);
            error_set(err, "the store already holds %.*s records: the import goes into an empty store, once",
                      (int)type.len, type.ptr);
            return status_failed;
        }
    }
    struct import_run run = {.store = store, .counts = counts, .previous_keys = previous_keys};
    struct import_copy copy;
    bool in_copy = false;
    struct import_row row;
    str rest = dump;
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        rest = nl < rest.len ? str_slice(rest, nl + 1, rest.len) : (str){};
        if (line.len > 0 && line.ptr[line.len - 1] == '\r') {
            line = str_slice(line, 0, line.len - 1);
        }
        if (!in_copy) {
            if (str_starts_with(line, STR("COPY "))) {
                if (import_header(line, &copy, err) != status_ok || import_check_columns(&copy, err) != status_ok) {
                    return status_failed;
                }
                in_copy = true;
            }
            continue;
        }
        if (str_eq(line, STR("\\."))) {
            in_copy = false;
            continue;
        }
        if (copy.known == nullptr) {
            error_set(err, "the dump's %.*s table has rows, and the import neither carries it nor knows to drop it",
                      (int)copy.table.len, copy.table.ptr);
            return status_failed;
        }
        if (copy.known->kind == import_drop) {
            counts->dropped[copy.index]++;
            continue;
        }
        row = (struct import_row){.copy = &copy};
        import_split(line, &row);
        if (row.count != copy.column_count) {
            error_set(err, "the dump's %.*s table has a row of %zu fields for %zu columns", (int)copy.table.len,
                      copy.table.ptr, row.count, copy.column_count);
            return status_failed;
        }
        if (import_one(&run, &row, err) != status_ok) {
            return status_failed;
        }
    }
    if (in_copy) {
        error_set(err, "the dump ends inside the %.*s table's rows", (int)copy.table.len, copy.table.ptr);
        return status_failed;
    }
    buf_put(previous_keys, run.keys == 0 ? STR("[]") : STR("]"));
    return status_ok;
}

void auth_import_summary(const struct auth_import_counts *c, struct buf *out) {
    for (uint32_t r = 0; r < AUTH_RECORD_COUNT; r++) {
        str type = auth_record_type((enum auth_record)r);
        buf_put(out, r == 0 ? STR("carried: ") : STR(", "));
        buf_put(out, type);
        buf_put_byte(out, ' ');
        buf_format(out, "%u", c->carried[r]);
    }
    buf_put(out, STR("; previous keys "));
    buf_format(out, "%u", c->previous_keys);
    buf_put(out, STR("; dropped:"));
    bool any = false;
    for (size_t i = 0; i < IMPORT_TABLE_COUNT; i++) {
        if (import_tables[i].kind == import_drop && c->dropped[i] > 0) {
            buf_put(out, any ? STR(", ") : STR(" "));
            buf_put(out, str_from(import_tables[i].name));
            buf_put_byte(out, ' ');
            buf_format(out, "%u", c->dropped[i]);
            any = true;
        }
    }
    if (!any) {
        buf_put(out, STR(" none"));
    }
}

// The store's folder, before the store is opened (which writes its files): missing or empty, or
// the import is refused with nothing written.
STATUS static enum status import_store_empty(str dir, struct error *err) {
    struct platform_buf_list names;
    platform_buf_list_init(&names, alloc_heap());
    enum status st = platform_dir_list(dir, &names, err);
    if (st == status_ok && names.len > 0) {
        error_set(err,
                  "the store's folder %.*s already holds files: the import goes into an empty store, once (import "
                  "into a new folder, and put it in the store's place when the import succeeds)",
                  (int)dir.len, dir.ptr);
        st = status_failed;
    }
    platform_buf_list_drop(&names);
    return st;
}

STATUS enum status auth_cmd_import(const str *args, size_t count, struct error *err) {
    static const char usage[] = "import --dump FILE --store DIR --previous-keys FILE";
    str dump_path = {};
    str store_dir = {};
    str keys_path = {};
    if (count % 2 != 0) {
        error_set(err, "%s", usage);
        return status_failed;
    }
    for (size_t i = 0; i < count; i += 2) {
        if (str_eq(args[i], STR("--dump"))) {
            dump_path = args[i + 1];
        } else if (str_eq(args[i], STR("--store"))) {
            store_dir = args[i + 1];
        } else if (str_eq(args[i], STR("--previous-keys"))) {
            keys_path = args[i + 1];
        } else {
            error_set(err, "%s", usage);
            return status_failed;
        }
    }
    if (dump_path.len == 0 || store_dir.len == 0 || keys_path.len == 0) {
        error_set(err, "%s", usage);
        return status_failed;
    }
    if (import_store_empty(store_dir, err) != status_ok) {
        return status_failed;
    }
    struct buf dump;
    buf_init(&dump, alloc_heap());
    if (platform_file_read(dump_path, &dump, err) != status_ok) {
        buf_drop(&dump);
        return status_failed;
    }
    struct auth_store *store = nullptr;
    enum status st = auth_store_open(alloc_heap(), store_dir, &store, err);
    struct buf keys;
    buf_init(&keys, alloc_heap());
    struct auth_import_counts counts;
    if (st == status_ok) {
        st = auth_import(store, buf_str(&dump), &keys, &counts, err);
        auth_store_close(store);
    }
    if (st == status_ok) {
        buf_put_byte(&keys, '\n');
        st = platform_file_write(keys_path, buf_str(&keys), err);
    }
    if (st == status_ok) {
        struct buf line;
        buf_init(&line, alloc_heap());
        buf_put(&line, STR("import: "));
        auth_import_summary(&counts, &line);
        platform_stdout_line(buf_str(&line));
        buf_drop(&line);
    }
    buf_drop(&keys);
    buf_drop(&dump);
    return st;
}
