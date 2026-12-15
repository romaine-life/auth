// auth's store (ORD-1174): its records on the house's records layer, run by a house_host of one
// member over a folder (kb auth-one-c-program-two-deployments). In the cloud that folder is on a
// volume and the member is the whole house; at home, after birth, the same records are on the
// house's one log. Each record type is a message of gen/auth/records.proto, declared with its
// schema so the house's generic view shows it, and its bytes are the language's encoding of it.
//
// Reads are of this member's copy, taken on the host's thread and decoded on the caller's. A
// change is one batch, done whole or not at all, naming the version each record was read at.
#include "auth_internal.h"

#include <house.h>
#include <string.h>

#include "auth/records.h"
#include "auth/records.inc"

#define AUTH_APP "auth"

static const struct {
    const char *type;
    const struct lang_desc *desc;
} records[AUTH_RECORD_COUNT] = {
    [auth_record_user] = {"auth.user", &auth_rec_user_desc},
    [auth_record_account] = {"auth.account", &auth_rec_account_desc},
    [auth_record_device] = {"auth.device", &auth_rec_device_desc},
    [auth_record_oauth_client] = {"auth.oauth-client", &auth_rec_oauth_client_desc},
    [auth_record_managed_origin] = {"auth.managed-origin", &auth_rec_managed_origin_desc},
    [auth_record_cli_grant] = {"auth.cli-grant", &auth_rec_cli_grant_desc},
    [auth_record_azure_grant] = {"auth.azure-grant", &auth_rec_access_grant_desc},
    [auth_record_break_glass_grant] = {"auth.break-glass-grant", &auth_rec_access_grant_desc},
    [auth_record_agent_device_request] = {"auth.agent-device-request", &auth_rec_agent_device_request_desc},
    [auth_record_session] = {"auth.session", &auth_rec_session_desc},
    [auth_record_sign_in] = {"auth.sign-in", &auth_rec_sign_in_desc},
    [auth_record_pc_code] = {"auth.pc-code", &auth_rec_pc_code_desc},
    [auth_record_user_login] = {"auth.user-login", &auth_rec_user_login_desc},
    [auth_record_oauth_code] = {"auth.oauth-code", &auth_rec_oauth_code_desc},
    [auth_record_oauth_access] = {"auth.oauth-access", &auth_rec_oauth_access_desc},
    [auth_record_oauth_refresh] = {"auth.oauth-refresh", &auth_rec_oauth_refresh_desc},
    [auth_record_owner_vouch] = {"auth.owner-vouch", &auth_rec_owner_vouch_desc},
};

str auth_record_type(enum auth_record r) {
    if ((size_t)r >= AUTH_RECORD_COUNT) {
        fault("auth: record %d", (int)r);
    }
    return str_from(records[r].type);
}

const struct lang_desc *auth_record_desc(enum auth_record r) {
    if ((size_t)r >= AUTH_RECORD_COUNT) {
        fault("auth: record %d", (int)r);
    }
    return records[r].desc;
}

// --- A record type's schema, from its descriptor ------------------------------------------------
//
// As ix/work-items reads its own (src/schema.c): the messages and enums a descriptor reaches, root
// first, each once, as house fields.

enum { REACH_MAX = 64 };

struct reach {
    const struct lang_desc *messages[REACH_MAX];
    const struct lang_enum *enums[REACH_MAX];
    uint32_t message_count;
    uint32_t enum_count;
};

static uint32_t message_at(struct reach *r, const struct lang_desc *d) {
    for (uint32_t i = 0; i < r->message_count; i++) {
        if (r->messages[i] == d) {
            return i;
        }
    }
    if (r->message_count == REACH_MAX) {
        fault("auth: a record reaches more than %d messages", REACH_MAX);
    }
    r->messages[r->message_count] = d;
    return r->message_count++;
}

static uint32_t enum_at(struct reach *r, const struct lang_enum *e) {
    for (uint32_t i = 0; i < r->enum_count; i++) {
        if (r->enums[i] == e) {
            return i;
        }
    }
    if (r->enum_count == REACH_MAX) {
        fault("auth: a record reaches more than %d enums", REACH_MAX);
    }
    r->enums[r->enum_count] = e;
    return r->enum_count++;
}

static enum house_kind kind_of(enum lang_kind k) {
    switch (k) {
    case lang_kind_bool:
        return HOUSE_KIND_BOOL;
    case lang_kind_string:
        return HOUSE_KIND_STRING;
    case lang_kind_bytes:
        return HOUSE_KIND_BYTES;
    case lang_kind_int32:
        return HOUSE_KIND_INT32;
    case lang_kind_uint32:
        return HOUSE_KIND_UINT32;
    case lang_kind_int64:
        return HOUSE_KIND_INT64;
    case lang_kind_uint64:
        return HOUSE_KIND_UINT64;
    case lang_kind_double:
        return HOUSE_KIND_DOUBLE;
    case lang_kind_enum:
        return HOUSE_KIND_ENUM;
    case lang_kind_message:
        return HOUSE_KIND_MESSAGE;
    case lang_kind_map:
        return HOUSE_KIND_MAP;
    }
    fault("auth: a field of kind %d", (int)k);
}

struct schema {
    struct house_schema schema;
    struct house_message *messages;
    struct house_field *fields;
    struct house_enum *enums;
    struct house_enum_value *values;
    uint32_t field_count, value_count;
};

static void schema_of(struct allocator *a, const struct lang_desc *d, struct schema *out) {
    *out = (struct schema){};
    struct reach r = {};
    (void)message_at(&r, d);
    uint32_t fields = 0;
    for (uint32_t i = 0; i < r.message_count; i++) {
        const struct lang_desc *m = r.messages[i];
        for (size_t j = 0; j < m->field_count; j++) {
            if (m->fields[j].kind == lang_kind_message) {
                (void)message_at(&r, m->fields[j].message);
            } else if (m->fields[j].kind == lang_kind_enum) {
                (void)enum_at(&r, m->fields[j].enumeration);
            }
        }
        fields += (uint32_t)m->field_count;
    }
    uint32_t values = 0;
    for (uint32_t i = 0; i < r.enum_count; i++) {
        values += (uint32_t)r.enums[i]->count;
    }
    out->field_count = fields == 0 ? 1 : fields;
    out->value_count = values == 0 ? 1 : values;
    out->messages = ALLOC_ZEROED(a, struct house_message, r.message_count);
    out->fields = ALLOC_ZEROED(a, struct house_field, out->field_count);
    out->enums = ALLOC_ZEROED(a, struct house_enum, r.enum_count == 0 ? 1 : r.enum_count);
    out->values = ALLOC_ZEROED(a, struct house_enum_value, out->value_count);
    uint32_t f = 0;
    for (uint32_t i = 0; i < r.message_count; i++) {
        const struct lang_desc *m = r.messages[i];
        out->messages[i] = (struct house_message){
            .name = str_from(m->name), .fields = &out->fields[f], .count = (uint32_t)m->field_count};
        for (size_t j = 0; j < m->field_count; j++) {
            const struct lang_field_desc *fd = &m->fields[j];
            struct house_field *hf = &out->fields[f++];
            *hf = (struct house_field){.number = fd->number,
                                       .name = str_from(fd->name),
                                       .kind = kind_of(fd->kind),
                                       .repeated = fd->label == lang_label_repeated};
            if (fd->kind == lang_kind_message) {
                hf->of = message_at(&r, fd->message);
            } else if (fd->kind == lang_kind_enum) {
                hf->of = enum_at(&r, fd->enumeration);
            }
        }
    }
    uint32_t v = 0;
    for (uint32_t i = 0; i < r.enum_count; i++) {
        const struct lang_enum *e = r.enums[i];
        out->enums[i] = (struct house_enum){.name = str_from(e->name), .values = &out->values[v], .count = (uint32_t)e->count};
        for (size_t j = 0; j < e->count; j++) {
            out->values[v++] = (struct house_enum_value){.number = e->values[j].number, .name = str_from(e->values[j].name)};
        }
    }
    out->schema = (struct house_schema){
        .messages = out->messages, .message_count = r.message_count, .enums = out->enums, .enum_count = r.enum_count};
}

static void schema_drop(struct allocator *a, struct schema *s) {
    ALLOC_DROP(a, s->messages, s->schema.message_count);
    ALLOC_DROP(a, s->fields, s->field_count);
    ALLOC_DROP(a, s->enums, s->schema.enum_count == 0 ? 1 : s->schema.enum_count);
    ALLOC_DROP(a, s->values, s->value_count);
    *s = (struct schema){};
}

// --- Opening ------------------------------------------------------------------------------------

struct auth_store {
    struct allocator *a;
    struct buf dir;
    struct house_host *host;
};

STATUS static enum status declare_all(struct auth_store *s, struct error *err) {
    struct buf why;
    buf_init(&why, s->a);
    enum status st = status_ok;
    for (size_t i = 0; i < AUTH_RECORD_COUNT && st == status_ok; i++) {
        struct schema sc;
        schema_of(s->a, records[i].desc, &sc);
        const struct house_type t = {
            .name = str_from(records[i].type), .app = STR(AUTH_APP), .release = 1, .schema = sc.schema};
        struct house_outcome o;
        st = house_host_declare(s->host, &t, &o, &why, err);
        if (st == status_ok && o.result != HOUSE_DONE) {
            error_set(err, "the store refused %s: %.*s", records[i].type, (int)o.why.len, o.why.ptr);
            st = status_failed;
        }
        schema_drop(s->a, &sc);
    }
    buf_drop(&why);
    return st;
}

enum status auth_store_resume(struct auth_store *s, struct error *err) {
    struct house_host_options o = {.dir = buf_str(&s->dir)};
    static const uint32_t alone[] = {0};
    house_raft_options_default(&o.raft, 0, alone, 1);
    // A member alone waits for no one: it elects itself as soon as it has read its files, not after
    // the seconds a house of several machines allows for a missed heartbeat.
    o.raft.heartbeat = 20;
    o.raft.election_min = 50;
    o.raft.election_max = 100;
    if (house_host_start(s->a, &o, &s->host, err) != status_ok) {
        s->host = nullptr;
        return status_failed;
    }
    // Declared again at every start: the same schema is done at once, and one with fields added
    // (a later release of auth) is how they reach the log.
    if (declare_all(s, err) != status_ok) {
        auth_store_pause(s);
        return status_failed;
    }
    return status_ok;
}

void auth_store_pause(struct auth_store *s) {
    if (s->host != nullptr) {
        house_host_stop(s->host);
        s->host = nullptr;
    }
}

bool auth_store_paused(const struct auth_store *s) {
    return s->host == nullptr;
}

STATUS enum status auth_store_open(struct allocator *a, str dir, struct auth_store **out, struct error *err) {
    *out = nullptr;
    struct auth_store *s = ALLOC_ZEROED(a, struct auth_store, 1);
    s->a = a;
    buf_init(&s->dir, a);
    buf_put(&s->dir, dir);
    if (auth_store_resume(s, err) != status_ok) {
        auth_store_close(s);
        return status_failed;
    }
    *out = s;
    return status_ok;
}

void auth_store_close(struct auth_store *s) {
    if (s == nullptr) {
        return;
    }
    auth_store_pause(s);
    buf_drop(&s->dir);
    ALLOC_DROP(s->a, s, 1);
}

// --- Reading ------------------------------------------------------------------------------------

// One record's bytes, copied on the host's thread.
struct got {
    str type, key;
    bool found;
    uint64_t version;
    struct buf *bytes;
};

static void get_on(void *ctx, struct house_node *node) {
    struct got *g = ctx;
    struct house_item item;
    g->found = house_node_get(node, g->type, g->key, &item);
    if (g->found) {
        g->version = item.version;
        buf_put(g->bytes, item.bytes);
    }
}

STATUS static enum status decode(struct allocator *a, enum auth_record r, str key, str bytes, void *msg,
                                 struct error *err) {
    struct error why;
    if (lang_decode(a, records[r].desc, bytes, msg, &why) != status_ok) {
        // auth alone writes these, with this codec: bytes it can't read are a broken log.
        error_set(err, "the store's %s %.*s doesn't decode: %s", records[r].type, (int)key.len, key.ptr, why.text);
        return status_failed;
    }
    return status_ok;
}

enum status auth_store_get(struct auth_store *s, enum auth_record r, str key, void *msg, uint64_t *version,
                           bool *found, struct error *err) {
    lang_clear(s->a, auth_record_desc(r), msg);
    *version = 0;
    *found = false;
    struct buf bytes;
    buf_init(&bytes, s->a);
    struct got g = {.type = auth_record_type(r), .key = key, .bytes = &bytes};
    enum status st = house_host_call(s->host, get_on, &g, err);
    if (st == status_ok && g.found) {
        st = decode(s->a, r, key, buf_str(&bytes), msg, err);
        if (st == status_ok) {
            *version = g.version;
            *found = true;
        }
    }
    buf_drop(&bytes);
    return st;
}

// Every record of a type after a key, copied on the host's thread: keys and bytes end to end, with
// where each starts.
struct listed {
    struct buf text;
    struct listed_item {
        size_t key_at, key_len, bytes_at, bytes_len;
        uint64_t version;
    } *items;
    size_t len, cap;
    struct allocator *a;
    str type, after;
};

static bool list_one(void *ctx, const struct house_item *item) {
    struct listed *l = ctx;
    if (l->len == l->cap) {
        size_t cap = l->cap == 0 ? 16 : l->cap * 2;
        l->items = l->cap == 0 ? ALLOC(l->a, struct listed_item, cap) : ALLOC_RESIZE(l->a, l->items, l->cap, cap);
        l->cap = cap;
    }
    struct listed_item *it = &l->items[l->len++];
    it->version = item->version;
    it->key_at = l->text.len;
    it->key_len = item->key.len;
    buf_put(&l->text, item->key);
    it->bytes_at = l->text.len;
    it->bytes_len = item->bytes.len;
    buf_put(&l->text, item->bytes);
    return true;
}

static void list_on(void *ctx, struct house_node *node) {
    struct listed *l = ctx;
    house_node_list(node, l->type, l->after, list_one, l);
}

enum status auth_store_each(struct auth_store *s, enum auth_record r, str after,
                            bool (*each)(void *ctx, str key, uint64_t version, const void *msg), void *ctx,
                            struct error *err) {
    struct listed l = {.a = s->a, .type = auth_record_type(r), .after = after};
    buf_init(&l.text, s->a);
    enum status st = house_host_call(s->host, list_on, &l, err);
    void *msg = lang_new(s->a, auth_record_desc(r));
    for (size_t i = 0; st == status_ok && i < l.len; i++) {
        const struct listed_item *it = &l.items[i];
        str key = str_slice(buf_str(&l.text), it->key_at, it->key_len);
        lang_clear(s->a, auth_record_desc(r), msg);
        st = decode(s->a, r, key, str_slice(buf_str(&l.text), it->bytes_at, it->bytes_len), msg, err);
        if (st == status_ok && !each(ctx, key, it->version, msg)) {
            break;
        }
    }
    lang_free(s->a, auth_record_desc(r), msg);
    if (l.cap > 0) {
        ALLOC_DROP(s->a, l.items, l.cap);
    }
    buf_drop(&l.text);
    return st;
}

// --- Changing -----------------------------------------------------------------------------------

enum status auth_store_change(struct auth_store *s, const struct auth_store_put *puts, uint32_t count,
                              enum house_result *result, struct buf *why, struct error *err) {
    if (count == 0) {
        error_set(err, "the store was asked for an empty change");
        return status_failed;
    }
    struct house_put *hp = ALLOC_ZEROED(s->a, struct house_put, count);
    struct buf *bytes = ALLOC_ZEROED(s->a, struct buf, count);
    for (uint32_t i = 0; i < count; i++) {
        buf_init(&bytes[i], s->a);
        hp[i] = (struct house_put){.type = auth_record_type(puts[i].record),
                                   .key = puts[i].key,
                                   .version = puts[i].version,
                                   .remove = puts[i].msg == nullptr};
        if (puts[i].msg != nullptr) {
            lang_encode(auth_record_desc(puts[i].record), puts[i].msg, &bytes[i]);
            hp[i].bytes = buf_str(&bytes[i]);
        }
    }
    struct house_outcome o;
    buf_clear(why);
    enum status st = house_host_change(s->host, STR(AUTH_APP), hp, count, &o, why, err);
    if (st == status_ok) {
        *result = o.result;
    }
    for (uint32_t i = 0; i < count; i++) {
        buf_drop(&bytes[i]);
    }
    ALLOC_DROP(s->a, bytes, count);
    ALLOC_DROP(s->a, hp, count);
    return st;
}
