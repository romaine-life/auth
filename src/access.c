// An access file (include/auth_token.h): the issuers a program trusts, its grants and its public
// targets, read for source's access file (ORD-1173) and auth's trust file (ORD-1174) alike. Moved
// from ix/source's access.c, so the two read the one shape with the one reader.
#include "auth_internal.h"

#include <stdio.h>
#include <yyjson.h>

struct auth_access_file {
    yyjson_doc *doc; // the grants' and public targets' text points into it
    struct auth_rule *grants;
    size_t grant_count;
    str *public_targets;
    size_t public_count;
    struct auth_rules rules;
};

void auth_access_file_free(struct auth_access_file *f) {
    if (f == nullptr) {
        return;
    }
    for (size_t i = 0; i < f->grant_count; i++) {
        ALLOC_DROP(alloc_heap(), (struct auth_pair *)f->grants[i].claims, f->grants[i].claim_count);
        ALLOC_DROP(alloc_heap(), (str *)f->grants[i].targets, f->grants[i].target_count);
    }
    ALLOC_DROP(alloc_heap(), f->grants, f->grant_count);
    ALLOC_DROP(alloc_heap(), f->public_targets, f->public_count);
    yyjson_doc_free(f->doc);
    ALLOC_DROP(alloc_heap(), f, 1);
}

const struct auth_rules *auth_access_file_rules(const struct auth_access_file *f) {
    return &f->rules;
}

yyjson_val *auth_access_file_root(const struct auth_access_file *f) {
    return yyjson_doc_get_root(f->doc);
}

static str access_str(yyjson_val *v) {
    return (str){yyjson_get_str(v), yyjson_get_len(v)};
}

// The string member key of object obj, which must be there and not empty.
STATUS static enum status access_need(yyjson_val *obj, const char *where, const char *key, str *out,
                                      struct error *err) {
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!yyjson_is_str(v) || yyjson_get_len(v) == 0) {
        error_set(err, "%s needs \"%s\", a string", where, key);
        return status_failed;
    }
    *out = access_str(v);
    return status_ok;
}

static bool access_known(str key, const char *const *keys, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (str_eq(key, str_from(keys[i]))) {
            return true;
        }
    }
    return false;
}

// Whether every member of obj is one of keys, or of extra (a typo is refused, not ignored).
STATUS static enum status access_only(yyjson_val *obj, const char *where, const char *const *keys, size_t count,
                                      const char *const *extra, size_t extra_count, struct error *err) {
    if (!yyjson_is_obj(obj)) {
        error_set(err, "%s isn't an object", where);
        return status_failed;
    }
    yyjson_obj_iter it = yyjson_obj_iter_with(obj);
    yyjson_val *key = nullptr;
    while ((key = yyjson_obj_iter_next(&it)) != nullptr) {
        if (!access_known(access_str(key), keys, count) && !access_known(access_str(key), extra, extra_count)) {
            error_set(err, "%s has \"%s\", which isn't one of its members", where, yyjson_get_str(key));
            return status_failed;
        }
    }
    return status_ok;
}

// An array of strings, each not empty, into *out (allocated when there are any).
STATUS static enum status access_strings(yyjson_val *arr, const char *where, str **out, size_t *count,
                                         struct error *err) {
    *out = nullptr;
    *count = 0;
    if (arr == nullptr) {
        return status_ok;
    }
    if (!yyjson_is_arr(arr)) {
        error_set(err, "%s isn't an array of strings", where);
        return status_failed;
    }
    size_t n = yyjson_arr_size(arr);
    for (size_t i = 0; i < n; i++) {
        yyjson_val *v = yyjson_arr_get(arr, i);
        if (!yyjson_is_str(v) || yyjson_get_len(v) == 0) {
            error_set(err, "%s isn't an array of strings", where);
            return status_failed;
        }
    }
    if (n > 0) {
        *out = ALLOC(alloc_heap(), str, n);
        for (size_t i = 0; i < n; i++) {
            (*out)[i] = access_str(yyjson_arr_get(arr, i));
        }
    }
    *count = n;
    return status_ok;
}

// The claims object of a grant g, which may be left out, into out.
STATUS static enum status access_claims(yyjson_val *g, const char *where, struct auth_rule *out, struct error *err) {
    yyjson_val *claims = yyjson_obj_get(g, "claims");
    if (claims == nullptr) {
        return status_ok;
    }
    if (!yyjson_is_obj(claims)) {
        error_set(err, "%s's claims are an object of strings", where);
        return status_failed;
    }
    size_t n = yyjson_obj_size(claims);
    if (n == 0) {
        return status_ok;
    }
    struct auth_pair *pairs = ALLOC(alloc_heap(), struct auth_pair, n);
    out->claims = pairs;
    out->claim_count = n;
    yyjson_obj_iter it = yyjson_obj_iter_with(claims);
    yyjson_val *key = nullptr;
    size_t i = 0;
    while ((key = yyjson_obj_iter_next(&it)) != nullptr) {
        yyjson_val *value = yyjson_obj_iter_get_val(key);
        if (!yyjson_is_str(value)) {
            error_set(err, "%s's claims are an object of strings", where);
            return status_failed;
        }
        pairs[i++] = (struct auth_pair){access_str(key), access_str(value)};
    }
    return status_ok;
}

STATUS static enum status access_grant(yyjson_val *g, const struct auth_access_shape *shape, struct auth_rule *out,
                                       struct error *err) {
    const char *const keys[] = {"name", "iss", "claims", shape->targets, "access"};
    char where[64] = "a grant";
    if (access_only(g, where, keys, sizeof keys / sizeof keys[0], nullptr, 0, err) != status_ok ||
        access_need(g, where, "name", &out->name, err) != status_ok ||
        access_need(g, where, "iss", &out->iss, err) != status_ok) {
        return status_failed;
    }
    (void)snprintf(where, sizeof where, "grant %.*s", (int)(out->name.len > 40 ? 40 : out->name.len), out->name.ptr);
    str access;
    if (access_need(g, where, "access", &access, err) != status_ok) {
        return status_failed;
    }
    if (str_eq(access, STR("read"))) {
        out->access = auth_access_read;
    } else if (str_eq(access, STR("write"))) {
        out->access = auth_access_write;
    } else {
        error_set(err, "%s's access is \"read\" or \"write\"", where);
        return status_failed;
    }
    str *targets = nullptr;
    if (access_strings(yyjson_obj_get(g, shape->targets), where, &targets, &out->target_count, err) != status_ok) {
        return status_failed;
    }
    out->targets = targets;
    if (out->target_count == 0) {
        error_set(err, "%s needs \"%s\", those it covers", where, shape->targets);
        return status_failed;
    }
    return access_claims(g, where, out, err);
}

STATUS static enum status access_read(struct auth_access_file *f, const struct auth_access_shape *shape,
                                      struct auth_trust *trust, bool can_fetch, struct error *err) {
    yyjson_val *root = yyjson_doc_get_root(f->doc);
    static const char *const keys[] = {"issuers", "grants", "public"};
    if (access_only(root, shape->what, keys, sizeof keys / sizeof keys[0], shape->extra, shape->extra_count, err) !=
        status_ok) {
        return status_failed;
    }
    yyjson_val *issuers = yyjson_obj_get(root, "issuers");
    if (issuers != nullptr && !yyjson_is_arr(issuers)) {
        error_set(err, "issuers isn't an array");
        return status_failed;
    }
    for (size_t i = 0; i < yyjson_arr_size(issuers); i++) {
        yyjson_val *v = yyjson_arr_get(issuers, i);
        static const char *const issuer_keys[] = {"iss", "audience", "keys"};
        str iss;
        str audience;
        str keys_url;
        if (access_only(v, "an issuer", issuer_keys, 3, nullptr, 0, err) != status_ok ||
            access_need(v, "an issuer", "iss", &iss, err) != status_ok ||
            access_need(v, "an issuer", "audience", &audience, err) != status_ok) {
            return status_failed;
        }
        // Its keys inline, a key set ({"keys": [JWK, ...]}), never fetched: the issuer needn't be
        // reachable from here. Otherwise the URL of its key set.
        yyjson_val *inline_keys = yyjson_obj_get(v, "keys");
        if (yyjson_is_obj(inline_keys)) {
            yyjson_alc alc;
            auth_yyjson_alc(&alc);
            size_t len = 0;
            char *jwks = yyjson_val_write_opts(inline_keys, YYJSON_WRITE_NOFLAG, &alc, &len, nullptr);
            if (jwks == nullptr) {
                fault("auth: a key set read as JSON can't be written back");
            }
            enum status st = auth_trust_issuer_jwks(trust, iss, audience, (str){jwks, len}, err);
            alc.free(alc.ctx, jwks);
            if (st != status_ok) {
                struct error why = *err;
                error_set(err, "issuer %.*s's keys: %s", (int)iss.len, iss.ptr, why.text);
                return status_failed;
            }
            continue;
        }
        if (access_need(v, "an issuer", "keys", &keys_url, err) != status_ok) {
            return status_failed;
        }
        if (!can_fetch) {
            error_set(err, "issuer %.*s's keys can't be read here: give them inline, {\"keys\": [...]}",
                      (int)iss.len, iss.ptr);
            return status_failed;
        }
        auth_trust_issuer(trust, iss, audience, keys_url);
    }
    yyjson_val *grants = yyjson_obj_get(root, "grants");
    if (grants != nullptr && !yyjson_is_arr(grants)) {
        error_set(err, "grants isn't an array");
        return status_failed;
    }
    size_t n = yyjson_arr_size(grants);
    if (n > 0) {
        f->grants = ALLOC_ZEROED(alloc_heap(), struct auth_rule, n);
        f->grant_count = n;
    }
    for (size_t i = 0; i < n; i++) {
        if (access_grant(yyjson_arr_get(grants, i), shape, &f->grants[i], err) != status_ok) {
            return status_failed;
        }
    }
    if (access_strings(yyjson_obj_get(root, "public"), "public", &f->public_targets, &f->public_count, err) !=
        status_ok) {
        return status_failed;
    }
    f->rules = (struct auth_rules){.rules = f->grants,
                                   .rule_count = f->grant_count,
                                   .public_targets = f->public_targets,
                                   .public_count = f->public_count};
    return status_ok;
}

enum status auth_access_file_load(str json, const struct auth_access_shape *shape, struct auth_trust *trust,
                                  bool can_fetch, struct auth_access_file **out, struct error *err) {
    *out = nullptr;
    struct auth_access_file *f = ALLOC_ZEROED(alloc_heap(), struct auth_access_file, 1);
    yyjson_alc alc;
    auth_yyjson_alc(&alc);
    yyjson_read_err read_err = {};
    f->doc = yyjson_read_opts((char *)json.ptr, json.len, YYJSON_READ_NOFLAG, &alc, &read_err);
    if (f->doc == nullptr) {
        error_set(err, "%s isn't JSON: %s at byte %zu", shape->what, read_err.msg, read_err.pos);
        auth_access_file_free(f);
        return status_failed;
    }
    if (access_read(f, shape, trust, can_fetch, err) != status_ok) {
        auth_access_file_free(f);
        return status_failed;
    }
    *out = f;
    return status_ok;
}

// ---- The other instance (auth_internal.h)

struct auth_peers {
    struct auth_trust *trust;
    struct auth_access_file *file;
};

// The home instance's trust file, built in from release/trust.json: auth.romaine.life's keys, inline,
// and the grants the consumer moves (AUT-21 10c to 10f) add.
static const char trust_declared[] = {
#embed "../release/trust.json"
};

str auth_trust_declared(void) {
    return (str){trust_declared, sizeof trust_declared};
}

static const struct auth_access_shape peers_shape = {.what = "the trust file", .targets = "vouches"};

enum status auth_peers_load(str path, struct auth_peers **out, struct error *err) {
    *out = nullptr;
    struct buf json;
    buf_init(&json, alloc_heap());
    if (platform_file_read(path, &json, err) != status_ok) {
        buf_drop(&json);
        return status_failed;
    }
    struct auth_peers *p = ALLOC_ZEROED(alloc_heap(), struct auth_peers, 1);
    p->trust = auth_trust_new(nullptr, nullptr); // its issuers' keys are inline, never fetched
    enum status st = auth_access_file_load(buf_str(&json), &peers_shape, p->trust, false, &p->file, err);
    buf_drop(&json);
    if (st == status_ok && auth_access_file_rules(p->file)->public_count > 0) {
        error_set(err, "the trust file's targets are vouched for by a grant, never public");
        st = status_failed;
    }
    if (st != status_ok) {
        struct error why = *err;
        error_set(err, "%.*s: %s", (int)path.len, path.ptr, why.text);
        auth_peers_free(p);
        return status_failed;
    }
    *out = p;
    return status_ok;
}

void auth_peers_free(struct auth_peers *p) {
    if (p == nullptr) {
        return;
    }
    auth_access_file_free(p->file);
    auth_trust_free(p->trust);
    ALLOC_DROP(alloc_heap(), p, 1);
}

void auth_peers_set_clock(struct auth_peers *p, auth_clock_fn *now, void *ctx) {
    if (p != nullptr) {
        auth_trust_set_clock(p->trust, now, ctx);
    }
}

enum status auth_peers_vouch(struct auth_peers *p, str jwt, str target, struct auth_token *out, struct error *err) {
    if (p == nullptr) {
        error_set(err, "no other instance is trusted here");
        return status_failed;
    }
    if (auth_trust_check(p->trust, jwt, out, err) != status_ok) {
        return status_failed;
    }
    str rule = {};
    if (auth_rules_access(auth_access_file_rules(p->file), out, target, &rule) == auth_access_none) {
        error_set(err, "no grant lets %.*s vouch for %.*s", (int)out->iss.len, out->iss.ptr, (int)target.len,
                  target.ptr);
        return status_failed;
    }
    return status_ok;
}
