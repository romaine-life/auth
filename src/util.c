// What the Rust took from its Go-parity crates (gostrings, gotime, gojson, goflag, base64 and Go's
// net/url), as far as romaine-auth used them, and its own output.
#include <stdarg.h>
#include <string.h>

#include <platform.h>
#include <yyjson.h>

#include "auth_internal.h"

// --- Output and errors ---------------------------------------------------------------------------

void auth_println(str text) {
    struct buf line;
    buf_init(&line, alloc_heap());
    buf_put(&line, text);
    buf_put_byte(&line, '\n');
    struct error err;
    (void)platform_stdout_write(buf_str(&line), &err);
    buf_drop(&line);
}

void auth_eprint(str text) {
    struct error err;
    (void)platform_stderr_write(text, &err);
}

void auth_printlnf(const char *format, ...) {
    struct buf line;
    buf_init(&line, alloc_heap());
    va_list args;
    va_start(args, format);
    buf_vformat(&line, format, args);
    va_end(args);
    auth_println(buf_str(&line));
    buf_drop(&line);
}

void auth_eprintf(const char *format, ...) {
    struct buf text;
    buf_init(&text, alloc_heap());
    va_list args;
    va_start(args, format);
    buf_vformat(&text, format, args);
    va_end(args);
    auth_eprint(buf_str(&text));
    buf_drop(&text);
}

enum status auth_from_client(const struct authclient_error *e, struct error *err) {
    str text = authclient_error_text(e);
    error_set(err, "%.*s", (int)text.len, text.ptr);
    return status_failed;
}

enum status auth_fail(struct error *err, str text) {
    error_set(err, "%.*s", (int)text.len, text.ptr);
    return status_failed;
}

// --- UTF-8 and Go's spaces -------------------------------------------------------------------------

// Go's unicode.IsSpace.
static bool util_is_space(uint32_t r) {
    switch (r) {
    case '\t':
    case '\n':
    case '\v':
    case '\f':
    case '\r':
    case ' ':
    case 0x85:
    case 0xA0:
    case 0x1680:
    case 0x2028:
    case 0x2029:
    case 0x202F:
    case 0x205F:
    case 0x3000:
        return true;
    default:
        return r >= 0x2000 && r <= 0x200A;
    }
}

// The width of the space at s[at], or 0 when none starts there.
static size_t util_space_at(str s, size_t at) {
    size_t w = 0;
    return util_is_space(utf8_decode(s, at, &w)) ? w : 0;
}

str auth_trim_space(str s) {
    size_t start = 0;
    while (start < s.len) {
        size_t w = util_space_at(s, start);
        if (w == 0) {
            break;
        }
        start += w;
    }
    size_t end = s.len;
    while (end > start) {
        size_t w = 0;
        if (!util_is_space(utf8_decode_last(str_slice(s, start, end - start), end - start, &w))) {
            break;
        }
        end -= w;
    }
    return str_slice(s, start, end - start);
}

void auth_fields(str s, struct decl_strs *list, struct allocator *a) {
    size_t i = 0;
    while (i < s.len) {
        size_t w = util_space_at(s, i);
        if (w > 0) {
            i += w;
            continue;
        }
        size_t start = i;
        while (i < s.len && util_space_at(s, i) == 0) {
            size_t rw = 1;
            (void)utf8_decode(s, i, &rw);
            i += rw;
        }
        *DECL_PUSH(*list, a) = str_slice(s, start, i - start);
    }
}

void auth_join(struct buf *out, const str *items, size_t count, str sep) {
    for (size_t i = 0; i < count; i++) {
        if (i > 0) {
            buf_put(out, sep);
        }
        buf_put(out, items[i]);
    }
}

bool auth_equal_fold_ascii(str a, str b) {
    if (a.len != b.len) {
        return false;
    }
    for (size_t i = 0; i < a.len; i++) {
        char x = a.ptr[i];
        char y = b.ptr[i];
        if (x >= 'A' && x <= 'Z') {
            x = (char)(x - 'A' + 'a');
        }
        if (y >= 'A' && y <= 'Z') {
            y = (char)(y - 'A' + 'a');
        }
        if (x != y) {
            return false;
        }
    }
    return true;
}

void auth_to_lower(struct buf *out, str s) {
    for (size_t i = 0; i < s.len; i++) {
        char c = s.ptr[i];
        buf_put_byte(out, c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c);
    }
}

// --- Go's net/url ------------------------------------------------------------------------------------

static bool util_unreserved(uint8_t b) {
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' ||
           b == '.' || b == '~';
}

static void util_percent(struct buf *out, uint8_t b) {
    buf_put_byte(out, '%');
    hex_encode_upper(out, (str){(const char *)&b, 1});
}

void auth_query_escape(struct buf *out, str s) {
    for (size_t i = 0; i < s.len; i++) {
        uint8_t b = (uint8_t)s.ptr[i];
        if (util_unreserved(b)) {
            buf_put_byte(out, (char)b);
        } else if (b == ' ') {
            buf_put_byte(out, '+');
        } else {
            util_percent(out, b);
        }
    }
}

void auth_path_escape(struct buf *out, str s) {
    for (size_t i = 0; i < s.len; i++) {
        uint8_t b = (uint8_t)s.ptr[i];
        if (util_unreserved(b) || b == '$' || b == '&' || b == '+' || b == ':' || b == '=' || b == '@') {
            buf_put_byte(out, (char)b);
        } else {
            util_percent(out, b);
        }
    }
}

bool auth_query_unescape(str s, struct buf *out) {
    for (size_t i = 0; i < s.len;) {
        char c = s.ptr[i];
        if (c == '%') {
            int h = i + 1 < s.len ? hex_digit_value(s.ptr[i + 1]) : -1;
            int l = i + 2 < s.len ? hex_digit_value(s.ptr[i + 2]) : -1;
            if (h < 0 || l < 0) {
                return false;
            }
            buf_put_byte(out, (char)(h * 16 + l));
            i += 3;
        } else if (c == '+') {
            buf_put_byte(out, ' ');
            i++;
        } else {
            buf_put_byte(out, c);
            i++;
        }
    }
    return true;
}

// --- Go's %q -----------------------------------------------------------------------------------------

void auth_go_quote(struct buf *out, str s) {
    buf_put_byte(out, '"');
    for (size_t i = 0; i < s.len;) {
        size_t w = 1;
        uint32_t r = utf8_decode(s, i, &w);
        if (r == 0xFFFD && w == 1) {
            uint8_t b = (uint8_t)s.ptr[i];
            buf_put(out, STR("\\x"));
            hex_encode(out, (str){(const char *)&b, 1});
            i++;
            continue;
        }
        switch (r) {
        case '"':
            buf_put(out, STR("\\\""));
            break;
        case '\\':
            buf_put(out, STR("\\\\"));
            break;
        case '\a':
            buf_put(out, STR("\\a"));
            break;
        case '\b':
            buf_put(out, STR("\\b"));
            break;
        case '\f':
            buf_put(out, STR("\\f"));
            break;
        case '\n':
            buf_put(out, STR("\\n"));
            break;
        case '\r':
            buf_put(out, STR("\\r"));
            break;
        case '\t':
            buf_put(out, STR("\\t"));
            break;
        case '\v':
            buf_put(out, STR("\\v"));
            break;
        default:
            if (r < 0x20 || r == 0x7F) {
                buf_put(out, STR("\\x"));
                hex_encode(out, (str){(const char *)&(uint8_t){(uint8_t)r}, 1});
            } else if (r >= 0x80 && r < 0xA0) {
                buf_format(out, "\\u%04x", (unsigned)r);
            } else {
                buf_put(out, str_slice(s, i, w));
            }
            break;
        }
        i += w;
    }
    buf_put_byte(out, '"');
}

// --- Time ------------------------------------------------------------------------------------------

void auth_format_unix(struct buf *out, int64_t t) {
    date_format(out, (struct date_moment){.unix = t, .offset = platform_utc_offset(t)}, "3:04 PM");
}

// --- JSON as Go's encoding/json writes it ------------------------------------------------------------

void auth_json_string(struct buf *out, str s) {
    buf_put_byte(out, '"');
    for (size_t i = 0; i < s.len;) {
        uint8_t c = (uint8_t)s.ptr[i];
        if (c < 0x80) {
            i++;
            if (c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&') {
                buf_put_byte(out, (char)c);
                continue;
            }
            buf_put_byte(out, '\\');
            switch (c) {
            case '"':
            case '\\':
                buf_put_byte(out, (char)c);
                break;
            case '\b':
                buf_put_byte(out, 'b');
                break;
            case '\f':
                buf_put_byte(out, 'f');
                break;
            case '\n':
                buf_put_byte(out, 'n');
                break;
            case '\r':
                buf_put_byte(out, 'r');
                break;
            case '\t':
                buf_put_byte(out, 't');
                break;
            default:
                buf_put(out, STR("u00"));
                hex_encode(out, (str){(const char *)&(uint8_t){(uint8_t)c}, 1});
                break;
            }
            continue;
        }
        size_t w = 1;
        uint32_t r = utf8_decode(s, i, &w);
        if (r == 0xFFFD && w == 1) {
            buf_put(out, STR("\\ufffd"));
        } else if (r == 0x2028 || r == 0x2029) {
            buf_format(out, "\\u%04x", (unsigned)r);
        } else {
            buf_put(out, str_slice(s, i, w));
        }
        i += w;
    }
    buf_put_byte(out, '"');
}

void auth_json_begin(struct auth_json *j, struct buf *out) {
    j->out = out;
    j->first = true;
    buf_put_byte(out, '{');
}

void auth_json_end(struct auth_json *j) {
    buf_put_byte(j->out, '}');
}

static void util_json_key(struct auth_json *j, const char *key) {
    if (!j->first) {
        buf_put_byte(j->out, ',');
    }
    j->first = false;
    auth_json_string(j->out, str_from(key));
    buf_put_byte(j->out, ':');
}

void auth_json_str(struct auth_json *j, const char *key, str value) {
    util_json_key(j, key);
    auth_json_string(j->out, value);
}

void auth_json_i64(struct auth_json *j, const char *key, int64_t value) {
    util_json_key(j, key);
    buf_format(j->out, "%lld", (long long)value);
}

void auth_json_bool(struct auth_json *j, const char *key, bool value) {
    util_json_key(j, key);
    buf_put(j->out, value ? STR("true") : STR("false"));
}

void auth_json_raw(struct auth_json *j, const char *key, str json) {
    util_json_key(j, key);
    buf_put(j->out, json);
}

void auth_json_strings(struct buf *out, const str *items, size_t count) {
    buf_put_byte(out, '[');
    for (size_t i = 0; i < count; i++) {
        if (i > 0) {
            buf_put_byte(out, ',');
        }
        auth_json_string(out, items[i]);
    }
    buf_put_byte(out, ']');
}

enum status auth_json_read(const struct decl_type *type, str text, void *value, struct error *err) {
    size_t used = 0;
    bool found = false;
    if (decl_json_read_next(type, text, value, &used, &found, alloc_heap(), err) != status_ok) {
        return status_failed;
    }
    if (!found) {
        error_set(err, "unexpected end of JSON input");
        return status_failed;
    }
    return status_ok;
}

// A yyjson value written back as Go's Marshal writes a json.RawMessage: compact, strings escaped
// as Go escapes them, numbers as written.
static void util_json_write(struct buf *out, yyjson_val *v) {
    switch (yyjson_get_type(v)) {
    case YYJSON_TYPE_NULL:
        buf_put(out, STR("null"));
        return;
    case YYJSON_TYPE_BOOL:
        buf_put(out, yyjson_get_bool(v) ? STR("true") : STR("false"));
        return;
    case YYJSON_TYPE_RAW:
        buf_put(out, (str){yyjson_get_raw(v), yyjson_get_len(v)});
        return;
    case YYJSON_TYPE_STR:
        auth_json_string(out, (str){yyjson_get_str(v), yyjson_get_len(v)});
        return;
    case YYJSON_TYPE_ARR: {
        buf_put_byte(out, '[');
        size_t idx = 0;
        size_t max = 0;
        yyjson_val *item = nullptr;
        yyjson_arr_foreach(v, idx, max, item) {
            if (idx > 0) {
                buf_put_byte(out, ',');
            }
            util_json_write(out, item);
        }
        buf_put_byte(out, ']');
        return;
    }
    case YYJSON_TYPE_OBJ: {
        buf_put_byte(out, '{');
        size_t idx = 0;
        size_t max = 0;
        yyjson_val *key = nullptr;
        yyjson_val *val = nullptr;
        yyjson_obj_foreach(v, idx, max, key, val) {
            if (idx > 0) {
                buf_put_byte(out, ',');
            }
            auth_json_string(out, (str){yyjson_get_str(key), yyjson_get_len(key)});
            buf_put_byte(out, ':');
            util_json_write(out, val);
        }
        buf_put_byte(out, '}');
        return;
    }
    default:
        buf_put(out, STR("null"));
        return;
    }
}

void auth_json_write_value(struct buf *out, yyjson_val *v) {
    util_json_write(out, v);
}

bool auth_json_canonical(str text, struct buf *out) {
    yyjson_read_err e;
    yyjson_doc *doc =
        yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NUMBER_AS_RAW, nullptr, &e);
    if (doc == nullptr) {
        return false;
    }
    util_json_write(out, yyjson_doc_get_root(doc));
    yyjson_doc_free(doc);
    return true;
}

enum status auth_json_object_open(str text, const str *drop, size_t drop_count, struct buf *out, size_t *members,
                                  struct error *err) {
    yyjson_read_err e;
    yyjson_doc *doc =
        yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NUMBER_AS_RAW, nullptr, &e);
    if (doc == nullptr) {
        error_set(err, "%s at byte %zu", e.msg, e.pos);
        return status_failed;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        error_set(err, "not a JSON object");
        return status_failed;
    }
    *members = 0;
    buf_put_byte(out, '{');
    size_t idx = 0;
    size_t max = 0;
    yyjson_val *key = nullptr;
    yyjson_val *val = nullptr;
    yyjson_obj_foreach(root, idx, max, key, val) {
        str name = {yyjson_get_str(key), yyjson_get_len(key)};
        bool dropped = false;
        for (size_t i = 0; i < drop_count && !dropped; i++) {
            dropped = str_eq(name, drop[i]);
        }
        if (dropped) {
            continue;
        }
        if (*members > 0) {
            buf_put_byte(out, ',');
        }
        auth_json_string(out, name);
        buf_put_byte(out, ':');
        util_json_write(out, val);
        (*members)++; // house: counter
    }
    yyjson_doc_free(doc);
    return status_ok;
}

// A JSON object of strings (Go's map[string]string), each key set in fields; a null is none.
enum status auth_json_string_map(str text, struct authclient_fields *fields, struct error *err) {
    yyjson_read_err e;
    yyjson_doc *doc = yyjson_read_opts((char *)text.ptr, text.len, YYJSON_READ_NOFLAG, nullptr, &e);
    if (doc == nullptr) {
        error_set(err, "%s at byte %zu", e.msg, e.pos);
        return status_failed;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    enum status st = status_ok;
    if (yyjson_is_obj(root)) {
        size_t idx = 0;
        size_t max = 0;
        yyjson_val *key = nullptr;
        yyjson_val *val = nullptr;
        yyjson_obj_foreach(root, idx, max, key, val) {
            if (yyjson_is_null(val)) {
                continue;
            }
            if (!yyjson_is_str(val)) {
                error_set(err, "json: cannot unmarshal %s into Go value of type string", yyjson_get_type_desc(val));
                st = status_failed;
                break;
            }
            authclient_fields_set(fields, (str){yyjson_get_str(key), yyjson_get_len(key)},
                                  (str){yyjson_get_str(val), yyjson_get_len(val)});
        }
    } else if (!yyjson_is_null(root)) {
        error_set(err, "json: cannot unmarshal %s into Go value of type map[string]string", yyjson_get_type_desc(root));
        st = status_failed;
    }
    yyjson_doc_free(doc);
    return st;
}

// --- Flags ---------------------------------------------------------------------------------------------

enum status auth_flags(const struct decl_command *command, const str *args, size_t count, void *values, size_t *rest,
                       struct error *err) {
    struct decl_parsed parsed;
    if (decl_args_parse(command, count, args, values, alloc_heap(), &parsed, err) != status_ok) {
        return status_failed;
    }
    if (!parsed.exit) {
        *rest = parsed.rest;
        decl_parsed_drop(&parsed);
        return status_ok;
    }
    str text = buf_str(&parsed.text);
    auth_eprint(text);
    if (parsed.code == 0) {
        error_set(err, "flag: help requested");
    } else {
        size_t line = str_find(text, STR("\n"));
        error_set(err, "%.*s", (int)line, text.ptr);
    }
    decl_parsed_drop(&parsed);
    return status_failed;
}

// --- Random text ----------------------------------------------------------------------------------------

enum status auth_random(void *bytes, size_t len, struct error *err) {
    return platform_random(bytes, len, err);
}
