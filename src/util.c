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

uint32_t auth_decode_rune(str s, size_t at, size_t *width) {
    uint8_t c = (uint8_t)s.ptr[at];
    *width = 1;
    if (c < 0x80) {
        return c;
    }
    size_t n = 0;
    uint32_t r = 0;
    uint8_t lo = 0x80;
    uint8_t hi = 0xBF;
    if (c >= 0xC2 && c <= 0xDF) {
        n = 2;
        r = c & 0x1Fu;
    } else if (c >= 0xE0 && c <= 0xEF) {
        n = 3;
        r = c & 0x0Fu;
        lo = c == 0xE0 ? 0xA0 : 0x80;
        hi = c == 0xED ? 0x9F : 0xBF;
    } else if (c >= 0xF0 && c <= 0xF4) {
        n = 4;
        r = c & 0x07u;
        lo = c == 0xF0 ? 0x90 : 0x80;
        hi = c == 0xF4 ? 0x8F : 0xBF;
    } else {
        return 0xFFFD;
    }
    if (at + n > s.len) {
        return 0xFFFD;
    }
    for (size_t i = 1; i < n; i++) {
        uint8_t b = (uint8_t)s.ptr[at + i];
        if (b < (i == 1 ? lo : 0x80) || b > (i == 1 ? hi : 0xBF)) {
            return 0xFFFD;
        }
        r = (r << 6) | (b & 0x3Fu);
    }
    *width = n;
    return r;
}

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
    size_t w = 1;
    uint32_t r = auth_decode_rune(s, at, &w);
    if (r == 0xFFFD && w == 1) {
        return 0;
    }
    return util_is_space(r) ? w : 0;
}

void auth_lossy_utf8(str s, struct buf *out) {
    for (size_t i = 0; i < s.len;) {
        size_t width = 1;
        uint32_t r = auth_decode_rune(s, i, &width);
        if (r == 0xFFFD && width == 1) {
            buf_put(out, STR("\xEF\xBF\xBD"));
        } else {
            buf_put(out, str_slice(s, i, width));
        }
        i += width;
    }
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
        // The last rune's start: back over continuation bytes, at most three.
        size_t at = end - 1;
        while (at > start && end - at < 4 && ((uint8_t)s.ptr[at] & 0xC0) == 0x80) {
            at--;
        }
        size_t w = util_space_at(s, at);
        if (w == 0 || at + w != end) {
            break;
        }
        end = at;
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
            (void)auth_decode_rune(s, i, &rw);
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

static const char util_upper_hex[] = "0123456789ABCDEF";

static bool util_unreserved(uint8_t b) {
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' ||
           b == '.' || b == '~';
}

static void util_percent(struct buf *out, uint8_t b) {
    buf_put_byte(out, '%');
    buf_put_byte(out, util_upper_hex[b >> 4]);
    buf_put_byte(out, util_upper_hex[b & 0xF]);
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

static int util_hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool auth_query_unescape(str s, struct buf *out) {
    for (size_t i = 0; i < s.len;) {
        char c = s.ptr[i];
        if (c == '%') {
            int h = i + 1 < s.len ? util_hex_value(s.ptr[i + 1]) : -1;
            int l = i + 2 < s.len ? util_hex_value(s.ptr[i + 2]) : -1;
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
    static const char hex[] = "0123456789abcdef";
    buf_put_byte(out, '"');
    for (size_t i = 0; i < s.len;) {
        size_t w = 1;
        uint32_t r = auth_decode_rune(s, i, &w);
        if (r == 0xFFFD && w == 1) {
            uint8_t b = (uint8_t)s.ptr[i];
            buf_put(out, STR("\\x"));
            buf_put_byte(out, hex[b >> 4]);
            buf_put_byte(out, hex[b & 0xF]);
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
                buf_put_byte(out, hex[r >> 4]);
                buf_put_byte(out, hex[r & 0xF]);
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

void auth_civil(int64_t t, int64_t *year, int *month, int *day, int *hour, int *minute, int *second) {
    int64_t days = t / 86400;
    int64_t rem = t % 86400;
    if (rem < 0) {
        rem += 86400;
        days--;
    }
    *hour = (int)(rem / 3600);
    *minute = (int)(rem % 3600 / 60);
    *second = (int)(rem % 60);
    // Howard Hinnant's civil_from_days.
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    *day = (int)(doy - (153 * mp + 2) / 5 + 1);
    *month = (int)(mp < 10 ? mp + 3 : mp - 9);
    *year = yoe + era * 400 + (*month <= 2 ? 1 : 0);
}

void auth_format_unix(struct buf *out, int64_t t) {
    int64_t local = t + platform_utc_offset(t);
    int64_t year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    auth_civil(local, &year, &month, &day, &hour, &minute, &second);
    int h12 = hour % 12;
    buf_format(out, "%d:%02d %s", h12 == 0 ? 12 : h12, minute, hour < 12 ? "AM" : "PM");
}

void auth_rfc3339(struct buf *out, int64_t t) {
    int64_t year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    auth_civil(t, &year, &month, &day, &hour, &minute, &second);
    buf_format(out, "%04lld-%02d-%02dT%02d:%02d:%02dZ", (long long)year, month, day, hour, minute, second);
}

// --- base64 ------------------------------------------------------------------------------------------

static const char util_b64_std[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char util_b64_url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void auth_base64(struct buf *out, const uint8_t *data, size_t len, bool url) {
    const char *alphabet = url ? util_b64_url : util_b64_std;
    size_t i = 0;
    for (; i + 3 <= len; i += 3) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        buf_put_byte(out, alphabet[(v >> 18) & 63]);
        buf_put_byte(out, alphabet[(v >> 12) & 63]);
        buf_put_byte(out, alphabet[(v >> 6) & 63]);
        buf_put_byte(out, alphabet[v & 63]);
    }
    size_t left = len - i;
    if (left == 0) {
        return;
    }
    uint32_t v = (uint32_t)data[i] << 16;
    if (left == 2) {
        v |= (uint32_t)data[i + 1] << 8;
    }
    buf_put_byte(out, alphabet[(v >> 18) & 63]);
    buf_put_byte(out, alphabet[(v >> 12) & 63]);
    if (left == 2) {
        buf_put_byte(out, alphabet[(v >> 6) & 63]);
    }
    if (!url) {
        buf_put(out, left == 2 ? STR("=") : STR("=="));
    }
}

void auth_base64_put(struct buf *out, str bytes, bool url) {
    auth_base64(out, (const uint8_t *)bytes.ptr, bytes.len, url);
}

static int util_b64_value(char c, bool url) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == (url ? '-' : '+')) {
        return 62;
    }
    if (c == (url ? '_' : '/')) {
        return 63;
    }
    return -1;
}

bool auth_base64_decode(str s, bool url, struct buf *out) {
    size_t n = s.len;
    if (!url) {
        if (n % 4 != 0) {
            return false;
        }
        size_t pad = 0;
        while (pad < 2 && n > 0 && s.ptr[n - 1] == '=') {
            n--;
            pad++;
        }
        if (pad > 0 && (n + pad) % 4 != 0) {
            return false;
        }
    }
    if (n % 4 == 1) {
        return false;
    }
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = util_b64_value(s.ptr[i], url);
        if (v < 0) {
            return false;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf_put_byte(out, (char)((acc >> bits) & 0xFF));
        }
    }
    return true;
}

// --- JSON as Go's encoding/json writes it ------------------------------------------------------------

void auth_json_string(struct buf *out, str s) {
    static const char hex[] = "0123456789abcdef";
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
                buf_put_byte(out, hex[c >> 4]);
                buf_put_byte(out, hex[c & 0xF]);
                break;
            }
            continue;
        }
        size_t w = 1;
        uint32_t r = auth_decode_rune(s, i, &w);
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
