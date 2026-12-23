// ix's own key (auth_ix_key.h).
#include "auth_ix_key.h"

#include <inttypes.h>
#include <string.h>

#include <authclient_chip.h>
#include <base/codec.h>
#include <language.h>
#include <mbedtls/platform_util.h>
#include <netclient.h>
#include <platform.h>
#include <psa/crypto.h>
#include <save.h>

#include "ix_key_save/save.h"
#include "ix_key_save/save.inc"
#include "ix_known_save/save.h"
#include "ix_known_save/save.inc"

enum : size_t { IX_KEY_PRIVATE = 32, IX_KEY_PUBLIC = 65, IX_KEY_SIGNATURE = 64, IX_KEY_WORDS = 7 };

struct auth_ix_key {
    struct platform_mutex lock;
    struct auth_ix_key_of of;
    struct save_file save;
    bool open;
    // The save as last read or written: this ix's, or, until it is signed for, the ix before it's.
    struct buf statement;
    struct buf locked;
    struct buf before;    // the statements of the PC's ixes before that one, a line each
    struct buf lineage;   // what the save says its key is of
    struct buf family;    // the birth's sign of its lineage on this PC, or empty
    uint64_t generation;  // of key
    psa_key_id_t key;     // vouched for
    psa_key_id_t unborn;  // made, and not yet vouched for
    struct buf unborn_public;
    struct buf unborn_locked;
    struct save_file known; // the ixes it knows
    bool known_open;
    struct buf whole; // the PCs known here that are asked for their whole line next, each ended by a line feed
    // What auth_ix_key_generation says, under a lock of its own: the other is held while the chip works.
    struct platform_mutex now_lock;
    uint64_t now;
    struct buf now_public;
};

// ---- the statement

struct ix_key_said {
    str pc, version, public_key, signature;
    str signed_text;
    uint64_t generation;
    int64_t when; // Unix seconds
};

static bool ix_key_number(str word, uint64_t *out) {
    *out = 0;
    bool digits = word.len > 0 && word.len < 19; // which any count of hand-overs is
    for (size_t i = 0; i < word.len && digits; i++) {
        digits = word.ptr[i] >= '0' && word.ptr[i] <= '9';
        *out = *out * 10 + (uint64_t)(word.ptr[i] - '0');
    }
    return digits;
}

static bool ix_key_read(str statement, struct ix_key_said *out) {
    str words[IX_KEY_WORDS];
    str left = statement;
    if (str_find(statement, STR("\n")) < statement.len) {
        return false;
    }
    for (size_t i = 0; i < IX_KEY_WORDS; i++) {
        size_t end = str_find(left, STR(" "));
        if (end == 0 || (end == left.len) != (i == IX_KEY_WORDS - 1)) {
            return false;
        }
        words[i] = str_slice(left, 0, end);
        left = end == left.len ? STR("") : str_slice(left, end + 1, left.len - end - 1);
    }
    *out = (struct ix_key_said){.pc = words[1],
                                .version = words[3],
                                .public_key = words[4],
                                .signature = words[6],
                                .signed_text = str_slice(statement, 0, statement.len - words[6].len - 1)};
    uint64_t when = 0;
    bool digits = ix_key_number(words[2], &out->generation);
    out->when = ix_key_number(words[5], &when) ? (int64_t)when : 0;
    return str_eq(words[0], STR("ix-key")) && digits && out->generation > 0;
}

// Whether by is signed_text's signature by the key whose public half that is.
static bool ix_key_signed_by(str signed_text, str by, str public_key) {
    struct buf point, signature;
    buf_init(&point, alloc_heap());
    buf_init(&signature, alloc_heap());
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_key_id_t id = 0;
    bool is = base64_decode(&point, base64_url_raw, public_key) && base64_decode(&signature, base64_url_raw, by) &&
              point.len == IX_KEY_PUBLIC &&
              psa_import_key(&attrs, (const uint8_t *)point.ptr, point.len, &id) == PSA_SUCCESS &&
              psa_verify_message(id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)signed_text.ptr,
                                 signed_text.len, (const uint8_t *)signature.ptr, signature.len) == PSA_SUCCESS;
    (void)psa_destroy_key(id);
    buf_drop(&signature);
    buf_drop(&point);
    return is;
}

// text's signature by key, appended to out as base64url.
STATUS static enum status ix_key_signature(psa_key_id_t key, str text, struct buf *out, struct error *err) {
    uint8_t signature[IX_KEY_SIGNATURE];
    size_t len = 0;
    psa_status_t st = psa_sign_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)text.ptr, text.len,
                                       signature, sizeof signature, &len);
    if (st != PSA_SUCCESS) {
        error_set(err, "ix's key didn't sign: PSA status %d", (int)st);
        return status_failed;
    }
    base64_encode(out, base64_url_raw, (str){(const char *)signature, len});
    return status_ok;
}

// The statement for public_key, signed with key, appended to out.
STATUS static enum status ix_key_state(str pc, uint64_t generation, str version, str public_key, psa_key_id_t key,
                                       struct buf *out, struct error *err) {
    struct buf text;
    buf_init(&text, alloc_heap());
    version = version.len > 0 ? version : STR("-");
    buf_format(&text, "ix-key %.*s %" PRIu64 " %.*s %.*s %" PRId64, (int)pc.len, pc.ptr, generation, (int)version.len,
               version.ptr, (int)public_key.len, public_key.ptr, platform_unix_ms() / 1000);
    struct buf signature;
    buf_init(&signature, alloc_heap());
    struct ix_key_said said;
    enum status s = status_failed;
    bool is = ix_key_signature(key, buf_str(&text), &signature, err) == status_ok;
    buf_put_byte(&text, ' ');
    buf_put(&text, buf_str(&signature));
    buf_drop(&signature);
    if (!is) {
        // err says why
    } else if (!ix_key_read(buf_str(&text), &said)) {
        error_set(err, "the PC's name, ix's version and the key must each be one word");
    } else {
        buf_put(out, buf_str(&text));
        s = status_ok;
    }
    buf_drop(&text);
    return s;
}

// ---- the key and its save

// This ix is that generation, with that key; 0: it has none.
static void ix_key_now(struct auth_ix_key *k, uint64_t generation, str public_key) {
    platform_mutex_lock(&k->now_lock);
    k->now = generation;
    buf_clear(&k->now_public);
    buf_put(&k->now_public, public_key);
    platform_mutex_unlock(&k->now_lock);
}

STATUS static enum status ix_key_lock(const struct auth_ix_key *k, str secret, struct buf *out, struct error *err) {
    return k->of.chip != nullptr ? k->of.chip->lock(k->of.chip_key, secret, out, err)
                                 : authclient_chip_lock(k->of.chip_key, secret, out, err);
}

STATUS static enum status ix_key_unlock(const struct auth_ix_key *k, str locked, uint8_t secret[PLATFORM_CHIP_SECRET_MOST],
                                 size_t *len, struct error *err) {
    return k->of.chip != nullptr ? k->of.chip->unlock(k->of.chip_key, locked, secret, len, err)
                                 : authclient_chip_unlock(k->of.chip_key, locked, secret, len, err);
}

static psa_key_attributes_t ix_key_pair(psa_key_usage_t usage) {
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, usage);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    return attrs;
}

static bool ix_key_public(psa_key_id_t key, struct buf *out) {
    uint8_t point[IX_KEY_PUBLIC];
    size_t len = 0;
    bool got = psa_export_public_key(key, point, sizeof point, &len) == PSA_SUCCESS;
    base64_encode(out, base64_url_raw, (str){(const char *)point, len});
    return got;
}

static void ix_key_forget(psa_key_id_t *key) {
    (void)psa_destroy_key(*key); // which wipes it; 0 is none
    *key = 0;
}

// A key made for this ix: unborn, its public half, and its private half locked.
STATUS static enum status ix_key_make(struct auth_ix_key *k, struct error *err) {
    ix_key_forget(&k->unborn);
    buf_clear(&k->unborn_public);
    buf_clear(&k->unborn_locked);
    psa_key_attributes_t attrs = ix_key_pair(PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
    uint8_t secret[IX_KEY_PRIVATE];
    size_t len = 0;
    psa_status_t st = psa_generate_key(&attrs, &k->unborn);
    if (st == PSA_SUCCESS) {
        st = psa_export_key(k->unborn, secret, sizeof secret, &len);
    }
    if (st != PSA_SUCCESS || !ix_key_public(k->unborn, &k->unborn_public)) {
        mbedtls_platform_zeroize(secret, sizeof secret);
        ix_key_forget(&k->unborn);
        error_set(err, "ix's key couldn't be made: PSA status %d", (int)st);
        return status_failed;
    }
    enum status s = ix_key_lock(k, (str){(const char *)secret, len}, &k->unborn_locked, err);
    mbedtls_platform_zeroize(secret, sizeof secret);
    if (s != status_ok) {
        ix_key_forget(&k->unborn);
    }
    return s;
}

// The save opened and read: an empty statement when there is none yet.
STATUS static enum status ix_key_open(struct auth_ix_key *k, struct error *err) {
    if (netclient_crypto_start(err) != status_ok) {
        return status_failed;
    }
    bool held = false;
    if (!k->open && save_open_at(k->of.save, auth_ix_key_save_declaration, &k->save, &held, err) != status_ok) {
        return status_failed;
    }
    k->open = true;
    struct auth_ix_key_save *saved = lang_new(alloc_heap(), &auth_ix_key_save_desc);
    enum save_got got;
    enum status s = save_read(&k->save, alloc_heap(), &auth_ix_key_save_desc, saved, &got, err);
    buf_clear(&k->statement);
    buf_clear(&k->locked);
    buf_clear(&k->before);
    buf_clear(&k->lineage);
    buf_clear(&k->family);
    if (s == status_ok && got != save_got_none) {
        struct ix_key_said said;
        buf_put(&k->statement, saved->statement);
        buf_put(&k->locked, saved->locked);
        buf_put(&k->before, saved->before);
        buf_put(&k->lineage, saved->lineage);
        buf_put(&k->family, saved->family);
        if (!ix_key_read(saved->statement, &said)) {
            error_set(err, "the save of ix's key holds no statement");
            s = status_failed;
        }
    }
    lang_free(alloc_heap(), &auth_ix_key_save_desc, saved);
    return s;
}

// The unborn key, vouched for by statement, is this ix's, in its save first.
STATUS static enum status ix_key_become(struct auth_ix_key *k, str statement, uint64_t generation, struct error *err) {
    if (k->statement.len > 0) { // the ix before this one's
        buf_put(&k->before, buf_str(&k->statement));
        buf_put_byte(&k->before, '\n');
    }
    buf_clear(&k->statement);
    buf_put(&k->statement, statement);
    buf_clear(&k->locked);
    buf_put(&k->locked, buf_str(&k->unborn_locked));
    const struct auth_ix_key_save save = {.statement = buf_str(&k->statement), .locked = buf_str(&k->locked),
                                         .before = buf_str(&k->before), .lineage = buf_str(&k->lineage),
                                         .family = buf_str(&k->family)};
    enum status s = status_ok;
    // Twice, as a save's file keeps the one before: the key of the ix before this one ends here. On the disk
    // at once, since a key is made once and not written again.
    for (size_t i = 0; i < 2 && s == status_ok; i++) {
        s = save_write(&k->save, &auth_ix_key_save_desc, &save, err);
    }
    if (s == status_ok) {
        s = save_flush(&k->save, err);
    }
    k->key = k->unborn;
    k->unborn = 0;
    k->generation = generation;
    ix_key_now(k, generation, buf_str(&k->unborn_public));
    return s;
}

struct auth_ix_key *auth_ix_key_new(const struct auth_ix_key_of *of) {
    struct auth_ix_key *k = ALLOC_ZEROED(alloc_heap(), struct auth_ix_key, 1);
    k->of = *of;
    platform_mutex_init(&k->lock);
    platform_mutex_init(&k->now_lock);
    buf_init(&k->now_public, alloc_heap());
    buf_init(&k->statement, alloc_heap());
    buf_init(&k->locked, alloc_heap());
    buf_init(&k->before, alloc_heap());
    buf_init(&k->lineage, alloc_heap());
    buf_init(&k->family, alloc_heap());
    buf_init(&k->unborn_public, alloc_heap());
    buf_init(&k->unborn_locked, alloc_heap());
    buf_init(&k->whole, alloc_heap());
    return k;
}

void auth_ix_key_free(struct auth_ix_key *k) {
    ix_key_forget(&k->key);
    ix_key_forget(&k->unborn);
    if (k->open) {
        save_close(&k->save);
    }
    if (k->known_open) {
        save_close(&k->known);
    }
    buf_drop(&k->whole);
    buf_drop(&k->family);
    buf_drop(&k->lineage);
    buf_drop(&k->before);
    buf_drop(&k->unborn_locked);
    buf_drop(&k->unborn_public);
    buf_drop(&k->locked);
    buf_drop(&k->statement);
    buf_drop(&k->now_public);
    platform_mutex_finish(&k->now_lock);
    platform_mutex_finish(&k->lock);
    ALLOC_DROP(alloc_heap(), k, 1);
}

// The save's key, opened by the chip, and the one its statement is for.
STATUS static enum status ix_key_back(struct auth_ix_key *k, struct error *err) {
    uint8_t secret[PLATFORM_CHIP_SECRET_MOST];
    size_t len = 0;
    if (ix_key_unlock(k, buf_str(&k->locked), secret, &len, err) != status_ok) {
        return status_failed;
    }
    psa_key_attributes_t attrs = ix_key_pair(PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_key_id_t key = 0;
    psa_status_t st = psa_import_key(&attrs, secret, len, &key);
    mbedtls_platform_zeroize(secret, sizeof secret);
    struct buf public_key;
    buf_init(&public_key, alloc_heap());
    struct ix_key_said said;
    bool its = st == PSA_SUCCESS && ix_key_public(key, &public_key) && ix_key_read(buf_str(&k->statement), &said) &&
               str_eq(buf_str(&public_key), said.public_key);
    buf_drop(&public_key);
    if (!its) {
        ix_key_forget(&key);
        error_set(err, "what its save holds isn't the key its statement is for");
        return status_failed;
    }
    k->key = key;
    k->generation = said.generation;
    ix_key_now(k, said.generation, said.public_key);
    return status_ok;
}

// ---- the birth's sign (auth_ix_key.h, a lineage)

// The text a birth's sign signs.
static void ix_family_text(str lineage, str pc, str public_key, struct buf *out) {
    buf_format(out, "ix-family %.*s %.*s %.*s", (int)lineage.len, lineage.ptr, (int)pc.len, pc.ptr, (int)public_key.len,
               public_key.ptr);
}

// This lineage's birth's sign for public_key, by the PC's device key, into k->family.
STATUS static enum status ix_family_sign(struct auth_ix_key *k, str public_key, struct error *err) {
    struct buf text;
    buf_init(&text, alloc_heap());
    ix_family_text(k->of.lineage, k->of.pc, public_key, &text);
    struct sha256_digest d = sha256_str(buf_str(&text));
    uint8_t signature[IX_KEY_SIGNATURE];
    enum status s = k->of.chip != nullptr && k->of.chip->sign != nullptr
                        ? k->of.chip->sign(k->of.device_key, k->of.device_make, d.bytes, signature, err)
                        : authclient_chip_sign(k->of.device_key, k->of.device_make, d.bytes, signature, err);
    if (s == status_ok) {
        buf_clear(&k->family);
        buf_put(&k->family, buf_str(&text));
        buf_put_byte(&k->family, ' ');
        base64_encode(&k->family, base64_url_raw, (str){(const char *)signature, sizeof signature});
    } else {
        error_set(err, "the PC's device key (%.*s) didn't sign for this lineage's first ix: %.*s", (int)k->of.device_key.len,
                  k->of.device_key.ptr, (int)error_text(err).len, error_text(err).ptr);
    }
    buf_drop(&text);
    return s;
}

// pc's device key's public half, as a statement's public key is written, appended; false when it has none.
static bool ix_family_device(const struct auth_ix_key *k, str pc, struct buf *out) {
    struct buf given, point;
    buf_init(&given, alloc_heap());
    buf_init(&point, alloc_heap());
    bool has = k->of.device_public != nullptr && k->of.device_public(k->of.device_ctx, pc, &given);
    if (has && given.len == IX_KEY_PUBLIC && given.ptr[0] == 4) {
        buf_put(&point, buf_str(&given));
    } else if (has) {
        buf_put_byte(&point, 4);
        has = base64_decode(&point, base64_url_raw, buf_str(&given)) && point.len == IX_KEY_PUBLIC;
    }
    if (has) {
        base64_encode(out, base64_url_raw, buf_str(&point));
    }
    buf_drop(&point);
    buf_drop(&given);
    return has;
}

// The birth's sign in line, by pc's device key, of this ix's lineage: the key it vouches for, *first.
static bool ix_family_read(const struct auth_ix_key *k, str line, str pc, str *first) {
    str words[5];
    str left = line;
    for (size_t i = 0; i < 5; i++) {
        size_t end = str_find(left, STR(" "));
        if (end == 0 || (end == left.len) != (i == 4)) {
            return false;
        }
        words[i] = str_slice(left, 0, end);
        left = end == left.len ? STR("") : str_slice(left, end + 1, left.len - end - 1);
    }
    struct buf device;
    buf_init(&device, alloc_heap());
    // The lineage its key is of, which a build that only carries a generation (no LINEAGE) has from its save.
    str lineage = k->lineage.len > 0 ? buf_str(&k->lineage) : k->of.lineage;
    bool is = str_eq(words[0], STR("ix-family")) && lineage.len > 0 && str_eq(words[1], lineage) &&
              str_eq(words[2], pc) && ix_family_device(k, pc, &device) &&
              ix_key_signed_by(str_slice(line, 0, line.len - words[4].len - 1), words[4], buf_str(&device));
    buf_drop(&device);
    *first = words[3];
    return is;
}

STATUS static enum status ix_key_found(struct auth_ix_key *k, struct error *err) {
    struct buf statement;
    buf_init(&statement, alloc_heap());
    buf_clear(&k->lineage);
    buf_clear(&k->family);
    buf_put(&k->lineage, k->of.lineage);
    enum status s = ix_key_make(k, err);
    if (s == status_ok) {
        s = ix_key_state(k->of.pc, 1, k->of.version, buf_str(&k->unborn_public), k->unborn, &statement, err);
    }
    if (s == status_ok && k->of.lineage.len > 0 && k->of.device_key.len > 0) {
        s = ix_family_sign(k, buf_str(&k->unborn_public), err);
    }
    if (s == status_ok) {
        s = ix_key_become(k, buf_str(&statement), 1, err);
    }
    if (s != status_ok) { // one that isn't kept would be another at the next start
        ix_key_forget(&k->unborn);
        ix_key_forget(&k->key);
        ix_key_now(k, 0, STR(""));
    }
    buf_drop(&statement);
    return s;
}

enum status auth_ix_key_start(struct auth_ix_key *k, bool *founded, struct error *err) {
    *founded = false;
    platform_mutex_lock(&k->lock);
    enum status s = status_ok;
    if (k->key == 0) {
        ix_key_forget(&k->unborn); // a hand-over that wasn't signed
        s = ix_key_open(k, err);
        if (s == status_ok) {
            *founded = k->statement.len == 0;
            s = *founded ? ix_key_found(k, err) : ix_key_back(k, err);
        }
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

enum status auth_ix_key_born(struct auth_ix_key *k, struct buf *public_key, struct error *err) {
    platform_mutex_lock(&k->lock);
    enum status s = ix_key_open(k, err);
    if (s == status_ok && k->statement.len == 0) {
        error_set(err, "the ix before this one has no key in its save");
        s = status_failed;
    }
    if (s == status_ok) {
        s = ix_key_make(k, err);
    }
    if (s == status_ok) {
        buf_put(public_key, buf_str(&k->unborn_public));
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

enum status auth_ix_key_sign(struct auth_ix_key *k, str public_key, str version, struct buf *statement,
                             struct error *err) {
    platform_mutex_lock(&k->lock);
    enum status s = status_failed;
    if (k->key == 0) {
        error_set(err, "this ix has no key of its own, so it can't sign for another");
    } else if (public_key.len == 0) {
        error_set(err, "the new build gave no key to sign for");
    } else {
        s = ix_key_state(k->of.pc, k->generation + 1, version, public_key, k->key, statement, err);
    }
    if (s == status_ok) {
        ix_key_forget(&k->key);
        ix_key_now(k, 0, STR(""));
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

enum status auth_ix_key_take(struct auth_ix_key *k, str statement, bool *saved, struct error *err) {
    *saved = false;
    platform_mutex_lock(&k->lock);
    struct ix_key_said said, before;
    str version = k->of.version.len > 0 ? k->of.version : STR("-");
    bool is = k->unborn != 0 && ix_key_read(statement, &said) && ix_key_read(buf_str(&k->statement), &before) &&
              said.generation == before.generation + 1 && str_eq(said.pc, k->of.pc) &&
              str_eq(said.version, version) && str_eq(said.public_key, buf_str(&k->unborn_public)) &&
              ix_key_signed_by(said.signed_text, said.signature, before.public_key);
    if (is) {
        *saved = ix_key_become(k, statement, said.generation, err) == status_ok;
    } else {
        error_set(err, "what the ix before this one sent isn't its signature for this one's key");
    }
    platform_mutex_unlock(&k->lock);
    return is ? status_ok : status_failed;
}

uint64_t auth_ix_key_generation(struct auth_ix_key *k, struct buf *public_key) {
    platform_mutex_lock(&k->now_lock);
    uint64_t generation = k->now;
    buf_put(public_key, buf_str(&k->now_public));
    platform_mutex_unlock(&k->now_lock);
    return generation;
}

// ---- the ixes it knows

// Their save, read into *out, which lang_free takes: the file each time, as the PC's ix before this one
// writes it until it ends.
STATUS static enum status ix_known_read(struct auth_ix_key *k, struct auth_ix_known_save **out, struct error *err) {
    *out = nullptr;
    bool held = false;
    if (k->of.known.len == 0) {
        error_set(err, "this ix keeps no others");
        return status_failed;
    }
    if (!k->known_open && save_open_at(k->of.known, auth_ix_known_save_declaration, &k->known, &held, err) != status_ok) {
        return status_failed;
    }
    k->known_open = true;
    struct auth_ix_known_save *saved = lang_new(alloc_heap(), &auth_ix_known_save_desc);
    enum save_got got;
    if (save_read(&k->known, alloc_heap(), &auth_ix_known_save_desc, saved, &got, err) != status_ok) {
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
        return status_failed;
    }
    *out = saved;
    return status_ok;
}

// The one of pc in saved, or nullptr.
static const struct auth_ix_known_known *ix_known_of(const struct auth_ix_known_save *saved, str pc) {
    for (size_t i = 0; i < saved->ixes.len; i++) {
        if (str_eq(saved->ixes.items[i].pc, pc)) {
            return &saved->ixes.items[i];
        }
    }
    return nullptr;
}

// pc's ix is known as that from now on, in the save and on the disk.
STATUS static enum status ix_known_keep(struct auth_ix_key *k, const struct auth_ix_known_save *saved, str pc,
                                        uint64_t generation, str public_key, int64_t founded, struct error *err) {
    size_t most = saved->ixes.len + 1;
    struct auth_ix_known_known *items = ALLOC_ZEROED(alloc_heap(), struct auth_ix_known_known, most);
    size_t n = 0;
    for (size_t i = 0; i < saved->ixes.len; i++) {
        if (!str_eq(saved->ixes.items[i].pc, pc)) {
            items[n++] = saved->ixes.items[i];
        }
    }
    items[n++] = (struct auth_ix_known_known){.pc = pc, .generation = generation, .public_key = public_key, .founded = founded};
    const struct auth_ix_known_save save = {.ixes = {.items = items, .len = n}};
    enum status s = save_write(&k->known, &auth_ix_known_save_desc, &save, err);
    if (s == status_ok) {
        s = save_flush(&k->known, err);
    }
    ALLOC_DROP(alloc_heap(), items, most);
    return s;
}

// Whether pc is among those asked for their whole line; next: whether it is from now on.
static bool ix_whole_asked(const struct auth_ix_key *k, str pc) {
    for (str left = buf_str(&k->whole); left.len > 0;) {
        if (str_eq(str_cut(&left, STR("\n")), pc)) {
            return true;
        }
    }
    return false;
}

static void ix_whole_ask(struct auth_ix_key *k, str pc, bool next) {
    struct buf others;
    buf_init(&others, alloc_heap());
    for (str left = buf_str(&k->whole); left.len > 0;) {
        str one = str_cut(&left, STR("\n"));
        if (!str_eq(one, pc)) {
            buf_format(&others, "%.*s\n", (int)one.len, one.ptr);
        }
    }
    if (next) {
        buf_format(&others, "%.*s\n", (int)pc.len, pc.ptr);
    }
    buf_clear(&k->whole);
    buf_put(&k->whole, buf_str(&others));
    buf_drop(&others);
}

// Whether this ix may be known, and know another, by a birth's sign.
static bool ix_family_has(const struct auth_ix_key *k) {
    return k->key != 0 && k->family.len > 0 && k->of.device_public != nullptr;
}

// The generation from which pc shows its line. One whose whole line is wanted is asked as if none of that PC were known,
// which has it show its birth's sign and every statement since.
static uint64_t ix_who_knows(void *ctx, str pc) {
    struct auth_ix_key *k = ctx;
    struct auth_ix_known_save *saved = nullptr;
    struct error ignored = {};
    uint64_t generation = 0;
    platform_mutex_lock(&k->lock);
    if (ix_known_read(k, &saved, &ignored) == status_ok) {
        const struct auth_ix_known_known *it = ix_known_of(saved, pc);
        generation = it == nullptr || (ix_family_has(k) && (it->founded == 0 || ix_whole_asked(k, pc))) ? 0 : it->generation;
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
    }
    platform_mutex_unlock(&k->lock);
    return generation;
}

// What is signed to prove who this is: nothing else the key signs begins so.
static void ix_key_proof(uint64_t generation, str claim, struct buf *out) {
    buf_format(out, "ix-proof %" PRIu64 "\n%.*s", generation, (int)claim.len, claim.ptr);
}

// What is shown: "<generation> <signature>", and each statement after the generation since, a line each.
STATUS static enum status ix_who_show(void *ctx, uint64_t since, str claim, struct buf *out, struct error *err) {
    struct auth_ix_key *k = ctx;
    struct buf text;
    buf_init(&text, alloc_heap());
    enum status s = status_failed;
    platform_mutex_lock(&k->lock);
    if (k->key == 0) {
        error_set(err, "this ix has no key of its own now");
    } else {
        ix_key_proof(k->generation, claim, &text);
        buf_format(out, "%" PRIu64 " ", k->generation);
        s = ix_key_signature(k->key, buf_str(&text), out, err);
        buf_put_byte(out, '\n');
        buf_clear(&text);
        buf_put(&text, buf_str(&k->before));
        buf_put(&text, buf_str(&k->statement));
        for (str left = buf_str(&text); left.len > 0;) {
            str line = str_cut(&left, STR("\n"));
            struct ix_key_said said;
            if (ix_key_read(line, &said) && said.generation > since) {
                buf_put(out, line);
                buf_put_byte(out, '\n');
            }
        }
        // To one that knows none of this PC's: how this one may be known, by the birth's sign.
        if (since == 0 && k->family.len > 0) {
            buf_put(out, buf_str(&k->family));
            buf_put_byte(out, '\n');
        }
    }
    platform_mutex_unlock(&k->lock);
    buf_drop(&text);
    return s;
}

// Follows the statements in left from *generation and *public_key on, to the last one's.
static bool ix_key_follow(str left, str pc, uint64_t *generation, str *public_key) {
    while (left.len > 0) {
        str line = str_cut(&left, STR("\n"));
        struct ix_key_said said;
        if (!ix_key_read(line, &said) || !str_eq(said.pc, pc) || said.generation != *generation + 1 ||
            !ix_key_signed_by(said.signed_text, said.signature, *public_key)) {
            return false;
        }
        *generation = said.generation;
        *public_key = said.public_key;
    }
    return true;
}

// A whole line shown: the ix at its end, and when its first was, which that ix's own statement says.
struct ix_line {
    uint64_t generation;
    str public_key;
    int64_t founded;
};

// Whether what is shown is a line whole and proven: its lineage's birth's sign on that PC by the PC's device key, and the
// statements from the key that vouches for to its own.
STATUS static enum status ix_family_check(const struct auth_ix_key *k, str pc, str shown, str claim, struct ix_line *out,
                                          struct error *err) {
    str left = shown;
    str proof = str_cut(&left, STR("\n"));
    str family = left;
    while (family.len > 0 && !str_starts_with(family, STR("ix-family "))) {
        (void)str_cut(&family, STR("\n"));
    }
    str statements = str_slice(left, 0, left.len - family.len);
    statements = statements.len > 0 && statements.ptr[statements.len - 1] == '\n' ? str_slice(statements, 0, statements.len - 1)
                                                                                 : statements;
    str line = str_cut(&family, STR("\n"));
    str first = {};
    if (line.len == 0) {
        error_set(err, "no ix of that PC is known here");
        return status_failed;
    }
    if (!ix_family_read(k, line, pc, &first)) {
        error_set(err, "its birth's sign isn't of this lineage, or isn't by that PC's device key");
        return status_failed;
    }
    uint64_t generation = 0;
    str public_key = first;
    size_t space = str_find(proof, STR(" "));
    struct ix_key_said founder = {};
    str founding = statements;
    (void)ix_key_read(str_cut(&founding, STR("\n")), &founder);
    struct buf text;
    buf_init(&text, alloc_heap());
    bool is = ix_key_follow(statements, pc, &generation, &public_key) && generation > 0 && space < proof.len;
    if (is) {
        ix_key_proof(generation, claim, &text);
        is = ix_key_signed_by(buf_str(&text), str_slice(proof, space + 1, proof.len - space - 1), public_key);
    }
    buf_drop(&text);
    if (!is) {
        error_set(err, "it didn't prove it has the key its lineage's birth's sign leads to");
        return status_failed;
    }
    *out = (struct ix_line){.generation = generation, .public_key = public_key, .founded = founder.when};
    return status_ok;
}

// A whole line of pc's that doesn't lead on from the ix known here: that PC came back with nothing of its own, its disk lost,
// and is known again by its chip, which signs for no other PC (kb ix-trust-chain-of-life). Only by a line founded after
// the one known, or an older ix of that PC's, whose sign is as good, would come back in its place.
STATUS static enum status ix_known_again(struct auth_ix_key *k, const struct auth_ix_known_save *saved,
                                         const struct auth_ix_known_known *it, const struct ix_line *line, struct error *err) {
    const int64_t now = platform_unix_ms() / 1000;
    if (it->founded == 0) {
        error_set(err, "its line isn't the one of generation %" PRIu64 " known here, and when that one began was never shown here",
                  it->generation);
    } else if (it->founded > now) { // not cut to now: an older ix's line would then count as later
        error_set(err, "that PC's line known here began at %" PRId64 " (Unix seconds), which is still to come, as its clock was wrong "
                       "then: no other counts as later until then, or until this PC's ix-known.save is moved away",
                  it->founded);
    } else if (line->founded <= it->founded) {
        error_set(err, "its line began at %" PRId64 " (Unix seconds), and that PC's known here at %" PRId64 ": it is an older ix",
                  line->founded, it->founded);
    } else if (line->founded > now + 24LL * 60 * 60) {
        error_set(err, "its line began at %" PRId64 " (Unix seconds), more than a day from now: that PC's clock was wrong then",
                  line->founded);
    } else {
        enum status s = ix_known_keep(k, saved, it->pc, line->generation, line->public_key, line->founded, err);
        if (s == status_ok) {
            const struct platform_log_field fields[] = {{STR("pc"), it->pc, true}};
            platform_log_fields(logline_level_warn, STR("a PC's ix came back with a new key, known by that PC's chip"), fields, 1);
        }
        return s;
    }
    return status_failed;
}

// The statements in shown past generation, without its birth's sign, appended.
static void ix_key_since(str shown, uint64_t generation, struct buf *out) {
    while (shown.len > 0) {
        str line = str_cut(&shown, STR("\n"));
        struct ix_key_said said;
        if (!str_starts_with(line, STR("ix-family ")) && (!ix_key_read(line, &said) || said.generation > generation)) {
            buf_format(out, "%.*s\n", (int)line.len, line.ptr);
        }
    }
}

// Whether what is shown leads on from the ix known, and is that one's own: the generation and the key it has now.
STATUS static enum status ix_known_leads(const struct auth_ix_known_known *it, str shown, str claim, uint64_t *now, str *key,
                                         struct error *err) {
    str left = shown;
    str proof = str_cut(&left, STR("\n"));
    size_t space = str_find(proof, STR(" "));
    uint64_t says = 0;
    if (!ix_key_number(str_slice(proof, 0, space), &says) || says < it->generation) {
        error_set(err, "it is an older ix, generation %" PRIu64 ": that PC's is known as generation %" PRIu64, says,
                  it->generation);
        return status_failed;
    }
    *now = it->generation;
    *key = it->public_key;
    if (!ix_key_follow(left, it->pc, now, key) || *now != says) {
        error_set(err, "its statements don't lead from generation %" PRIu64 ", known here, to its own, %" PRIu64,
                  it->generation, says);
        return status_failed;
    }
    struct buf text;
    buf_init(&text, alloc_heap());
    ix_key_proof(says, claim, &text);
    bool is = space < proof.len &&
              ix_key_signed_by(buf_str(&text), str_slice(proof, space + 1, proof.len - space - 1), *key);
    buf_drop(&text);
    if (!is) {
        error_set(err, "it didn't prove it has the key of that PC's ix");
        return status_failed;
    }
    return status_ok;
}

STATUS static enum status ix_known_check(struct auth_ix_key *k, const struct auth_ix_known_save *saved, str pc, str shown,
                                         str claim, struct error *err) {
    const struct auth_ix_known_known *it = ix_known_of(saved, pc);
    struct ix_line line = {};
    if (it == nullptr) {
        enum status s = ix_family_check(k, pc, shown, claim, &line, err);
        return s == status_ok ? ix_known_keep(k, saved, pc, line.generation, line.public_key, line.founded, err) : s;
    }
    str rest = shown;
    str proof = str_cut(&rest, STR("\n"));
    struct buf since;
    buf_init(&since, alloc_heap());
    buf_format(&since, "%.*s\n", (int)proof.len, proof.ptr);
    ix_key_since(rest, it->generation, &since);
    uint64_t generation = 0;
    str public_key = {};
    struct error no_line = {};
    enum status s = ix_known_leads(it, buf_str(&since), claim, &generation, &public_key, err);
    if (s == status_ok) {
        int64_t founded = it->founded;
        if (founded == 0 && ix_family_check(k, pc, shown, claim, &line, &no_line) == status_ok) {
            founded = line.founded;
        }
        ix_whole_ask(k, pc, false);
        if (generation != it->generation || founded != it->founded) {
            s = ix_known_keep(k, saved, pc, generation, public_key, founded, err);
        }
        if (s != status_ok && generation == it->generation) { // the ix known already: when its line began is learnt another time
            const struct platform_log_field fields[] = {{STR("pc"), pc, true}, {STR("why"), error_text(err), true}};
            platform_log_fields(logline_level_warn, STR("when a PC's line of ixes began isn't kept"), fields, 2);
            s = status_ok;
        }
    } else if (ix_family_check(k, pc, shown, claim, &line, &no_line) == status_ok) {
        s = ix_known_again(k, saved, it, &line, err);
        ix_whole_ask(k, pc, false);
    } else {
        ix_whole_ask(k, pc, true);
    }
    buf_drop(&since);
    return s;
}

STATUS static enum status ix_who_check(void *ctx, str pc, str shown, str claim, struct error *err) {
    struct auth_ix_key *k = ctx;
    struct auth_ix_known_save *saved = nullptr;
    platform_mutex_lock(&k->lock);
    enum status s = ix_known_read(k, &saved, err);
    if (s == status_ok) {
        s = ix_known_check(k, saved, pc, shown, claim, err);
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

enum status auth_ix_known_say(struct auth_ix_key *k, struct buf *out, struct error *err) {
    struct auth_ix_known_save *saved = nullptr;
    platform_mutex_lock(&k->lock);
    enum status s = ix_known_read(k, &saved, err);
    if (s == status_ok) {
        for (size_t i = 0; i < saved->ixes.len; i++) {
            const struct auth_ix_known_known *it = &saved->ixes.items[i];
            buf_format(out, "%.*s %" PRIu64 " %.*s\n", (int)it->pc.len, it->pc.ptr, it->generation, (int)it->public_key.len,
                       it->public_key.ptr);
        }
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

// "<PC> <generation> <public key>", the key one that can check a signature.
static bool ix_known_line(str line, str *pc, uint64_t *generation, str *public_key) {
    size_t first = str_find(line, STR(" "));
    str rest = first < line.len ? str_slice(line, first + 1, line.len - first - 1) : STR("");
    size_t second = str_find(rest, STR(" "));
    *pc = str_slice(line, 0, first);
    *public_key = second < rest.len ? str_slice(rest, second + 1, rest.len - second - 1) : STR("");
    *generation = 0;
    for (size_t i = 0; i < second; i++) {
        if (i == 18 || rest.ptr[i] < '0' || rest.ptr[i] > '9') {
            return false;
        }
        *generation = *generation * 10 + (uint64_t)(rest.ptr[i] - '0');
    }
    struct buf point;
    buf_init(&point, alloc_heap());
    bool key = base64_decode(&point, base64_url_raw, *public_key) && point.len == 65 && point.ptr[0] == 4;
    buf_drop(&point);
    return key && pc->len > 0 && *generation > 0;
}

enum status auth_ix_known_hear(struct auth_ix_key *k, str said, void (*told)(void *ctx, str pc, uint64_t generation),
                               void *ctx, struct error *err) {
    str pc;
    str public_key;
    uint64_t generation = 0;
    for (str left = said; left.len > 0;) {
        if (!ix_known_line(str_cut(&left, STR("\n")), &pc, &generation, &public_key)) {
            error_set(err, "what it says of the ixes it knows doesn't read");
            return status_failed;
        }
    }
    enum status s = status_ok;
    platform_mutex_lock(&k->lock);
    for (str left = said; left.len > 0 && s == status_ok;) {
        (void)ix_known_line(str_cut(&left, STR("\n")), &pc, &generation, &public_key);
        struct auth_ix_known_save *saved = nullptr;
        // A PC with a device key here shows its line itself, and what another PC heard of it may be from before it came back.
        struct buf device;
        buf_init(&device, alloc_heap());
        bool itself = ix_family_device(k, pc, &device);
        buf_drop(&device);
        if (itself || str_eq(pc, k->of.pc)) {
            continue;
        }
        s = ix_known_read(k, &saved, err);
        if (s == status_ok) {
            const struct auth_ix_known_known *it = ix_known_of(saved, pc);
            if (it == nullptr || it->generation < generation) {
                s = ix_known_keep(k, saved, pc, generation, public_key, 0, err);
                if (s == status_ok) {
                    told(ctx, pc, generation);
                }
            }
            lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
        }
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

// Whether this ix's key is of a lineage, with its birth's sign, so that it may be known by that, and know another so.
static bool ix_who_family(void *ctx) {
    struct auth_ix_key *k = ctx;
    platform_mutex_lock(&k->lock);
    bool is = ix_family_has(k);
    platform_mutex_unlock(&k->lock);
    return is;
}

void auth_ix_key_who(struct auth_ix_key *k, struct authclient_link_who *out) {
    *out = (struct authclient_link_who){.ctx = k,
                                        .knows = ix_who_knows,
                                        .show = ix_who_show,
                                        .check = ix_who_check,
                                        .family = ix_who_family};
}

enum status auth_ix_key_lineage_of(str path, struct buf *out, struct error *err) {
    if (!platform_file_exists(path)) {
        return status_ok;
    }
    struct save_file save;
    bool held = false;
    if (save_open_at(path, auth_ix_key_save_declaration, &save, &held, err) != status_ok) {
        return status_failed;
    }
    struct auth_ix_key_save *saved = lang_new(alloc_heap(), &auth_ix_key_save_desc);
    enum save_got got;
    enum status s = save_read(&save, alloc_heap(), &auth_ix_key_save_desc, saved, &got, err);
    if (s == status_ok && got != save_got_none) {
        buf_put(out, saved->lineage);
    }
    lang_free(alloc_heap(), &auth_ix_key_save_desc, saved);
    save_close(&save);
    return s;
}

void auth_ix_key_lineage(struct auth_ix_key *k, struct buf *out) {
    platform_mutex_lock(&k->lock);
    if (k->key != 0) {
        buf_put(out, buf_str(&k->lineage));
    }
    platform_mutex_unlock(&k->lock);
}
