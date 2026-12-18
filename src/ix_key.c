// ix's own key (auth_ix_key.h).
#include "auth_internal.h"

#include "auth_ix_key.h"

#include <inttypes.h>
#include <string.h>

#include <mbedtls/platform_util.h>
#include <netclient.h>
#include <platform.h>
#include <psa/crypto.h>
#include <save.h>

#include "ix_key_save/save.h"
#include "ix_key_save/save.inc"
#include "ix_known_save/save.h"
#include "ix_known_save/save.inc"

enum : size_t { IX_KEY_PRIVATE = 32, IX_KEY_PUBLIC = 65, IX_KEY_SIGNATURE = 64, IX_KEY_WORDS = 7, IX_BIRTHS = 8, IX_MAC = 32 };

// A birth started here: the secret its new ix comes with, until when. Once it came, the ix of that PC known until
// then is kept, for a deployer that puts it back.
struct ix_birth {
    struct buf pc, secret;
    uint64_t until; // platform_timer_ms; 0: none
    bool came;
    uint64_t before; // its generation; 0 when none was known
    struct buf before_public;
};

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
    struct ix_birth births[IX_BIRTHS];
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
};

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
    bool digits = words[2].len < 19; // which any count of hand-overs is
    for (size_t i = 0; i < words[2].len && digits; i++) {
        digits = words[2].ptr[i] >= '0' && words[2].ptr[i] <= '9';
        out->generation = out->generation * 10 + (uint64_t)(words[2].ptr[i] - '0');
    }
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
    bool is = auth_base64_decode(public_key, true, &point) && auth_base64_decode(by, true, &signature) &&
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
    auth_base64(out, signature, len, true);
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
                                 : platform_chip_lock(k->of.chip_key, secret, out, err);
}

STATUS static enum status ix_key_unlock(const struct auth_ix_key *k, str locked, uint8_t secret[PLATFORM_CHIP_SECRET_MOST],
                                 size_t *len, struct error *err) {
    return k->of.chip != nullptr ? k->of.chip->unlock(k->of.chip_key, locked, secret, len, err)
                                 : platform_chip_unlock(k->of.chip_key, locked, secret, len, err);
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
    auth_base64(out, point, len, true);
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

static void ix_birth_over(struct ix_birth *b) {
    if (b->secret.len > 0) {
        mbedtls_platform_zeroize(b->secret.ptr, b->secret.len);
    }
    buf_clear(&b->secret);
    buf_clear(&b->pc);
    buf_clear(&b->before_public);
    b->until = 0;
    b->before = 0;
    b->came = false;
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
    for (size_t i = 0; i < IX_BIRTHS; i++) {
        buf_init(&k->births[i].pc, alloc_heap());
        buf_init(&k->births[i].secret, alloc_heap());
        buf_init(&k->births[i].before_public, alloc_heap());
    }
    buf_init(&k->unborn_public, alloc_heap());
    buf_init(&k->unborn_locked, alloc_heap());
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
    for (size_t i = 0; i < IX_BIRTHS; i++) {
        ix_birth_over(&k->births[i]);
        buf_drop(&k->births[i].before_public);
        buf_drop(&k->births[i].secret);
        buf_drop(&k->births[i].pc);
    }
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
                        : platform_chip_sign(k->of.device_key, k->of.device_make, d.bytes, signature, err);
    if (s == status_ok) {
        buf_clear(&k->family);
        buf_put(&k->family, buf_str(&text));
        buf_put_byte(&k->family, ' ');
        auth_base64(&k->family, signature, sizeof signature, true);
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
        has = auth_base64_decode(buf_str(&given), true, &point) && point.len == IX_KEY_PUBLIC;
    }
    if (has) {
        auth_base64(out, (const uint8_t *)point.ptr, point.len, true);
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

// pc's ix is known as that from now on, in the save and on the disk; with generation 0, none of that PC is.
STATUS static enum status ix_known_keep(struct auth_ix_key *k, const struct auth_ix_known_save *saved, str pc,
                                        uint64_t generation, str public_key, struct error *err) {
    size_t most = saved->ixes.len + 1;
    struct auth_ix_known_known *items = ALLOC_ZEROED(alloc_heap(), struct auth_ix_known_known, most);
    size_t n = 0;
    for (size_t i = 0; i < saved->ixes.len; i++) {
        if (!str_eq(saved->ixes.items[i].pc, pc)) {
            items[n++] = saved->ixes.items[i];
        }
    }
    if (generation != 0) {
        items[n++] = (struct auth_ix_known_known){.pc = pc, .generation = generation, .public_key = public_key};
    }
    const struct auth_ix_known_save save = {.ixes = {.items = items, .len = n}};
    enum status s = save_write(&k->known, &auth_ix_known_save_desc, &save, err);
    if (s == status_ok) {
        s = save_flush(&k->known, err);
    }
    ALLOC_DROP(alloc_heap(), items, most);
    return s;
}

static uint64_t ix_who_knows(void *ctx, str pc) {
    struct auth_ix_key *k = ctx;
    struct auth_ix_known_save *saved = nullptr;
    struct error ignored = {};
    uint64_t generation = 0;
    platform_mutex_lock(&k->lock);
    if (ix_known_read(k, &saved, &ignored) == status_ok) {
        const struct auth_ix_known_known *it = ix_known_of(saved, pc);
        generation = it != nullptr ? it->generation : 0;
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
    }
    platform_mutex_unlock(&k->lock);
    return generation;
}

// The first line of what *left has left, taken from it.
static str ix_key_line(str *left) {
    size_t end = str_find(*left, STR("\n"));
    str line = str_slice(*left, 0, end);
    *left = end < left->len ? str_slice(*left, end + 1, left->len - end - 1) : STR("");
    return line;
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
            str line = ix_key_line(&left);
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
        str line = ix_key_line(&left);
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

STATUS static enum status ix_known_keep(struct auth_ix_key *k, const struct auth_ix_known_save *saved, str pc,
                                        uint64_t generation, str public_key, struct error *err);

// An ix of a PC none of whose is known here: known by its lineage's birth's sign on that PC, and the statements from
// the key that vouches for to its own.
STATUS static enum status ix_family_check(struct auth_ix_key *k, const struct auth_ix_known_save *saved, str pc,
                                          str shown, str claim, struct error *err) {
    str left = shown;
    str proof = ix_key_line(&left);
    str family = left;
    while (family.len > 0 && !str_starts_with(family, STR("ix-family "))) {
        (void)ix_key_line(&family);
    }
    str statements = str_slice(left, 0, left.len - family.len);
    statements = statements.len > 0 && statements.ptr[statements.len - 1] == '\n' ? str_slice(statements, 0, statements.len - 1)
                                                                                 : statements;
    str line = ix_key_line(&family);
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
    return ix_known_keep(k, saved, pc, generation, public_key, err);
}

STATUS static enum status ix_known_check(struct auth_ix_key *k, const struct auth_ix_known_save *saved, str pc, str shown,
                                         str claim, struct error *err) {
    const struct auth_ix_known_known *it = ix_known_of(saved, pc);
    if (it == nullptr) {
        return ix_family_check(k, saved, pc, shown, claim, err);
    }
    str left = shown;
    str proof = ix_key_line(&left);
    size_t space = str_find(proof, STR(" "));
    uint64_t says = 0;
    for (size_t i = 0; i < space && i < 19; i++) {
        says = says * 10 + (uint64_t)(proof.ptr[i] - '0');
    }
    if (says < it->generation) {
        error_set(err, "it is an older ix, generation %" PRIu64 ": that PC's is known as generation %" PRIu64, says,
                  it->generation);
        return status_failed;
    }
    uint64_t generation = it->generation;
    str public_key = it->public_key;
    if (!ix_key_follow(left, pc, &generation, &public_key) || generation != says) {
        error_set(err, "its statements don't lead from generation %" PRIu64 ", known here, to its own, %" PRIu64,
                  it->generation, says);
        return status_failed;
    }
    struct buf text;
    buf_init(&text, alloc_heap());
    ix_key_proof(generation, claim, &text);
    bool is = space < proof.len &&
              ix_key_signed_by(buf_str(&text), str_slice(proof, space + 1, proof.len - space - 1), public_key);
    buf_drop(&text);
    if (!is) {
        error_set(err, "it didn't prove it has the key of that PC's ix");
        return status_failed;
    }
    return generation == it->generation ? status_ok : ix_known_keep(k, saved, pc, generation, public_key, err);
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

// ---- a birth

// What ends what is said in a birth: its MAC by the secret, over it and the claim it is said for. With out it
// is appended there as base64url; with is, *is says whether that is it.
STATUS static enum status ix_birth_mac(str secret, str said, str claim, struct buf *out, const str *is,
                                       struct error *err) {
    struct buf text, given;
    buf_init(&text, alloc_heap());
    buf_init(&given, alloc_heap());
    buf_format(&text, "ix-birth\n%.*s\n%.*s", (int)said.len, said.ptr, (int)claim.len, claim.ptr);
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_key_id_t key = 0;
    uint8_t mac[IX_MAC];
    size_t len = 0;
    const uint8_t *bytes = (const uint8_t *)text.ptr;
    bool ok = psa_import_key(&attrs, (const uint8_t *)secret.ptr, secret.len, &key) == PSA_SUCCESS;
    if (ok && is != nullptr) {
        ok = auth_base64_decode(*is, true, &given) &&
             psa_mac_verify(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), bytes, text.len, (const uint8_t *)given.ptr, given.len) ==
                 PSA_SUCCESS;
    } else if (ok) {
        ok = psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), bytes, text.len, mac, sizeof mac, &len) == PSA_SUCCESS;
        auth_base64(out, mac, len, true);
    }
    (void)psa_destroy_key(key);
    buf_drop(&given);
    buf_drop(&text);
    if (!ok) {
        error_set(err, "it isn't from one that has the birth's secret");
    }
    return ok ? status_ok : status_failed;
}

enum status auth_ix_birth_start(struct auth_ix_key *k, str pc, struct buf *secret, struct error *err) {
    uint8_t bytes[32];
    if (auth_random(bytes, sizeof bytes, err) != status_ok) {
        return status_failed;
    }
    const uint64_t now = platform_timer_ms();
    platform_mutex_lock(&k->lock);
    struct ix_birth *at = nullptr;
    for (size_t i = 0; i < IX_BIRTHS; i++) {
        struct ix_birth *b = &k->births[i];
        if (b->until <= now || str_eq(buf_str(&b->pc), pc)) {
            ix_birth_over(b);
            at = b;
        }
    }
    enum status s = status_failed;
    if (k->key == 0) {
        error_set(err, "this ix has no key of its own, so it can't sign for another");
    } else if (str_eq(pc, k->of.pc)) {
        error_set(err, "this PC's next ix is signed for as it takes over");
    } else if (at == nullptr) {
        error_set(err, "%zu births wait already", (size_t)IX_BIRTHS);
    } else {
        buf_put(&at->pc, pc);
        auth_base64(&at->secret, bytes, sizeof bytes, true);
        at->until = now + auth_ix_birth_ms;
        buf_put(secret, buf_str(&at->secret));
        s = status_ok;
    }
    platform_mutex_unlock(&k->lock);
    mbedtls_platform_zeroize(bytes, sizeof bytes);
    return s;
}

// The new ix: "<public key> <version>" and the MAC, a line each.
STATUS static enum status ix_who_birth_ask(void *ctx, str secret, str claim, struct buf *out, struct error *err) {
    struct auth_ix_key *k = ctx;
    struct buf said;
    buf_init(&said, alloc_heap());
    platform_mutex_lock(&k->lock);
    enum status s = status_failed;
    if (k->key != 0) {
        error_set(err, "this ix has a key already");
    } else if (ix_key_open(k, err) == status_ok && ix_key_make(k, err) == status_ok) {
        str version = k->of.version.len > 0 ? k->of.version : STR("-");
        buf_format(&said, "%.*s %.*s", (int)k->unborn_public.len, k->unborn_public.ptr, (int)version.len, version.ptr);
        buf_put(out, buf_str(&said));
        buf_put_byte(out, '\n');
        s = ix_birth_mac(secret, buf_str(&said), claim, out, nullptr, err);
    }
    platform_mutex_unlock(&k->lock);
    buf_drop(&said);
    return s;
}

// The deployer, with the birth's secret proven: the statement it signs for the new key, its own, and the MAC,
// a line each. The secret is good no more.
STATUS static enum status ix_birth_give(struct auth_ix_key *k, struct ix_birth *b, str said, str claim, struct buf *out,
                                        struct error *err) {
    struct auth_ix_known_save *saved = nullptr;
    struct buf given;
    buf_init(&given, alloc_heap());
    size_t space = str_find(said, STR(" "));
    str public_key = str_slice(said, 0, space);
    str version = space < said.len ? str_slice(said, space + 1, said.len - space - 1) : STR("");
    str pc = buf_str(&b->pc);
    enum status s = ix_known_read(k, &saved, err);
    if (s == status_ok) {
        const struct auth_ix_known_known *it = ix_known_of(saved, pc);
        uint64_t generation = it != nullptr ? it->generation + 1 : 1;
        s = ix_key_state(pc, generation, version, public_key, k->key, &given, err);
        if (s == status_ok) {
            b->before = generation - 1;
            buf_put(&b->before_public, it != nullptr ? it->public_key : STR(""));
            b->came = true;
            s = ix_known_keep(k, saved, pc, generation, public_key, err);
        }
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
    }
    if (s == status_ok) {
        buf_put_byte(&given, '\n');
        buf_put(&given, buf_str(&k->statement));
        buf_put(out, buf_str(&given));
        buf_put_byte(out, '\n');
        s = ix_birth_mac(buf_str(&b->secret), buf_str(&given), claim, out, nullptr, err);
    }
    buf_drop(&given);
    return s;
}

STATUS static enum status ix_who_birth_give(void *ctx, str pc, str asked, str claim, struct buf *out, struct error *err) {
    struct auth_ix_key *k = ctx;
    str mac = asked;
    str said = ix_key_line(&mac);
    enum status s = status_failed;
    platform_mutex_lock(&k->lock);
    struct ix_birth *b = nullptr;
    for (size_t i = 0; i < IX_BIRTHS; i++) {
        if (k->births[i].until > platform_timer_ms() && !k->births[i].came && str_eq(buf_str(&k->births[i].pc), pc)) {
            b = &k->births[i];
        }
    }
    if (k->key == 0) {
        error_set(err, "this ix has no key of its own now");
    } else if (b == nullptr) {
        error_set(err, "no ix is to be born on that PC now");
    } else if (ix_birth_mac(buf_str(&b->secret), said, claim, nullptr, &mac, err) == status_ok) {
        s = ix_birth_give(k, b, said, claim, out, err);
        if (b->came) {
            mbedtls_platform_zeroize(b->secret.ptr, b->secret.len);
            buf_clear(&b->secret);
        } else {
            ix_birth_over(b);
        }
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

// The birth started for pc, or nullptr. With the lock held.
static struct ix_birth *ix_birth_of(struct auth_ix_key *k, str pc) {
    for (size_t i = 0; i < IX_BIRTHS; i++) {
        if (k->births[i].until != 0 && str_eq(buf_str(&k->births[i].pc), pc)) {
            return &k->births[i];
        }
    }
    return nullptr;
}

bool auth_ix_birth_came(struct auth_ix_key *k, str pc) {
    platform_mutex_lock(&k->lock);
    const struct ix_birth *b = ix_birth_of(k, pc);
    bool came = b != nullptr && b->came;
    platform_mutex_unlock(&k->lock);
    return came;
}

enum status auth_ix_birth_end(struct auth_ix_key *k, str pc, bool stands, struct error *err) {
    enum status s = status_ok;
    platform_mutex_lock(&k->lock);
    struct ix_birth *b = ix_birth_of(k, pc);
    if (b != nullptr && b->came && !stands) {
        struct auth_ix_known_save *saved = nullptr;
        s = ix_known_read(k, &saved, err);
        if (s == status_ok) {
            s = ix_known_keep(k, saved, pc, b->before, buf_str(&b->before_public), err);
            lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
        }
    }
    if (b != nullptr) {
        ix_birth_over(b);
    }
    platform_mutex_unlock(&k->lock);
    return s;
}

STATUS static enum status ix_who_birth_take(void *ctx, str secret, str deployer, str given, str claim, struct error *err) {
    struct auth_ix_key *k = ctx;
    str mac = given;
    str mine = ix_key_line(&mac);
    str its = ix_key_line(&mac);
    str both = str_slice(given, 0, given.len - mac.len - 1);
    if (ix_birth_mac(secret, both, claim, nullptr, &mac, err) != status_ok) {
        return status_failed;
    }
    struct ix_key_said said, by;
    struct auth_ix_known_save *saved = nullptr;
    platform_mutex_lock(&k->lock);
    enum status s = status_failed;
    if (k->unborn == 0 || !ix_key_read(mine, &said) || !ix_key_read(its, &by) || !str_eq(said.pc, k->of.pc) ||
        !str_eq(by.pc, deployer) || !str_eq(said.public_key, buf_str(&k->unborn_public)) ||
        !ix_key_signed_by(said.signed_text, said.signature, by.public_key)) {
        error_set(err, "what the deployer sent isn't its signature for this ix's key");
    } else if (ix_known_read(k, &saved, err) == status_ok) {
        s = ix_known_keep(k, saved, deployer, by.generation, by.public_key, err);
        lang_free(alloc_heap(), &auth_ix_known_save_desc, saved);
    }
    if (s == status_ok) {
        // What an ix here was before isn't what leads to this one.
        buf_clear(&k->statement);
        buf_clear(&k->before);
        buf_clear(&k->family);
        buf_clear(&k->lineage);
        buf_put(&k->lineage, k->of.lineage);
        s = ix_key_become(k, mine, said.generation, err);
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
    bool key = auth_base64_decode(*public_key, true, &point) && point.len == 65 && point.ptr[0] == 4;
    buf_drop(&point);
    return key && pc->len > 0 && *generation > 0;
}

enum status auth_ix_known_hear(struct auth_ix_key *k, str said, void (*told)(void *ctx, str pc, uint64_t generation),
                               void *ctx, struct error *err) {
    str pc;
    str public_key;
    uint64_t generation = 0;
    for (str left = said; left.len > 0;) {
        if (!ix_known_line(ix_key_line(&left), &pc, &generation, &public_key)) {
            error_set(err, "what it says of the ixes it knows doesn't read");
            return status_failed;
        }
    }
    enum status s = status_ok;
    platform_mutex_lock(&k->lock);
    for (str left = said; left.len > 0 && s == status_ok;) {
        (void)ix_known_line(ix_key_line(&left), &pc, &generation, &public_key);
        struct auth_ix_known_save *saved = nullptr;
        if (str_eq(pc, k->of.pc)) {
            continue;
        }
        s = ix_known_read(k, &saved, err);
        if (s == status_ok) {
            const struct auth_ix_known_known *it = ix_known_of(saved, pc);
            if (it == nullptr || it->generation < generation) {
                s = ix_known_keep(k, saved, pc, generation, public_key, err);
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
    bool is = k->key != 0 && k->family.len > 0 && k->of.device_public != nullptr;
    platform_mutex_unlock(&k->lock);
    return is;
}

void auth_ix_key_who(struct auth_ix_key *k, struct authclient_link_who *out) {
    *out = (struct authclient_link_who){.ctx = k,
                                        .knows = ix_who_knows,
                                        .show = ix_who_show,
                                        .check = ix_who_check,
                                        .birth_ask = ix_who_birth_ask,
                                        .birth_give = ix_who_birth_give,
                                        .birth_take = ix_who_birth_take,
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
