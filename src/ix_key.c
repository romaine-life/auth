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

enum : size_t { IX_KEY_PRIVATE = 32, IX_KEY_PUBLIC = 65, IX_KEY_SIGNATURE = 64, IX_KEY_WORDS = 7 };

struct auth_ix_key {
    struct platform_mutex lock;
    struct auth_ix_key_of of;
    struct save_file save;
    bool open;
    // The save as last read or written: this ix's, or, until it is signed for, the ix before it's.
    struct buf statement;
    struct buf locked;
    uint64_t generation;  // of key
    psa_key_id_t key;     // vouched for
    psa_key_id_t unborn;  // made, and not yet vouched for
    struct buf unborn_public;
    struct buf unborn_locked;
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

// Whether the key whose public half that is signed what's said.
static bool ix_key_signed_by(const struct ix_key_said *said, str public_key) {
    struct buf point, signature;
    buf_init(&point, alloc_heap());
    buf_init(&signature, alloc_heap());
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_key_id_t id = 0;
    bool is = auth_base64_decode(public_key, true, &point) && auth_base64_decode(said->signature, true, &signature) &&
              point.len == IX_KEY_PUBLIC &&
              psa_import_key(&attrs, (const uint8_t *)point.ptr, point.len, &id) == PSA_SUCCESS &&
              psa_verify_message(id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)said->signed_text.ptr,
                                 said->signed_text.len, (const uint8_t *)signature.ptr, signature.len) == PSA_SUCCESS;
    (void)psa_destroy_key(id);
    buf_drop(&signature);
    buf_drop(&point);
    return is;
}

// The statement for public_key, signed with key, appended to out.
STATUS static enum status ix_key_state(str pc, uint64_t generation, str version, str public_key, psa_key_id_t key,
                                       struct buf *out, struct error *err) {
    struct buf text;
    buf_init(&text, alloc_heap());
    version = version.len > 0 ? version : STR("-");
    buf_format(&text, "ix-key %.*s %" PRIu64 " %.*s %.*s %" PRId64, (int)pc.len, pc.ptr, generation, (int)version.len,
               version.ptr, (int)public_key.len, public_key.ptr, platform_unix_ms() / 1000);
    uint8_t signature[IX_KEY_SIGNATURE];
    size_t len = 0;
    psa_status_t st = psa_sign_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), (const uint8_t *)text.ptr, text.len,
                                       signature, sizeof signature, &len);
    buf_put_byte(&text, ' ');
    auth_base64(&text, signature, len, true);
    struct ix_key_said said;
    enum status s = status_failed;
    if (st != PSA_SUCCESS) {
        error_set(err, "ix's key didn't sign: PSA status %d", (int)st);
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
    if (s == status_ok && got != save_got_none) {
        struct ix_key_said said;
        buf_put(&k->statement, saved->statement);
        buf_put(&k->locked, saved->locked);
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
    buf_clear(&k->statement);
    buf_put(&k->statement, statement);
    buf_clear(&k->locked);
    buf_put(&k->locked, buf_str(&k->unborn_locked));
    const struct auth_ix_key_save save = {.statement = buf_str(&k->statement), .locked = buf_str(&k->locked)};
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

STATUS static enum status ix_key_found(struct auth_ix_key *k, struct error *err) {
    struct buf statement;
    buf_init(&statement, alloc_heap());
    enum status s = ix_key_make(k, err);
    if (s == status_ok) {
        s = ix_key_state(k->of.pc, 1, k->of.version, buf_str(&k->unborn_public), k->unborn, &statement, err);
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
              ix_key_signed_by(&said, before.public_key);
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
