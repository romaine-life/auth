// ix's own key (auth_ix_key.h), signed for once and there again after a restart: what would lose it. The chip is a
// stand-in.
#include <stdio.h>
#include <string.h>

#include <auth_ix_key.h>
#include <platform/file.h>
#include <psa/crypto.h>
#include <save/kit.h>
#include <test_harness.h>

#include "ix_key_save/save.h"

#define KEY_SAVE "out/ix-key-one.save"
#define KEY_COPY "out/ix-key-two.save"

static uint8_t key_last_secret[32]; // what the chip was given last

// A chip whose key is its name's first letter.
STATUS static enum status key_lock(str name, str secret, struct buf *out, struct error *err) {
    (void)err;
    memcpy(key_last_secret, secret.ptr, sizeof key_last_secret);
    buf_put_byte(out, name.ptr[0]);
    for (size_t i = 0; i < secret.len; i++) {
        buf_put_byte(out, (char)(secret.ptr[i] ^ name.ptr[0]));
    }
    return status_ok;
}

STATUS static enum status key_unlock(str name, str locked, uint8_t *secret, size_t *len, struct error *err) {
    if (locked.len != 33 || locked.ptr[0] != name.ptr[0]) {
        error_set(err, "another chip's");
        return status_failed;
    }
    for (size_t i = 1; i < locked.len; i++) {
        secret[i - 1] = (uint8_t)(locked.ptr[i] ^ name.ptr[0]);
    }
    *len = locked.len - 1;
    return status_ok;
}

static const struct auth_ix_key_chip key_chip = {.lock = key_lock, .unlock = key_unlock};

static struct auth_ix_key *key_of(const char *save, const char *chip, const char *version) {
    return auth_ix_key_new(&(struct auth_ix_key_of){
        .save = str_from(save), .chip_key = str_from(chip), .pc = STR("pc"), .version = str_from(version), .chip = &key_chip});
}

static void key_copy(void) {
    struct error err;
    struct buf bytes;
    buf_init(&bytes, alloc_heap());
    CHECK(platform_file_read(STR(KEY_SAVE), &bytes, &err) == status_ok);
    CHECK(str_find(buf_str(&bytes), (str){(const char *)key_last_secret, sizeof key_last_secret}) == bytes.len);
    CHECK(platform_file_replace(STR(KEY_COPY), buf_str(&bytes), &err) == status_ok);
    buf_drop(&bytes);
}

static uint64_t key_generation(struct auth_ix_key *k, struct buf *public_key) {
    buf_clear(public_key);
    return auth_ix_key_generation(k, public_key);
}

// Its files lie in the temp folder, which a build has in memory: written beside the source they wait for the disk with all that is
// written there, for seconds.
static void in_temp(void) {
    struct buf temp;
    struct error err;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    CHECK(platform_set_current_dir(buf_str(&temp), &err) == status_ok);
    buf_drop(&temp);
}

TEST(a_key_is_signed_for_once_and_comes_back) {
    struct error err = {};
    in_temp();
    (void)platform_dir_create_all(STR("out"), &err);
    (void)platform_file_remove(STR(KEY_SAVE), &err);
    struct buf first, second, born, statement;
    buf_init(&first, alloc_heap());
    buf_init(&second, alloc_heap());
    buf_init(&born, alloc_heap());
    buf_init(&statement, alloc_heap());
    bool founded = false;
    bool saved = false;
    struct auth_ix_key *old = key_of(KEY_SAVE, "ours", "v1");
    CHECK(auth_ix_key_start(old, &founded, &err) == status_ok && founded);
    CHECK(key_generation(old, &first) == 1);
    auth_ix_key_free(old);
    key_copy();
    old = key_of(KEY_SAVE, "ours", "v1");
    CHECK(auth_ix_key_start(old, &founded, &err) == status_ok && !founded);
    CHECK(key_generation(old, &second) == 1 && str_eq(buf_str(&first), buf_str(&second)));

    // Until it is signed for, the new one is nobody, and the old one's key is what the save gives back.
    struct auth_ix_key *next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_born(next, &born, &err) == status_ok);
    CHECK(key_generation(next, &second) == 0);
    auth_ix_key_free(next);
    next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_ok && !founded);
    CHECK(key_generation(next, &second) == 1 && str_eq(buf_str(&first), buf_str(&second)));
    auth_ix_key_free(next);

    // Signed for: it is the next, after a crash too; the old one is none, and signs for no other.
    next = key_of(KEY_COPY, "ours", "v2");
    buf_clear(&born);
    CHECK(auth_ix_key_born(next, &born, &err) == status_ok);
    CHECK(auth_ix_key_sign(old, buf_str(&born), STR("v2"), &statement, &err) == status_ok);
    CHECK(key_generation(old, &second) == 0);
    struct buf again;
    buf_init(&again, alloc_heap());
    CHECK(auth_ix_key_sign(old, buf_str(&born), STR("v2"), &again, &err) == status_failed);
    buf_drop(&again);
    statement.ptr[statement.len - 4] ^= 1;
    CHECK(auth_ix_key_take(next, buf_str(&statement), &saved, &err) == status_failed);
    CHECK(key_generation(next, &second) == 0);
    statement.ptr[statement.len - 4] ^= 1;
    CHECK(auth_ix_key_take(next, buf_str(&statement), &saved, &err) == status_ok && saved);
    CHECK(key_generation(next, &second) == 2 && str_eq(buf_str(&born), buf_str(&second)));
    auth_ix_key_free(next);
    next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_ok && !founded);
    CHECK(key_generation(next, &second) == 2 && str_eq(buf_str(&born), buf_str(&second)));
    auth_ix_key_free(next);

    // On another PC the same save opens no key, founds nothing, and is left as it is.
    next = key_of(KEY_COPY, "theirs", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_failed && !founded);
    CHECK(key_generation(next, &second) == 0);
    auth_ix_key_free(next);
    next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_ok && key_generation(next, &second) == 2);
    auth_ix_key_free(next);
    auth_ix_key_free(old);
    buf_drop(&statement);
    buf_drop(&born);
    buf_drop(&second);
    buf_drop(&first);
}

// ---- a PC that lost its disk: a new chip key, and a first ix of its own

static psa_key_id_t device_keys[3]; // PC one's, and two's before and after
static size_t device_two;           // which of them the list has as two's; 3 is none

static psa_key_id_t device_of(size_t i) {
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    return device_keys[i] != 0 || psa_generate_key(&attrs, &device_keys[i]) == PSA_SUCCESS ? device_keys[i] : 0;
}

STATUS static enum status device_sign(str name, bool make, const uint8_t digest[32], uint8_t signature[64], struct error *err) {
    (void)make, (void)err;
    size_t len = 0;
    return psa_sign_hash(device_of((size_t)(name.ptr[0] - '0')), PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32, signature, 64, &len) ==
                   PSA_SUCCESS
               ? status_ok
               : status_failed;
}

static bool device_public(void *ctx, str pc, struct buf *out) {
    (void)ctx;
    if (str_eq(pc, STR("two")) && device_two == 3) {
        return false;
    }
    uint8_t point[65];
    size_t len = 0;
    bool got = psa_export_public_key(device_of(str_eq(pc, STR("one")) ? 0 : device_two), point, sizeof point, &len) == PSA_SUCCESS;
    buf_put(out, (str){(const char *)point, len});
    return got;
}

static const struct auth_ix_key_chip device_chip = {.lock = key_lock, .unlock = key_unlock, .sign = device_sign};

// A new ix of pc, whose saves are save and known, the one as it lies there; with a list of device keys, or none.
static struct auth_ix_key *device_ix_on(const char *pc, const char *device, const char *save, const char *known, bool list) {
    struct error err = {};
    (void)platform_file_remove(str_from(save), &err);
    struct auth_ix_key *k = auth_ix_key_new(&(struct auth_ix_key_of){
        .save = str_from(save), .known = str_from(known), .chip_key = STR("ours"), .pc = str_from(pc), .version = STR("v1"),
        .chip = &device_chip, .lineage = STR("l"), .device_key = str_from(device), .device_public = list ? device_public : nullptr});
    bool founded = false;
    return auth_ix_key_start(k, &founded, &err) == status_ok && founded ? k : nullptr;
}

// An ix of pc in a new home, whose saves are save and known.
static struct auth_ix_key *device_ix(const char *pc, const char *device, const char *save, const char *known) {
    struct error err = {};
    (void)platform_file_remove(str_from(known), &err);
    return device_ix_on(pc, device, save, known, true);
}

static bool device_signless; // there shows no birth's sign, as one of before they were

// Whether here takes the ix there for two's, as on one connection.
static bool device_takes(struct auth_ix_key *here, struct auth_ix_key *there) {
    struct authclient_link_who a, b;
    struct error err = {};
    struct buf shown;
    buf_init(&shown, alloc_heap());
    auth_ix_key_who(here, &a);
    auth_ix_key_who(there, &b);
    bool is = b.show(b.ctx, a.knows(a.ctx, STR("two")), STR("a claim"), &shown, &err) == status_ok;
    shown.len = device_signless ? str_find(buf_str(&shown), STR("ix-family ")) : shown.len;
    is = is && a.check(a.ctx, STR("two"), buf_str(&shown), STR("a claim"), &err) == status_ok;
    buf_drop(&shown);
    return is;
}

static void device_told(void *ctx, str pc, uint64_t generation) {
    (void)pc, (void)generation;
    ++*(int *)ctx;
}

TEST(a_pc_that_lost_its_disk_is_known_again) {
    in_temp();
    struct error err = {};
    (void)platform_dir_create_all(STR("out"), &err);
    struct buf word;
    buf_init(&word, alloc_heap());
    int told = 0;
    device_two = 1;
    struct auth_ix_key *one = device_ix("one", "0", "out/ix-key-three.save", "out/ix-known-three.save");
    struct auth_ix_key *two = device_ix("two", "1", "out/ix-key-four.save", "out/ix-known-four.save");
    CHECK(one != nullptr && two != nullptr);
    CHECK(device_takes(one, two) && device_takes(one, two));
    CHECK(auth_ix_known_say(one, &word, &err) == status_ok && str_starts_with(buf_str(&word), STR("two 1 ")));

    // Back with a new chip key: nobody until the list has it, then two's; the one before is none from there on.
    struct auth_ix_key *back = device_ix("two", "2", "out/ix-key-five.save", "out/ix-known-five.save");
    CHECK(back != nullptr && !device_takes(one, back) && device_takes(one, two));
    device_two = 2;
    CHECK(device_takes(one, back) && device_takes(one, back));
    CHECK(!device_takes(one, two));
    CHECK(auth_ix_known_hear(one, buf_str(&word), device_told, &told, &err) == status_ok && told == 0);
    CHECK(device_takes(one, back));

    // Back with the same chip key, whose file the nightly copies have, while a later generation is known than its own: refused once,
    // then two's by the later birth that key signed. The one before is none from there on, however often it asks, and the new
    // one is known all the while.
    struct buf born, statement;
    buf_init(&born, alloc_heap());
    buf_init(&statement, alloc_heap());
    struct auth_ix_key *next = auth_ix_key_new(&(struct auth_ix_key_of){
        .save = STR("out/ix-key-seven.save"), .known = STR("out/ix-known-five.save"), .chip_key = STR("ours"), .pc = STR("two"),
        .version = STR("v2"), .chip = &device_chip, .lineage = STR("l"), .device_key = STR("2"), .device_public = device_public});
    bool saved = false;
    CHECK(platform_file_read(STR("out/ix-key-five.save"), &born, &err) == status_ok &&
          platform_file_replace(STR("out/ix-key-seven.save"), buf_str(&born), &err) == status_ok);
    buf_clear(&born);
    CHECK(auth_ix_key_born(next, &born, &err) == status_ok &&
          auth_ix_key_sign(back, buf_str(&born), STR("v2"), &statement, &err) == status_ok &&
          auth_ix_key_take(next, buf_str(&statement), &saved, &err) == status_ok && saved && device_takes(one, next));
    // What fails in its name before each of its own attempts keeps it out neither with its birth's sign nor without.
    device_signless = true;
    CHECK(!device_takes(one, two) && device_takes(one, next) && !device_takes(one, two));
    device_signless = false;
    CHECK(device_takes(one, next));
    struct auth_ix_key *same = device_ix("two", "2", "out/ix-key-eight.save", "out/ix-known-eight.save");
    CHECK(same != nullptr && !device_takes(one, same) && device_takes(one, same) && device_takes(one, same));
    for (size_t i = 0; i < 3; i++) {
        CHECK(!device_takes(one, next));
    }
    CHECK(device_takes(one, same));
    auth_ix_key_free(same);
    auth_ix_key_free(next);
    buf_drop(&statement);
    buf_drop(&born);

    // Out of the house, its key gone from the list: none of two's is known, nor by a word from before, nor by an entry without
    // a device key, as builds before kept.
    device_two = 3;
    CHECK(!device_takes(one, back) && !device_takes(one, two));
    CHECK(auth_ix_known_hear(one, buf_str(&word), device_told, &told, &err) == status_ok && told == 0);
    CHECK(!device_takes(one, two));
    buf_clear(&word);
    CHECK(auth_ix_known_say(one, &word, &err) == status_ok && word.len == 0);
    device_two = 1;
    CHECK(device_takes(one, two) && auth_ix_known_say(one, &word, &err) == status_ok);
    (void)platform_file_remove(STR("out/ix-known-six.save"), &err);
    struct auth_ix_key *before = device_ix_on("one", "0", "out/ix-key-six.save", "out/ix-known-six.save", false);
    CHECK(before != nullptr && auth_ix_known_hear(before, buf_str(&word), device_told, &told, &err) == status_ok && told == 1);
    CHECK(device_takes(before, two) && !device_takes(before, back) && device_takes(before, two)); // it takes no birth's sign: no lock-out
    auth_ix_key_free(before);
    device_two = 3;
    before = device_ix_on("one", "0", "out/ix-key-six.save", "out/ix-known-six.save", true);
    CHECK(before != nullptr && !device_takes(before, two));
    auth_ix_key_free(before);
    auth_ix_key_free(back);
    auth_ix_key_free(two);
    auth_ix_key_free(one);
    buf_drop(&word);
}
