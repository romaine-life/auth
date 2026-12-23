// ix's own key (auth_ix_key.h): what would lose it, let it out, or leave a PC with two ixes that are current,
// or none. The chip is a stand-in, and each ix has a copy of the save, as one process can't lend itself one.
#include <stdio.h>
#include <string.h>

#include <auth_ix_key.h>
#include <platform.h>
#include <psa/crypto.h>
#include <save.h>
#include <save/kit.h>
#include <test_harness.h>

#include "ix_key_save/save.h"
#include "ix_known_save/save.h"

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

TEST(a_key_is_signed_for_once_and_comes_back) {
    struct error err = {};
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

// A later build must read this one's save, or a PC's ix loses its key at a release.
TEST(the_keys_save_is_read_by_later_builds) {
    struct auth_ix_key_save one = {.statement = STR("ix-key pc 1 v1 key 1 signature"), .locked = STR("locked"), .before = STR("ix-key pc 0 v0 key 0 signature\n"), .lineage = STR("4-abc"), .family = STR("ix-family 4-abc pc key signature")};
    const void *samples[] = {&one};
    struct save_kit kit = {&auth_ix_key_save_desc, auth_ix_key_save_declaration, samples, 1, .kept = "test/ix_key"};
    struct error err = {};
    if (save_kit_check(&kit, &err) != status_ok) {
        FAIL("%.*s", (int)error_text(&err).len, error_text(&err).ptr);
    }
}

// ---- a PC that lost its disk (auth_ix_key.h)

// Two PCs' device keys, and one that is no PC's: a stand-in for their chips, each by its name.
static const char *const device_names[] = {"one", "two", "other"};
static psa_key_id_t device_keys[3];

static int family_wrong; // what a helper found wrong: a check ends its function, and these answer
static void family_must(bool is) {
    family_wrong += is ? 0 : 1;
}

static psa_key_id_t device_of(str name) {
    for (size_t i = 0; i < 3; i++) {
        if (str_eq(name, str_from(device_names[i]))) {
            psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
            psa_set_key_bits(&attrs, 256);
            psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH);
            psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
            family_must(device_keys[i] != 0 || psa_generate_key(&attrs, &device_keys[i]) == PSA_SUCCESS);
            return device_keys[i];
        }
    }
    return 0;
}

STATUS static enum status device_sign(str name, bool make, const uint8_t digest[32], uint8_t signature[64], struct error *err) {
    (void)make;
    size_t len = 0;
    if (psa_sign_hash(device_of(name), PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32, signature, 64, &len) != PSA_SUCCESS) {
        error_set(err, "the stand-in didn't sign");
        return status_failed;
    }
    return status_ok;
}

static bool device_public(void *ctx, str pc, struct buf *out) {
    (void)ctx;
    uint8_t point[65];
    size_t len = 0;
    if (str_eq(pc, STR("other")) || psa_export_public_key(device_of(pc), point, sizeof point, &len) != PSA_SUCCESS) {
        return false;
    }
    buf_put(out, (str){(const char *)point, len});
    return true;
}

static const struct auth_ix_key_chip device_chip = {.lock = key_lock, .unlock = key_unlock, .sign = device_sign};

// An ix of pc not started yet, vouched for by device, whose files' names begin with files.
static struct auth_ix_key *family_new(const char *pc, const char *device, const char *files) {
    static char paths[32][64]; // an ix keeps its paths: more than a test makes
    static size_t used;
    char *save = paths[used++ % 32], *known = paths[used++ % 32];
    (void)snprintf(save, 64, "out/%s-key.save", files);
    (void)snprintf(known, 64, "out/%s-known.save", files);
    return auth_ix_key_new(&(struct auth_ix_key_of){
        .save = str_from(save), .known = str_from(known), .chip_key = STR("ours"), .pc = str_from(pc), .version = STR("v1"),
        .chip = &device_chip, .lineage = STR("4-abc"), .device_key = str_from(device), .device_public = device_public});
}

// One started: anew, with none of its files, or from them.
static struct auth_ix_key *family_ix(const char *pc, const char *device, const char *files, bool anew) {
    struct error err = {};
    char path[64];
    const char *const its[] = {"key", "known"};
    for (size_t i = 0; i < 2 && anew; i++) {
        (void)snprintf(path, sizeof path, "out/%s-%s.save", files, its[i]);
        (void)platform_file_remove(str_from(path), &err);
    }
    struct auth_ix_key *k = family_new(pc, device, files);
    bool founded = false;
    family_must(auth_ix_key_start(k, &founded, &err) == status_ok && founded == anew);
    return k;
}

// Whether here takes the ix there for pc's, on one connection (authclient_link.h).
static bool family_takes(struct auth_ix_key *here, struct auth_ix_key *there, const char *pc) {
    struct authclient_link_who a, b;
    struct error err = {};
    struct buf shown;
    buf_init(&shown, alloc_heap());
    auth_ix_key_who(here, &a);
    auth_ix_key_who(there, &b);
    bool is = b.show(b.ctx, a.knows(a.ctx, str_from(pc)), STR("a claim"), &shown, &err) == status_ok &&
              a.check(a.ctx, str_from(pc), buf_str(&shown), STR("a claim"), &err) == status_ok;
    buf_drop(&shown);
    return is;
}

// The ix after there, in a copy of its save, made while nothing has it open: an ix locks its own. there keeps what it was, as
// from a copy of its disk: it is opened again.
static struct auth_ix_key *family_next(struct auth_ix_key **there, const char *pc, const char *from, const char *to) {
    char path[64];
    struct error err = {};
    struct buf bytes, born, statement;
    buf_init(&bytes, alloc_heap());
    buf_init(&born, alloc_heap());
    buf_init(&statement, alloc_heap());
    auth_ix_key_free(*there);
    (void)snprintf(path, sizeof path, "out/%s-key.save", from);
    family_must(platform_file_read(str_from(path), &bytes, &err) == status_ok);
    (void)snprintf(path, sizeof path, "out/%s-key.save", to);
    family_must(platform_file_replace(str_from(path), buf_str(&bytes), &err) == status_ok);
    *there = family_ix(pc, pc, from, false);
    struct auth_ix_key *next = family_new(pc, pc, to);
    bool saved = false;
    family_must(auth_ix_key_born(next, &born, &err) == status_ok);
    family_must(auth_ix_key_sign(*there, buf_str(&born), STR("v1"), &statement, &err) == status_ok);
    family_must(auth_ix_key_take(next, buf_str(&statement), &saved, &err) == status_ok && saved);
    auth_ix_key_free(*there);
    *there = family_ix(pc, pc, from, false);
    buf_drop(&statement);
    buf_drop(&born);
    buf_drop(&bytes);
    return next;
}

static void family_told(void *ctx, str pc, uint64_t generation) {
    (void)pc, (void)generation;
    (*(int *)ctx)++;
}

static void family_free(struct auth_ix_key **all, size_t n) {
    for (size_t i = 0; i < n; i++) {
        auth_ix_key_free(all[i]);
    }
}

TEST(a_pc_that_lost_its_disk_is_known_again_by_its_chip) {
    struct error err = {};
    (void)platform_dir_create_all(STR("out"), &err);
    struct auth_ix_key *one = family_ix("one", "one", "one", true);
    struct auth_ix_key *first = family_ix("two", "two", "two-a", true);
    CHECK(family_takes(one, first, "two"));
    struct auth_ix_key *second = family_next(&first, "two", "two-a", "two-b");
    CHECK(family_wrong == 0);
    CHECK(family_takes(one, second, "two") && family_takes(one, second, "two"));
    CHECK(!family_takes(one, first, "two") && !family_takes(one, first, "two") && family_takes(one, second, "two"));
    struct buf word;
    buf_init(&word, alloc_heap());
    CHECK(auth_ix_known_say(one, &word, &err) == status_ok && str_starts_with(buf_str(&word), STR("two 2 ")));

    // Its disk lost: refused once, asked for its whole line, and known. Lines are told apart by the second they began.
    platform_retry_pause_ms(1100);
    struct auth_ix_key *back = family_ix("two", "two", "two-c", true);
    CHECK(!family_takes(one, back, "two"));
    CHECK(family_takes(one, back, "two") && family_takes(one, back, "two"));
    // The ix before, whose sign is by the same chip, never again; nor by what another PC heard before.
    int told = 0;
    CHECK(!family_takes(one, second, "two") && !family_takes(one, second, "two") && !family_takes(one, second, "two"));
    CHECK(auth_ix_known_hear(one, buf_str(&word), family_told, &told, &err) == status_ok && told == 0);
    CHECK(!family_takes(one, second, "two") && family_takes(one, back, "two"));
    // It goes on from there as any does.
    struct auth_ix_key *on = family_next(&back, "two", "two-c", "two-d");
    CHECK(family_takes(one, on, "two") && !family_takes(one, back, "two"));

    // One that says it is that PC, by another chip, is never it.
    struct auth_ix_key *other = family_ix("two", "other", "two-e", true);
    CHECK(!family_takes(one, other, "two") && !family_takes(one, other, "two") && !family_takes(one, other, "two"));
    CHECK(family_takes(one, on, "two"));
    struct auth_ix_key *all[] = {one, first, second, back, on, other};
    CHECK(family_wrong == 0);
    family_free(all, sizeof all / sizeof all[0]);
    buf_drop(&word);
}

// What the builds before kept says nothing of when a line began: such a PC is taken as before, and that is learnt then.
TEST(a_pc_known_from_before_shows_its_line_once) {
    struct error err = {};
    (void)platform_dir_create_all(STR("out"), &err);
    struct auth_ix_key *first = family_ix("two", "two", "two-a", true);
    struct auth_ix_key *second = family_next(&first, "two", "two-a", "two-b");
    CHECK(family_wrong == 0);
    (void)platform_file_remove(STR("out/one-known.save"), &err);
    struct save_file file;
    bool held = false;
    CHECK(save_open_at(STR("out/one-known.save"), auth_ix_known_save_declaration, &file, &held, &err) == status_ok);
    struct buf key;
    buf_init(&key, alloc_heap());
    CHECK(auth_ix_key_generation(second, &key) == 2);
    struct auth_ix_known_known had = {.pc = STR("two"), .generation = 2, .public_key = buf_str(&key)};
    const struct auth_ix_known_save save = {.ixes = {.items = &had, .len = 1}};
    CHECK(save_write(&file, &auth_ix_known_save_desc, &save, &err) == status_ok && save_flush(&file, &err) == status_ok);
    save_close(&file);
    (void)platform_file_remove(STR("out/one-key.save"), &err);
    struct auth_ix_key *one = family_new("one", "one", "one");
    bool founded = false;
    CHECK(auth_ix_key_start(one, &founded, &err) == status_ok && founded);
    platform_retry_pause_ms(1100);
    struct auth_ix_key *back = family_ix("two", "two", "two-c", true);
    CHECK(!family_takes(one, back, "two") && !family_takes(one, back, "two")); // nothing says yet which is the older
    CHECK(family_takes(one, second, "two"));
    CHECK(!family_takes(one, back, "two") && family_takes(one, back, "two"));
    CHECK(!family_takes(one, second, "two") && !family_takes(one, second, "two"));
    struct auth_ix_key *all[] = {one, first, second, back};
    CHECK(family_wrong == 0);
    family_free(all, sizeof all / sizeof all[0]);
    buf_drop(&key);
}
