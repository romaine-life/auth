// auth's store (src/store.c, ORD-1174): records written whole or not at all and read back as they
// were written, a stale read refused, and the folder started again holding the same.
#include <test_harness.h>
#include <string.h>

#include "../src/auth_internal.h"
#include "auth/records.h"

static void test_dir(const char *name, struct buf *out) {
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-store-%s-%u", name, (unsigned)platform_process_id());
    buf_init(out, alloc_heap());
    platform_path_join(out, buf_str(&temp), buf_str(&leaf));
    struct error err;
    (void)platform_dir_remove_all(buf_str(out), &err);
    buf_drop(&leaf);
    buf_drop(&temp);
}

// The keys a list was told, a line each, with the user's email.
static bool each_user(void *ctx, str key, uint64_t version, const void *msg) {
    struct buf *out = ctx;
    const struct auth_rec_user *u = msg;
    buf_format(out, "%.*s %.*s %s\n", (int)key.len, key.ptr, (int)u->email.len, u->email.ptr, version > 0 ? "v" : "-");
    return true;
}

TEST(records_are_written_whole_read_back_and_kept_across_a_restart) {
    struct buf dir;
    test_dir("records", &dir);
    struct auth_store *s = nullptr;
    struct error err;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&dir), &s, &err), status_ok);
    struct buf why;
    buf_init(&why, alloc_heap());

    // A user and their account, in one change.
    struct auth_rec_user ada = {
        .email = STR("ada@example.com"), .name = STR("Ada"), .role = STR("admin"), .apps = STR("{}"), .created_ms = 1};
    struct auth_rec_account acct = {.user = STR("u1"), .provider = STR("microsoft"), .account = STR("ms-1")};
    struct auth_store_put puts[] = {
        {.record = auth_record_user, .key = STR("u1"), .msg = &ada},
        {.record = auth_record_account, .key = STR("a1"), .msg = &acct},
    };
    enum house_result r;
    CHECK_EQ(auth_store_change(s, puts, 2, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_DONE);

    struct auth_rec_user *got = lang_new(alloc_heap(), auth_record_desc(auth_record_user));
    uint64_t version = 0;
    bool found = false;
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u1"), got, &version, &found, &err), status_ok);
    CHECK(found);
    CHECK(version > 0U);
    CHECK_STR_EQ(got->email, STR("ada@example.com"));
    CHECK_STR_EQ(got->role, STR("admin"));
    CHECK_EQ(got->created_ms, (int64_t)1);

    // Written again from a version not read: refused, nothing changed.
    struct auth_rec_user eve = {.email = STR("eve@example.com"), .name = STR("Eve"), .role = STR("pending")};
    struct auth_store_put stale = {.record = auth_record_user, .key = STR("u1"), .version = 0, .msg = &eve};
    CHECK_EQ(auth_store_change(s, &stale, 1, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_STALE);
    CHECK(why.len > 0U);

    // From the version read: done.
    ada.role = STR("user");
    struct auth_store_put fresh = {.record = auth_record_user, .key = STR("u1"), .version = version, .msg = &ada};
    CHECK_EQ(auth_store_change(s, &fresh, 1, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_DONE);

    // A batch with one stale record is refused whole: u2 isn't made.
    struct auth_store_put batch[] = {
        {.record = auth_record_user, .key = STR("u2"), .msg = &eve},
        {.record = auth_record_user, .key = STR("u1"), .version = version, .msg = &eve},
    };
    CHECK_EQ(auth_store_change(s, batch, 2, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_STALE);
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u2"), got, &version, &found, &err), status_ok);
    CHECK(!found);
    CHECK_EQ(version, (uint64_t)0);

    struct auth_store_put second = {.record = auth_record_user, .key = STR("u2"), .msg = &eve};
    CHECK_EQ(auth_store_change(s, &second, 1, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_DONE);

    struct buf list;
    buf_init(&list, alloc_heap());
    CHECK_EQ(auth_store_each(s, auth_record_user, STR(""), each_user, &list, &err), status_ok);
    CHECK_STR_EQ(buf_str(&list), STR("u1 ada@example.com v\nu2 eve@example.com v\n"));
    buf_clear(&list);
    CHECK_EQ(auth_store_each(s, auth_record_user, STR("u1"), each_user, &list, &err), status_ok);
    CHECK_STR_EQ(buf_str(&list), STR("u2 eve@example.com v\n"));
    auth_store_close(s);

    // Started again on the folder: the same records, and the types declared again as they were.
    s = nullptr;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&dir), &s, &err), status_ok);
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u1"), got, &version, &found, &err), status_ok);
    CHECK(found);
    CHECK_STR_EQ(got->role, STR("user"));
    struct auth_rec_account *a = lang_new(alloc_heap(), auth_record_desc(auth_record_account));
    CHECK_EQ(auth_store_get(s, auth_record_account, STR("a1"), a, &version, &found, &err), status_ok);
    CHECK(found);
    CHECK_STR_EQ(a->provider, STR("microsoft"));
    buf_clear(&list);
    CHECK_EQ(auth_store_each(s, auth_record_user, STR(""), each_user, &list, &err), status_ok);
    CHECK_STR_EQ(buf_str(&list), STR("u1 ada@example.com v\nu2 eve@example.com v\n"));

    // Removed from the version read.
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u2"), got, &version, &found, &err), status_ok);
    struct auth_store_put rm = {.record = auth_record_user, .key = STR("u2"), .version = version};
    CHECK_EQ(auth_store_change(s, &rm, 1, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_DONE);
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u2"), got, &version, &found, &err), status_ok);
    CHECK(!found);

    auth_store_close(s);
    lang_free(alloc_heap(), auth_record_desc(auth_record_account), a);
    lang_free(alloc_heap(), auth_record_desc(auth_record_user), got);
    (void)platform_dir_remove_all(buf_str(&dir), &err);
    buf_drop(&list);
    buf_drop(&why);
    buf_drop(&dir);
}

TEST(every_record_type_has_a_name_and_a_message) {
    for (uint32_t i = 0; i < AUTH_RECORD_COUNT; i++) {
        str type = auth_record_type((enum auth_record)i);
        CHECK(str_starts_with(type, STR("auth.")));
        CHECK(auth_record_desc((enum auth_record)i) != nullptr);
    }
    CHECK_STR_EQ(auth_record_type(auth_record_break_glass_grant), STR("auth.break-glass-grant"));
    CHECK(auth_record_desc(auth_record_azure_grant) == auth_record_desc(auth_record_break_glass_grant));
}

TEST(an_empty_change_is_refused_at_once) {
    struct buf dir;
    test_dir("empty", &dir);
    struct auth_store *s = nullptr;
    struct error err;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&dir), &s, &err), status_ok);
    struct buf why;
    buf_init(&why, alloc_heap());
    enum house_result r;
    CHECK_EQ(auth_store_change(s, nullptr, 0, &r, &why, &err), status_failed);
    auth_store_close(s);
    (void)platform_dir_remove_all(buf_str(&dir), &err);
    buf_drop(&why);
    buf_drop(&dir);
}

// A move's pause lets go of the store's files: another member (the next build's) opens them and
// writes, and once the move is off the store goes on from what they hold then.
TEST(a_paused_store_is_opened_by_another_and_goes_on_with_what_it_wrote) {
    struct buf dir;
    test_dir("paused", &dir);
    struct auth_store *s = nullptr;
    struct error err;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&dir), &s, &err), status_ok);
    auth_store_pause(s);
    CHECK(auth_store_paused(s));

    struct auth_store *next = nullptr;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&dir), &next, &err), status_ok);
    struct buf why;
    buf_init(&why, alloc_heap());
    struct auth_rec_user ada = {.email = STR("ada@example.com"), .name = STR("Ada"), .role = STR("user")};
    struct auth_store_put put = {.record = auth_record_user, .key = STR("u1"), .msg = &ada};
    enum house_result r;
    CHECK_EQ(auth_store_change(next, &put, 1, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_DONE);
    auth_store_close(next);

    CHECK_EQ(auth_store_resume(s, &err), status_ok);
    CHECK(!auth_store_paused(s));
    struct auth_rec_user *got = lang_new(alloc_heap(), auth_record_desc(auth_record_user));
    uint64_t version = 0;
    bool found = false;
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u1"), got, &version, &found, &err), status_ok);
    CHECK(found);
    CHECK_STR_EQ(got->email, STR("ada@example.com"));
    lang_free(alloc_heap(), auth_record_desc(auth_record_user), got);
    auth_store_close(s);
    CHECK_EQ(platform_dir_remove_all(buf_str(&dir), &err), status_ok);
    buf_drop(&why);
    buf_drop(&dir);
}
