// `romaine-auth import` (src/import.c, ORD-1174): continue_request's rows dropped, as the cloud's dump
// holds them (SES-1020), and a store already holding records refused with its files untouched, the
// same dump then going into a new folder.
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
    buf_format(&leaf, "auth-import-%s-%u", name, (unsigned)platform_process_id());
    buf_init(out, alloc_heap());
    platform_path_join(out, buf_str(&temp), buf_str(&leaf));
    struct error err;
    (void)platform_dir_remove_all(buf_str(out), &err);
    buf_drop(&leaf);
    buf_drop(&temp);
}

static void test_path(const struct buf *dir, const char *name, struct buf *out) {
    buf_init(out, alloc_heap());
    platform_path_join(out, buf_str(dir), str_from(name));
}

static bool contains(str s, const char *needle) {
    return str_find(s, str_from(needle)) < s.len;
}

// A made-up dump in pg_dump's plain format and name order, as the cloud's is: a user carried, and
// continue_request's rows (one decided, one left pending) and a session's dropped.
static const char dump_text[] =
    "--\n-- PostgreSQL database dump\n--\n\nSET client_encoding = 'UTF8';\n\n"
    "COPY public.continue_request (id, machine_subject, device_name, session, reason, status, created_at, "
    "request_expires_at, decided_at, decided_by_email) FROM stdin;\n"
    "cont_a1\tmachine:u1\tnelson-pc\tsess-1\tfinish the docs\tapproved\t2026-11-30 10:00:00\t"
    "2026-11-30 10:30:00\t2026-11-30 10:05:00\tada@example.com\n"
    "cont_b2\tmachine:u1\tnelson-pc\tsess-2\tone more\tpending\t2026-12-01 09:00:00\t2026-12-01 09:30:00\t\\N\t\\N\n"
    "\\.\n\n"
    "COPY public.session (id, user_id, token, expires_at, created_at, updated_at) FROM stdin;\n"
    "s1\tu1\tSESSION-TOKEN-1\t2026-05-08 12:00:00\t2026-05-01 12:00:00\t2026-05-01 12:00:00\n"
    "\\.\n\n"
    "COPY public.\"user\" (id, email, name, email_verified, image, role, apps, created_at, updated_at) FROM stdin;\n"
    "u1\tada@example.com\tAda\tt\t\\N\tadmin\t{}\t2026-05-01 12:34:56\t2026-05-01 12:34:56\n"
    "\\.\n\n"
    "--\n-- PostgreSQL database dump complete\n--\n";

TEST(continue_request_rows_are_dropped_and_the_rest_carried) {
    struct buf dir;
    test_dir("continue", &dir);
    struct auth_store *s = nullptr;
    struct error err;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&dir), &s, &err), status_ok);
    struct buf keys;
    buf_init(&keys, alloc_heap());
    struct auth_import_counts counts;
    CHECK_EQ(auth_import(s, str_from(dump_text), &keys, &counts, &err), status_ok);
    CHECK_EQ(counts.carried[auth_record_user], 1U);
    struct buf summary;
    buf_init(&summary, alloc_heap());
    auth_import_summary(&counts, &summary);
    CHECK(contains(buf_str(&summary), "dropped: session 1, continue_request 2"));

    struct auth_rec_user *got = lang_new(alloc_heap(), auth_record_desc(auth_record_user));
    uint64_t version = 0;
    bool found = false;
    CHECK_EQ(auth_store_get(s, auth_record_user, STR("u1"), got, &version, &found, &err), status_ok);
    CHECK(found);
    CHECK_STR_EQ(got->email, STR("ada@example.com"));
    lang_free(alloc_heap(), auth_record_desc(auth_record_user), got);

    buf_drop(&summary);
    buf_drop(&keys);
    auth_store_close(s);
    (void)platform_dir_remove_all(buf_str(&dir), &err);
    buf_drop(&dir);
}

// Every file in dir, its name and bytes, a line each, in the order the folder lists them.
static void snapshot(const struct buf *dir, struct buf *out) {
    struct platform_buf_list names;
    platform_buf_list_init(&names, alloc_heap());
    struct error err;
    CHECK_EQ(platform_dir_list(buf_str(dir), &names, &err), status_ok);
    for (size_t i = 0; i < names.len; i++) {
        struct buf path;
        buf_init(&path, alloc_heap());
        platform_path_join(&path, buf_str(dir), buf_str(&names.items[i]));
        struct buf bytes;
        buf_init(&bytes, alloc_heap());
        CHECK_EQ(platform_file_read(buf_str(&path), &bytes, &err), status_ok);
        buf_put(out, buf_str(&names.items[i]));
        buf_format(out, " %zu:", bytes.len);
        buf_put(out, buf_str(&bytes));
        buf_put_byte(out, '\n');
        buf_drop(&bytes);
        buf_drop(&path);
    }
    platform_buf_list_drop(&names);
}

TEST(a_store_holding_records_is_refused_untouched_and_a_new_folder_takes_the_import) {
    struct buf work;
    test_dir("refused", &work);
    struct error err;
    CHECK_EQ(platform_dir_create_all(buf_str(&work), &err), status_ok);
    struct buf store;
    struct buf fresh;
    struct buf dump;
    struct buf keys;
    test_path(&work, "store", &store);
    test_path(&work, "store.new", &fresh);
    test_path(&work, "dump.sql", &dump);
    test_path(&work, "previous-keys.json", &keys);
    CHECK_EQ(platform_file_write(buf_str(&dump), str_from(dump_text), &err), status_ok);

    // A store an earlier import left records in.
    struct auth_store *s = nullptr;
    CHECK_EQ(auth_store_open(alloc_heap(), buf_str(&store), &s, &err), status_ok);
    struct auth_rec_account acct = {.user = STR("u0"), .provider = STR("microsoft"), .account = STR("ms-0")};
    struct auth_store_put put = {.record = auth_record_account, .key = STR("a0"), .msg = &acct};
    enum house_result r;
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(auth_store_change(s, &put, 1, &r, &why, &err), status_ok);
    CHECK_EQ(r, HOUSE_DONE);
    auth_store_close(s);
    struct buf before;
    buf_init(&before, alloc_heap());
    snapshot(&store, &before);
    CHECK(before.len > 0U);

    str into_store[] = {STR("--dump"), buf_str(&dump), STR("--store"), buf_str(&store), STR("--previous-keys"),
                        buf_str(&keys)};
    CHECK_EQ(auth_cmd_import(into_store, 6, &err), status_failed);
    CHECK(contains(str_from(err.text), "already holds files"));
    struct buf after;
    buf_init(&after, alloc_heap());
    snapshot(&store, &after);
    CHECK_STR_EQ(buf_str(&after), buf_str(&before));
    CHECK(!platform_file_exists(buf_str(&keys)));

    // The same dump into a folder not there yet: done, and the keys written.
    str into_fresh[] = {STR("--dump"), buf_str(&dump), STR("--store"), buf_str(&fresh), STR("--previous-keys"),
                        buf_str(&keys)};
    CHECK_EQ(auth_cmd_import(into_fresh, 6, &err), status_ok);
    struct buf written;
    buf_init(&written, alloc_heap());
    CHECK_EQ(platform_file_read(buf_str(&keys), &written, &err), status_ok);
    CHECK_STR_EQ(buf_str(&written), STR("[]\n"));

    buf_drop(&written);
    buf_drop(&after);
    buf_drop(&before);
    buf_drop(&why);
    (void)platform_dir_remove_all(buf_str(&work), &err);
    buf_drop(&keys);
    buf_drop(&dump);
    buf_drop(&fresh);
    buf_drop(&store);
    buf_drop(&work);
}
