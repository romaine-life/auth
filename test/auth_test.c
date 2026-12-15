// The Rust's tests (cmd/tests.rs and client/ssh_host/tests.rs, with the Go's answers), then the
// formats this port writes out itself: OpenSSH's key lines and private key, the account's
// authorized_keys block, the PC sign-in certificate read back, the sign-in callback's answers, and
// the JSON lines a window reads.
#include <test_harness.h>
#include <ssh_world.h>
#include <string.h>

#include "../src/auth_internal.h"

#define B(b) buf_str(&(b))

// --- cmd/tests.rs ---------------------------------------------------------------------------------

TEST(op_path_undoes_git_bash) {
    static const str cases[][2] = {
        {STR("C:/Program Files/Git/api/v3/projects"), STR("/api/v3/projects")},
        {STR("c:/x/api/v3/a/api/v3/b"), STR("/api/v3/a/api/v3/b")},
        {STR("/api/v3/x"), STR("/api/v3/x")},
        {STR("C:/api/v3/x"), STR("C:/api/v3/x")},
        {STR("C:/x/api/v3"), STR("C:/x/api/v3")},
        {STR("C:/a\n/api/v3/x"), STR("C:/a\n/api/v3/x")},
        {STR("1:/x/api/v3/y"), STR("1:/x/api/v3/y")},
        {STR("C:\\x/api/v3/y"), STR("C:\\x/api/v3/y")},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct buf got;
        buf_init(&got, alloc_heap());
        auth_op_path(cases[i][0], &got);
        EXPECT_STR_EQ(B(got), cases[i][1]);
        buf_drop(&got);
    }
}

// --- git_credential.c -----------------------------------------------------------------------------

TEST(git_credential_answers_source_only) {
    EXPECT(auth_git_credential_for_world(STR("protocol=https\nhost=ix.romaine.life\npath=source/ix/platform.git\n\n")));
    EXPECT(auth_git_credential_for_world(STR("host=IX.romaine.life\r\nprotocol=https\r\n")));
    EXPECT(!auth_git_credential_for_world(STR("protocol=http\nhost=ix.romaine.life\n\n")));
    EXPECT(!auth_git_credential_for_world(STR("protocol=https\nhost=forgejo.romaine.life\n\n")));
    EXPECT(!auth_git_credential_for_world(STR("protocol=https\nhost=ix.romaine.life.example\n\n")));
    EXPECT(!auth_git_credential_for_world(STR("protocol=https\n\nhost=ix.romaine.life\n")));
    EXPECT(!auth_git_credential_for_world(STR("")));
    struct buf got;
    buf_init(&got, alloc_heap());
    auth_git_credential_answer(STR("jwt"), &got);
    EXPECT_STR_EQ(B(got), STR("username=x-access-token\npassword=jwt\n"));
    buf_drop(&got);
}

TEST(git_config_gets_one_section_for_source) {
#define SOURCE_SECTION "[credential \"https://ix.romaine.life\"]\n\thelper =\n\thelper = !romaine-auth git-credential\n"
    static const str cases[][2] = {
        {STR(""), STR(SOURCE_SECTION)},
        {STR("[user]\n\tname = N"), STR("[user]\n\tname = N\n" SOURCE_SECTION)},
        {STR("[user]\n\tname = N\n"), STR("[user]\n\tname = N\n" SOURCE_SECTION)},
        // Its own section is replaced where it was, and a second copy dropped; others are kept.
        {STR("[a]\n[credential \"https://ix.romaine.life\"]\n\thelper = manager\n[b]\n\tx = 1\n"
             "  [credential \"https://ix.romaine.life\"]\r\n\thelper = old\n"),
         STR("[a]\n" SOURCE_SECTION "[b]\n\tx = 1\n")},
        {STR("[credential \"https://forgejo.romaine.life\"]\n\thelper = manager\n"),
         STR("[credential \"https://forgejo.romaine.life\"]\n\thelper = manager\n" SOURCE_SECTION)},
        {STR(SOURCE_SECTION), STR(SOURCE_SECTION)},
    };
#undef SOURCE_SECTION
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct buf got;
        buf_init(&got, alloc_heap());
        auth_git_config_with_helper(cases[i][0], &got);
        EXPECT_STR_EQ(B(got), cases[i][1]);
        buf_drop(&got);
    }
}

// --- OpenSSH's formats -------------------------------------------------------------------------------

TEST(the_ssh_keys_files_are_ssh_worlds) {
    struct ssh_world_key key;
    CHECK_EQ(ssh_world_key_generate(&key, &(struct error){0}), status_ok);
    struct buf line;
    buf_init(&line, alloc_heap());
    ssh_world_key_public_line(&key, STR(""), &line);
    struct buf ours;
    buf_init(&ours, alloc_heap());
    auth_authorized_key_line(&ours, key.public_key);
    EXPECT_STR_EQ(B(line), B(ours));
    struct buf pem;
    buf_init(&pem, alloc_heap());
    ssh_world_key_private_file(&key, STR(""), 0x01020304, &pem);
    EXPECT(str_starts_with(B(pem), STR("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA")));
    struct ssh_world_key back;
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(ssh_world_key_read(B(pem), &back, &why), status_ok);
    EXPECT_EQ(memcmp(back.public_key, key.public_key, 32), 0);
    EXPECT_EQ(memcmp(back.secret, key.secret, 64), 0);
    ssh_world_key_wipe(&back);
    ssh_world_key_wipe(&key);
    buf_drop(&why);
    buf_drop(&pem);
    buf_drop(&ours);
    buf_drop(&line);
}

TEST(ssh_argv_is_the_gos) {
    struct buf storage;
    buf_init(&storage, alloc_heap());
    struct decl_strs argv = {0};
    str extra[] = {STR("uptime")};
    auth_ssh_argv(STR("/t/identity"), STR("/t/identity-cert.pub"), STR("nelson"), STR("pc"), true, true, extra, 1,
                  &storage, &argv, alloc_heap());
    struct buf joined;
    buf_init(&joined, alloc_heap());
    auth_join(&joined, argv.items, argv.len, STR(" "));
    EXPECT_STR_EQ(B(joined), STR("-o IdentitiesOnly=yes -o IdentityAgent=none -o PasswordAuthentication=no -o "
                                 "KbdInteractiveAuthentication=no -i /t/identity -o "
                                 "CertificateFile=/t/identity-cert.pub -t -l nelson pc uptime"));
    buf_drop(&joined);
    decl_strs_drop(&argv);
    buf_drop(&storage);
}

// --- The sign-in callback --------------------------------------------------------------------------------

TEST(the_callback_answers_as_gos_handler) {
    struct buf code;
    buf_init(&code, alloc_heap());
    str body = STR("");
    EXPECT_EQ(auth_callback_answer(STR("GET"), STR("/other"), STR(""), STR("s"), true, &code, &body), 404);
    EXPECT_STR_EQ(body, STR("404 page not found\n"));
    EXPECT_EQ(auth_callback_answer(STR("GET"), STR("/callback"), STR("state=t&code=c"), STR("s"), true, &code, &body),
              400);
    EXPECT_STR_EQ(body, STR("Invalid sign-in callback\n"));
    EXPECT_EQ(auth_callback_answer(STR("POST"), STR("/callback"), STR("state=s&code=c"), STR("s"), true, &code, &body),
              400);
    EXPECT_EQ(code.len, 0);
    EXPECT_EQ(auth_callback_answer(STR("GET"), STR("/callback"), STR("state=s&code=a%2Bb"), STR("s"), true, &code,
                                   &body),
              200);
    EXPECT_STR_EQ(B(code), STR("a+b"));
    EXPECT_STR_EQ(body, STR("Signed in. You can return to the terminal."));
    buf_clear(&code);
    EXPECT_EQ(auth_callback_answer(STR("GET"), STR("/callback"), STR("state=s&code=c"), STR("s"), false, &code, &body),
              409);
    EXPECT_STR_EQ(body, STR("Already used\n"));
    EXPECT_EQ(code.len, 0);
    buf_drop(&code);
}

// --- What a window reads ----------------------------------------------------------------------------------

TEST(an_exec_credential_is_kubectls) {
    struct auth_cluster_token t = {0};
    buf_init(&t.token, alloc_heap());
    buf_put(&t.token, STR("tok<&>"));
    t.expires_at = 1'700'000'000;
    struct buf out;
    buf_init(&out, alloc_heap());
    auth_exec_credential(&t, &out);
    EXPECT_STR_EQ(B(out), STR("{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"kind\":\"ExecCredential\","
                              "\"status\":{\"expirationTimestamp\":\"2023-11-14T22:13:20Z\",\"token\":"
                              "\"tok\\u003c\\u0026\\u003e\"}}"));
    buf_drop(&out);
    buf_drop(&t.token);
}

TEST(the_session_and_reason_fall_back) {
    struct buf got;
    buf_init(&got, alloc_heap());
    auth_cluster_session(STR("  s1 "), STR("env"), &got);
    EXPECT_STR_EQ(B(got), STR("s1"));
    buf_clear(&got);
    auth_cluster_session(STR(" "), STR(" env\n"), &got);
    EXPECT_STR_EQ(B(got), STR("env"));
    buf_clear(&got);
    auth_request_reason(STR("as stored"), STR("sent"), &got);
    EXPECT_STR_EQ(B(got), STR("as stored"));
    buf_clear(&got);
    auth_request_reason(STR(""), STR("  fix \t the\nthing "), &got);
    EXPECT_STR_EQ(B(got), STR("fix the thing"));
    buf_drop(&got);
}

// The in-process calls refuse what the commands refuse, before signing or calling anything.
TEST(decide_and_give_refuse_what_their_commands_do) {
    struct auth_decision d = {0};
    struct error err = {0};
    EXPECT(auth_decide(STR("ssh"), STR("r1"), STR("approve"), &d, &err) != status_ok);
    EXPECT(strstr(err.text, "kind must be break-glass, azure-access or agent-device") != nullptr);
    EXPECT(auth_decide(STR(AUTH_KIND_BREAK_GLASS), STR("r1"), STR("maybe"), &d, &err) != status_ok);
    EXPECT(strstr(err.text, "decision must be approve or deny") != nullptr);
    EXPECT(auth_decide(STR(AUTH_KIND_BREAK_GLASS), STR(""), STR("deny"), &d, &err) != status_ok);
    EXPECT(strstr(err.text, "a request id is required") != nullptr);
    decl_drop(&auth_decision_decl, &d);
    struct auth_given g = {0};
    EXPECT(auth_give(STR(AUTH_KIND_AZURE_ACCESS), STR("s1"), 60, &g, &err) != status_ok);
    EXPECT(strstr(err.text, "kind must be break-glass") != nullptr);
    EXPECT(auth_give(STR(AUTH_KIND_BREAK_GLASS), STR(""), 60, &g, &err) != status_ok);
    EXPECT(strstr(err.text, "a session id is required") != nullptr);
    decl_drop(&auth_given_decl, &g);
}

TEST(go_text_helpers) {
    struct buf got;
    buf_init(&got, alloc_heap());
    auth_path_escape(&got, STR("a b/c;d$&+:=@"));
    EXPECT_STR_EQ(B(got), STR("a%20b%2Fc%3Bd$&+:=@"));
    buf_clear(&got);
    auth_query_escape(&got, STR("a b+c/"));
    EXPECT_STR_EQ(B(got), STR("a+b%2Bc%2F"));
    buf_clear(&got);
    auth_go_quote(&got, STR("a\"b\n"));
    EXPECT_STR_EQ(B(got), STR("\"a\\\"b\\n\""));
    buf_clear(&got);
    auth_rfc3339(&got, 0);
    EXPECT_STR_EQ(B(got), STR("1970-01-01T00:00:00Z"));
    buf_clear(&got);
    auth_lossy_utf8(STR("a\xff" "b"), &got);
    EXPECT_STR_EQ(B(got), STR("a\xEF\xBF\xBD" "b"));
    buf_drop(&got);
}

// romaine-auth ssh's key folders a killed or crashed run left are removed once their certificates
// have expired: named with the expiry, or (the old names) an hour after the certificate was written.
// Live ones, and anything else in the folder, stay.
TEST(stale_ssh_key_folders_are_swept_once_expired) {
    struct buf root;
    buf_init(&root, alloc_heap());
    struct error err;
    CHECK(auth_mkdir_temp(STR("auth-sweep-test-"), &root, &err) == status_ok);
    int64_t now = platform_unix_ms() / 1000;
    const char *names[] = {"romaine-ssh-1000-11", "romaine-ssh-99999999999-22", "romaine-ssh-33", "other-44",
                           "romaine-ssh-55", "romaine-ssh-66", "romaine-ssh-ab-77"};
    // What each holds: the certificate, but 55 nothing (killed before writing) and 66 only the key; ab-77
    // is no name this program gives, taken by when it was written.
    const char *files[] = {"identity-cert.pub", "identity-cert.pub", "identity-cert.pub", "identity-cert.pub",
                           nullptr, "identity", "identity-cert.pub"};
    for (size_t i = 0; i < 7; i++) {
        struct buf d;
        buf_init(&d, alloc_heap());
        platform_path_join(&d, buf_str(&root), str_from(names[i]));
        CHECK(platform_dir_create_all(buf_str(&d), &err) == status_ok);
        if (files[i] != nullptr) {
            struct buf f;
            buf_init(&f, alloc_heap());
            platform_path_join(&f, buf_str(&d), str_from(files[i]));
            struct platform_file file;
            CHECK(platform_file_open(buf_str(&f), platform_open_private, &file, &err) == status_ok);
            platform_file_close(&file);
            buf_drop(&f);
        }
        buf_drop(&d);
    }
    struct buf d;
    buf_init(&d, alloc_heap());
    // Now: the expired named one goes; the live one, the old name written just now, and others stay.
    auth_ssh_sweep(buf_str(&root), now);
    const bool kept_now[] = {false, true, true, true, true, true, true};
    for (size_t i = 0; i < 7; i++) {
        buf_clear(&d);
        platform_path_join(&d, buf_str(&root), str_from(names[i]));
        EXPECT_EQ(platform_file_exists(buf_str(&d)), kept_now[i]);
    }
    // Two hours on: the old name's hour is past too.
    auth_ssh_sweep(buf_str(&root), now + 7200);
    const bool kept_later[] = {false, true, false, true, false, false, false};
    for (size_t i = 0; i < 7; i++) {
        buf_clear(&d);
        platform_path_join(&d, buf_str(&root), str_from(names[i]));
        EXPECT_EQ(platform_file_exists(buf_str(&d)), kept_later[i]);
    }
    buf_drop(&d);
    (void)platform_dir_remove_all(buf_str(&root), &err);
    buf_drop(&root);
}

// A remote command with no terminal asked for gets -T, and with no stdin handed to it -n, so ssh
// reads none and ends with the command: a pipe its starter left open held Windows' OpenSSH (v0.1.30
// on upstairspc, from a scheduled task's and an agent's tool's stdin).
TEST(ssh_gets_no_terminal_and_no_stdin_unless_they_are_wanted) {
    struct buf storage;
    buf_init(&storage, alloc_heap());
    struct decl_strs argv = {0};
    str extra[] = {STR("hostname")};
    auth_ssh_argv(STR("/t/identity"), STR("/t/identity-cert.pub"), STR("nelson"), STR("pc"), false, false, extra, 1,
                  &storage, &argv, alloc_heap());
    struct buf joined;
    buf_init(&joined, alloc_heap());
    auth_join(&joined, argv.items, argv.len, STR(" "));
    EXPECT_STR_EQ(B(joined), STR("-o IdentitiesOnly=yes -o IdentityAgent=none -o PasswordAuthentication=no -o "
                                 "KbdInteractiveAuthentication=no -i /t/identity -o "
                                 "CertificateFile=/t/identity-cert.pub -T -n -l nelson pc hostname"));
    // An interactive login (no command, stdin the terminal): neither.
    decl_strs_drop(&argv);
    argv = (struct decl_strs){0};
    buf_clear(&storage);
    buf_clear(&joined);
    auth_ssh_argv(STR("/t/identity"), STR("/t/identity-cert.pub"), STR("nelson"), STR("pc"), false, true, nullptr, 0,
                  &storage, &argv, alloc_heap());
    auth_join(&joined, argv.items, argv.len, STR(" "));
    EXPECT(str_ends_with(B(joined), STR("CertificateFile=/t/identity-cert.pub -l nelson pc")));
    // Which stdin is handed on: a terminal and a file (`< file`) always, a pipe only when asked,
    // nothing else ever.
    EXPECT(auth_ssh_forwards_stdin(platform_std_kind_terminal, false));
    EXPECT(auth_ssh_forwards_stdin(platform_std_kind_file, false));
    EXPECT(!auth_ssh_forwards_stdin(platform_std_kind_pipe, false));
    EXPECT(auth_ssh_forwards_stdin(platform_std_kind_pipe, true));
    EXPECT(!auth_ssh_forwards_stdin(platform_std_kind_other, false));
    buf_drop(&joined);
    decl_strs_drop(&argv);
    buf_drop(&storage);
}
