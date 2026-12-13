// The Rust's tests (cmd/tests.rs and client/ssh_host/tests.rs, with the Go's answers), then the
// formats this port writes out itself: OpenSSH's key lines and private key, the account's
// authorized_keys block, the PC sign-in certificate read back, the sign-in callback's answers, and
// the JSON lines a window reads.
#include <ammon_test.h>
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

// --- client/ssh_host/tests.rs --------------------------------------------------------------------

TEST(logins) {
    static const str good[] = {STR("nelson"), STR("a"), STR("romaine\\claude"), STR("a.b@c-d_e"), STR("x\\y.z")};
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
        EXPECT(auth_valid_login(good[i]));
    }
    static const str bad[] = {STR(""),    STR("-x"),     STR(".x"),       STR("a b"),
                              STR("a\\"), STR("\\a"),    STR("a\\b\\c"), STR("abcdefghijklmnop\\x")};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        EXPECT(!auth_valid_login(bad[i]));
    }
    char long_login[65];
    memset(long_login, 'a', sizeof long_login);
    EXPECT(!auth_valid_login((str){long_login, sizeof long_login}));
}

// validate_ssh_principals' error text, or "" when it passes.
static void principals_error(str user, const str *principals, size_t count, str host, const str *names,
                             size_t name_count, struct buf *out) {
    struct error err;
    if (auth_validate_principals(user, principals, count, host, names, name_count, &err) != status_ok) {
        buf_put(out, str_from(err.text));
    }
}

TEST(principals_name_this_login_and_host) {
    struct buf got;
    buf_init(&got, alloc_heap());
    str a[] = {STR("device:own_er-1/lap-top@pc.home/nelson")};
    principals_error(STR("nelson"), a, 1, STR("PC.home"), nullptr, 0, &got);
    EXPECT_STR_EQ(B(got), STR(""));
    str b[] = {STR("device:o/l@pc.local/nelson")};
    principals_error(STR("nelson"), b, 1, STR("pc.home"), nullptr, 0, &got);
    EXPECT_STR_EQ(B(got), STR(""));
    str c[] = {STR("device:o/l@up/nelson")};
    str up[] = {STR("UP")};
    principals_error(STR("nelson"), c, 1, STR("desktop-1"), up, 1, &got);
    EXPECT_STR_EQ(B(got), STR(""));

    principals_error(STR("nelson"), nullptr, 0, STR("pc"), nullptr, 0, &got);
    EXPECT_STR_EQ(B(got), STR("an OS user and explicit machine principals are required"));
    buf_clear(&got);
    str upper[] = {STR("device:o/L@pc/nelson")};
    principals_error(STR("nelson"), upper, 1, STR("pc"), nullptr, 0, &got);
    EXPECT_STR_EQ(B(got), STR("invalid or mismatched SSH principal"));
    buf_clear(&got);
    str root[] = {STR("device:o/l@pc/root")};
    principals_error(STR("nelson"), root, 1, STR("pc"), nullptr, 0, &got);
    EXPECT_STR_EQ(B(got), STR("invalid or mismatched SSH principal"));
    buf_clear(&got);
    str other[] = {STR("device:o/l@other/nelson")};
    principals_error(STR("nelson"), other, 1, STR("pc"), nullptr, 0, &got);
    EXPECT_STR_EQ(B(got), STR("SSH principal names another host"));
    buf_clear(&got);
    str ok[] = {STR("device:o/l@pc/nelson")};
    str bad_name[] = {STR("bad_name")};
    principals_error(STR("nelson"), ok, 1, STR("pc"), bad_name, 1, &got);
    EXPECT_STR_EQ(B(got), STR("invalid host name"));
    buf_drop(&got);
}

TEST(principal_lines_keep_the_release_line_whole) {
    struct buf release;
    buf_init(&release, alloc_heap());
    auth_release_principal_line(&release);
    EXPECT_STR_EQ(B(release), STR("command=\"\\\"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe\\\" "
                                  "--task-run\",restrict forgejo-release:at-update"));
    struct buf data;
    buf_init(&data, alloc_heap());
    buf_format(&data, " a b\n\n%.*s \r\nc\n", (int)release.len, release.ptr);
    struct decl_strs lines = {0};
    auth_principal_lines(B(data), &lines, alloc_heap());
    CHECK_EQ(lines.len, 4);
    EXPECT_STR_EQ(lines.items[0], STR("a"));
    EXPECT_STR_EQ(lines.items[1], STR("b"));
    EXPECT_STR_EQ(lines.items[2], B(release));
    EXPECT_STR_EQ(lines.items[3], STR("c"));
    decl_strs_drop(&lines);
    buf_drop(&data);

    struct error err;
    EXPECT_EQ(auth_validate_release_line(B(release), &err), status_ok);
    struct buf no_pty;
    buf_init(&no_pty, alloc_heap());
    str r = B(release);
    size_t at = str_find(r, STR(",restrict"));
    buf_put(&no_pty, str_slice(r, 0, at));
    buf_put(&no_pty, STR(",no-pty"));
    buf_put(&no_pty, str_slice(r, at + 9, r.len - at - 9));
    EXPECT_EQ(auth_validate_release_line(B(no_pty), &err), status_failed);
    EXPECT_EQ(auth_validate_release_line(STR("forgejo-release:other"), &err), status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("unknown release principal"));
    buf_drop(&no_pty);
    buf_drop(&release);
}

TEST(sshd_config_block) {
    str root = STR("C:\\ProgramData\\ssh");
    struct error err;
    struct buf got;
    buf_init(&got, alloc_heap());
    CHECK_EQ(auth_ssh_config(STR("Port 22\r\n"), root, &got, &err), status_ok);
    EXPECT_STR_EQ(B(got), STR("# BEGIN auth.romaine.life machine trust\nTrustedUserCAKeys "
                              "\"C:/ProgramData/ssh/romaine-ca.pub\"\nAuthorizedPrincipalsFile "
                              "\"C:/ProgramData/ssh/romaine-principals/%u\"\n# END auth.romaine.life machine "
                              "trust\nPort 22\n"));
    struct buf again;
    buf_init(&again, alloc_heap());
    CHECK_EQ(auth_ssh_config(B(got), root, &again, &err), status_ok);
    EXPECT_STR_EQ(B(again), B(got));
    buf_clear(&again);
    str retired = STR("# auth.romaine.life is the sole SSH CA issuer (glimmung remote-host execution)\n"
                      "TrustedUserCAKeys \"c:\\programdata\\SSH\\auth-ca.pub\"\n"
                      "authorizedprincipalsfile C:/ProgramData/ssh/auth_principals/%u\nPort 22");
    CHECK_EQ(auth_ssh_config(retired, root, &again, &err), status_ok);
    EXPECT(str_ends_with(B(again), STR("# END auth.romaine.life machine trust\nPort 22")));
    buf_clear(&again);
    EXPECT_EQ(auth_ssh_config(STR("TrustedUserCAKeys /x\n"), root, &again, &err), status_failed);
    buf_clear(&again);
    CHECK_EQ(auth_without_trust_block(STR("\n\nA\n# BEGIN auth.romaine.life machine trust\nx\n# END "
                                          "auth.romaine.life machine trust\nB"),
                                      &again, &err),
             status_ok);
    EXPECT_STR_EQ(B(again), STR("A\n\nB"));
    buf_clear(&again);
    EXPECT_EQ(auth_without_trust_block(STR("# BEGIN auth.romaine.life machine trust\n"), &again, &err), status_failed);
    buf_drop(&again);
    buf_drop(&got);
}

// The Rust ran this on Windows only: the path joins are the build's own system's.
TEST(principals_paths) {
    if (!auth_os_windows()) {
        return;
    }
    str root = STR("C:\\ProgramData\\ssh");
    struct buf got;
    buf_init(&got, alloc_heap());
    auth_principals_path_on(STR("windows"), root, STR("Nelson"), &got);
    EXPECT_STR_EQ(B(got), STR("C:\\ProgramData\\ssh\\romaine-principals\\nelson"));
    buf_clear(&got);
    auth_principals_path_on(STR("windows"), root, STR("ROMAINE\\Claude"), &got);
    EXPECT_STR_EQ(B(got), STR("C:\\ProgramData\\ssh\\romaine-principals\\romaine\\claude"));
    buf_drop(&got);
}

// --- OpenSSH's formats -------------------------------------------------------------------------------

static const uint8_t test_key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                     17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

TEST(an_authorized_key_line_reads_back) {
    struct buf line;
    buf_init(&line, alloc_heap());
    auth_authorized_key_line(&line, test_key);
    EXPECT(str_starts_with(B(line), STR("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI")));
    EXPECT(str_ends_with(B(line), STR("\n")));
    uint8_t key[32] = {0};
    str rest = STR("x");
    EXPECT_EQ(auth_parse_authorized_key(B(line), key, &rest), auth_key_ed25519);
    EXPECT_EQ(memcmp(key, test_key, 32), 0);
    EXPECT_EQ(rest.len, 0);
    EXPECT_EQ(auth_parse_authorized_key(STR("# only a comment\n"), key, &rest), auth_key_none);
    EXPECT_EQ(auth_parse_authorized_key(STR("ssh-ed25519 !!!\n"), key, &rest), auth_key_none);
    buf_drop(&line);
}

// romaine-auth ssh's key files are ix/ssh-world's (its own tests hold them to ssh-keygen's bytes):
// the public line is the one auth reads back, and the private file reads back as the same key.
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
    auth_ssh_argv(STR("/t/identity"), STR("/t/identity-cert.pub"), STR("nelson"), STR("pc"), true, extra, 1,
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

TEST(the_accounts_trust_block_replaces_its_own) {
    str principals[] = {STR("device:o/l@pc/nelson"), STR("device:o/m@pc/nelson")};
    struct error err;
    struct buf got;
    buf_init(&got, alloc_heap());
    CHECK_EQ(auth_ssh_authorized_keys(STR("ssh-rsa AAAA mine"), test_key, principals, 2, &got, &err), status_ok);
    struct buf line;
    buf_init(&line, alloc_heap());
    auth_authorized_key_line(&line, test_key);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want,
               "ssh-rsa AAAA mine\n# BEGIN auth.romaine.life account trust\ncert-authority,principals="
               "\"device:o/l@pc/nelson,device:o/m@pc/nelson\" %.*s\n# END auth.romaine.life account trust\n",
               (int)line.len - 1, line.ptr);
    EXPECT_STR_EQ(B(got), B(want));
    struct buf again;
    buf_init(&again, alloc_heap());
    CHECK_EQ(auth_ssh_authorized_keys(B(got), test_key, principals, 2, &again, &err), status_ok);
    EXPECT_STR_EQ(B(again), B(want));
    buf_clear(&again);
    EXPECT_EQ(auth_ssh_authorized_keys(STR("# BEGIN auth.romaine.life account trust\nx\n"), test_key, principals, 2,
                                       &again, &err),
              status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("incomplete managed SSH account trust block"));
    buf_drop(&again);
    buf_drop(&want);
    buf_drop(&line);
    buf_drop(&got);
}

// --- The PC sign-in certificate ----------------------------------------------------------------------

TEST(a_pc_certificate_reads_back) {
    struct auth_p256 key;
    memset(key.x, 0x11, sizeof key.x);
    memset(key.y, 0x22, sizeof key.y);
    uint8_t serial[16] = {0x7f, 1, 2, 3};
    int64_t now = 1'780'000'000;
    struct buf tbs;
    buf_init(&tbs, alloc_heap());
    auth_tbs_certificate(&tbs, serial, &key, now);
    uint8_t sig[64];
    memset(sig, 0x33, sizeof sig);
    struct buf der;
    buf_init(&der, alloc_heap());
    auth_signed_certificate(&der, B(tbs), sig);
    struct auth_installed cert;
    CHECK(auth_read_certificate(B(der), &cert));
    EXPECT_STR_EQ(B(cert.common_name), STR(AUTH_PC_CERT_NAME));
    EXPECT(cert.has_key);
    EXPECT_EQ(memcmp(&cert.key, &key, sizeof key), 0);
    EXPECT(auth_pc_cert_current(&cert, &key, now));
    // A year before it ends, it is renewed.
    EXPECT(!auth_pc_cert_current(&cert, &key, now + 9LL * 365 * 24 * 3600 + 1));
    struct auth_p256 other = key;
    other.y[0] ^= 1;
    EXPECT(!auth_pc_cert_current(&cert, &other, now));
    auth_installed_drop(&cert);
    EXPECT(!auth_read_certificate(STR("\x30\x03\x02\x01"), &cert));
    buf_drop(&der);
    buf_drop(&tbs);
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
