// tailscaled's LocalAPI (tailscaled.c; ORD-510, ORD-486 row 19) against ix/serve's fake daemon where
// the real one is dialled (a named pipe on Windows, a Unix socket elsewhere): what `tailscale status
// --json`, `debug prefs` and `up` asked, asked directly, and the CLI's words for what goes wrong.
// Only a live run proves a real tailscaled answers so.
#include <test_harness.h>
#include <stdio.h>
#include <string.h>

#include <serve.h>

#include "../src/auth_internal.h"

#define PREFS                                                                                                          \
    "{\"ControlURL\":\"https://controlplane.tailscale.com\",\"RouteAll\":true,\"WantRunning\":false,"                \
    "\"LoggedOut\":true,\"AdvertiseTags\":[\"tag:pc\"],\"Hostname\":\"nelsonpc\",\"ForceDaemon\":false,"             \
    "\"Config\":{\"NodeID\":\"n1\"},\"NoStatefulFiltering\":\"true\"}"
// PREFS as up sends them: its Persist left to the daemon, wanting to run, not logged out.
#define UP_PREFS                                                                                                       \
    "{\"ControlURL\":\"https://controlplane.tailscale.com\",\"RouteAll\":true,\"Hostname\":\"nelsonpc\","             \
    "\"ForceDaemon\":false,\"NoStatefulFiltering\":\"true\",\"AdvertiseTags\":[\"tag:pc\"],\"WantRunning\":true,"    \
    "\"LoggedOut\":false}"
// A fresh install's prefs: no tags advertised (ORD-1179).
#define FRESH_PREFS "{\"ControlURL\":\"https://controlplane.tailscale.com\",\"WantRunning\":false,\"LoggedOut\":true}"
#define FRESH_UP_PREFS                                                                                                 \
    "{\"ControlURL\":\"https://controlplane.tailscale.com\",\"AdvertiseTags\":[\"tag:pc\"],\"WantRunning\":true,"    \
    "\"LoggedOut\":false}"

// Starts f where tailscaled's LocalAPI is dialled, its path appended to path: on Windows a named pipe
// (the daemon's is \\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled), elsewhere a Unix
// socket in the temporary folder.
static void fake_start(struct serve_fake *f, struct buf *path) {
    static unsigned started;
    char name[64];
    started++; // house: counter
#ifdef _WIN32
    (void)snprintf(name, sizeof name, "\\\\.\\pipe\\auth-ts-%u-%u", platform_process_id(), started);
    buf_put(path, str_from(name));
#else
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_temp_dir(&dir);
    (void)snprintf(name, sizeof name, "auth-ts-%u-%u.sock", platform_process_id(), started);
    platform_path_join(path, buf_str(&dir), str_from(name));
    buf_drop(&dir);
#endif
    struct error err;
    CHECK(serve_fake_start_local(f, buf_str(path), &err) == status_ok);
}

// Stops it once the client is done (what it was asked stays to be read), and removes a Unix socket.
static void fake_stop(struct serve_fake *f, str path) {
    serve_fake_stop(f);
    struct error ignored;
    (void)platform_file_remove(path, &ignored);
}

// The i'th request's method and target are method and target.
static void expect_asked(const struct serve_fake *f, size_t i, const char *method, const char *target) {
    EXPECT_STR_EQ(buf_str(&f->asked[i].method), str_from(method));
    EXPECT_STR_EQ(buf_str(&f->asked[i].target), str_from(target));
}

// A JSON answer, as the daemon gives one.
static void fake_json(struct serve_fake *f, uint16_t status, const char *body) {
    serve_fake_answer(f, status, STR("application/json"), str_from(body));
}

TEST(the_nodes_state_and_prefs_come_from_the_local_api) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct serve_fake f;
    serve_fake_init(&f);
    struct buf path;
    buf_init(&path, alloc_heap());
    fake_json(&f, 200, "{\"Version\":\"1.80.0\",\"BackendState\":\"NeedsLogin\",\"HaveNodeKey\":true,"
                               "\"Self\":{\"ID\":\"x\"},\"Peer\":null}");
    fake_json(&f, 200, PREFS);
    fake_start(&f, &path);
    struct auth_ts_answer s = {0};
    struct buf prefs;
    buf_init(&prefs, alloc_heap());
    struct error err;
    CHECK(auth_tailscaled_state(buf_str(&path), cancel, &s, &prefs, &err) == status_ok);
    fake_stop(&f, buf_str(&path));
    EXPECT_STR_EQ(buf_str(&s.backend_state), STR("NeedsLogin"));
    EXPECT(s.have_node_key);
    EXPECT(s.route_all);
    EXPECT_STR_EQ(buf_str(&s.hostname), STR("nelsonpc"));
    CHECK(s.advertise_tags.some && s.advertise_tags.value.len == 1);
    EXPECT_STR_EQ(buf_str(&s.advertise_tags.value.items[0]), STR("tag:pc"));
    EXPECT_STR_EQ(buf_str(&prefs), STR(PREFS));
    CHECK(f.asked_count == 2);
    expect_asked(&f, 0, "GET", "/localapi/v0/status?peers=false");
    str host = STR("");
    EXPECT(serve_fake_header(&f, 0, STR("Host"), &host));
    EXPECT_STR_EQ(host, STR("local-tailscaled.sock"));
    expect_asked(&f, 1, "GET", "/localapi/v0/prefs");
    serve_fake_drop(&f);
    buf_drop(&path);
    buf_drop(&prefs);
    decl_drop(&auth_ts_answer_decl, &s);
    netclient_cancel_unref(cancel);
}

// up as the CLI's: the bus watched first, the prefs checked, Start with the key, the login started
// once for a node with no key, and the bus read until Running.
TEST(up_starts_with_the_key_and_waits_for_running) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct serve_fake f;
    serve_fake_init(&f);
    struct buf path;
    buf_init(&path, alloc_heap());
    fake_json(&f, 200, "{\"Version\":\"1.80.0\"}\n{\"State\":2}\n{\"State\":5}\n{\"State\":2}\n"
                               "{\"State\":6}\n");
    fake_json(&f, 200, "{}");
    fake_json(&f, 204, "");
    fake_json(&f, 204, "");
    fake_start(&f, &path);
    struct error err;
    CHECK(auth_tailscaled_up(buf_str(&path), cancel, STR(PREFS), STR("tskey-auth-k1"), STR("tag:pc"), false, false,
                             &err) ==
          status_ok);
    fake_stop(&f, buf_str(&path));
    CHECK(f.asked_count == 4);
    expect_asked(&f, 0, "GET", "/localapi/v0/watch-ipn-bus?mask=18");
    expect_asked(&f, 1, "POST", "/localapi/v0/check-prefs");
    EXPECT_STR_EQ(buf_str(&f.asked[1].body), STR(UP_PREFS));
    expect_asked(&f, 2, "POST", "/localapi/v0/start");
    EXPECT_STR_EQ(buf_str(&f.asked[2].body), STR("{\"AuthKey\":\"tskey-auth-k1\",\"UpdatePrefs\":" UP_PREFS "}"));
    expect_asked(&f, 3, "POST", "/localapi/v0/login-interactive");
    serve_fake_drop(&f);
    buf_drop(&path);
    netclient_cancel_unref(cancel);
}

// --force re-authenticates a running node: the bus's first Running is the state it was already in.
// A fresh install advertises no tags: up restates it with the world's (ORD-1179).
TEST(a_fresh_node_is_restated_with_the_worlds_tag) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct serve_fake f;
    serve_fake_init(&f);
    struct buf path;
    buf_init(&path, alloc_heap());
    fake_json(&f, 200, "{\"Version\":\"1.80.0\"}\n{\"State\":6}\n");
    fake_json(&f, 200, "{}");
    fake_json(&f, 204, "");
    fake_start(&f, &path);
    struct error err;
    CHECK(auth_tailscaled_up(buf_str(&path), cancel, STR(FRESH_PREFS), STR("k"), STR("tag:pc"), false, true, &err) ==
          status_ok);
    fake_stop(&f, buf_str(&path));
    CHECK(f.asked_count == 3);
    expect_asked(&f, 1, "POST", "/localapi/v0/check-prefs");
    EXPECT_STR_EQ(buf_str(&f.asked[1].body), STR(FRESH_UP_PREFS));
    expect_asked(&f, 2, "POST", "/localapi/v0/start");
    EXPECT_STR_EQ(buf_str(&f.asked[2].body), STR("{\"AuthKey\":\"k\",\"UpdatePrefs\":" FRESH_UP_PREFS "}"));
    serve_fake_drop(&f);
    buf_drop(&path);
    netclient_cancel_unref(cancel);
}

// The world's tag: a node with none takes it, one with just it keeps it, and any other is refused
// with both named; with no tag in the settings, join refuses.
TEST(a_node_joins_with_the_worlds_tag_alone) {
    struct error err;
    EXPECT(auth_tailnet_tags(STR("tag:pc"), nullptr, 0, &err) == status_ok);
    const str pc[] = {STR("tag:pc")};
    EXPECT(auth_tailnet_tags(STR("tag:pc"), pc, 1, &err) == status_ok);
    const str other[] = {STR("tag:server")};
    CHECK(auth_tailnet_tags(STR("tag:pc"), other, 1, &err) == status_failed);
    EXPECT(strstr(err.text, "tag:server") != nullptr && strstr(err.text, "tag:pc") != nullptr);
    const str both[] = {STR("tag:pc"), STR("tag:server")};
    CHECK(auth_tailnet_tags(STR("tag:pc"), both, 2, &err) == status_failed);
    EXPECT(strstr(err.text, "tag:pc,tag:server") != nullptr);
    CHECK(auth_tailnet_tags(STR(""), nullptr, 0, &err) == status_failed);
    EXPECT(strstr(err.text, "no tailnet tag") != nullptr);
}

TEST(a_forced_up_waits_past_the_running_it_started_in) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct serve_fake f;
    serve_fake_init(&f);
    struct buf path;
    buf_init(&path, alloc_heap());
    fake_json(&f, 200, "{\"State\":6}\n{\"State\":5}\n{\"State\":6}\n");
    fake_json(&f, 200, "{}");
    fake_json(&f, 204, "");
    fake_json(&f, 204, "");
    fake_start(&f, &path);
    struct error err;
    CHECK(auth_tailscaled_up(buf_str(&path), cancel, STR(PREFS), STR("k"), STR("tag:pc"), true, true, &err) ==
          status_ok);
    fake_stop(&f, buf_str(&path));
    EXPECT_EQ(f.asked_count, 4);
    serve_fake_drop(&f);
    buf_drop(&path);
    netclient_cancel_unref(cancel);
}

// What goes wrong, in the CLI's words: a backend error on the bus, the LocalAPI's refusal, a
// stopped daemon, and the check's refusal of the prefs.
TEST(up_fails_in_the_clis_words) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct serve_fake f;
    serve_fake_init(&f);
    struct buf path;
    buf_init(&path, alloc_heap());
    fake_json(&f, 200, "{\"State\":2}\n{\"ErrMessage\":\"invalid key: unable to validate API key\"}\n");
    fake_json(&f, 200, "{}");
    fake_json(&f, 204, "");
    fake_json(&f, 200, "");
    fake_json(&f, 200, "{}");
    fake_json(&f, 403, "{\"error\":\"start access denied\"}");
    fake_json(&f, 200, "");
    fake_json(&f, 200, "{\"Error\":\"--advertise-exit-node is not supported\"}");
    fake_start(&f, &path);
    struct error err;
    // A node with a key: no login, and the bus's error ends it.
    CHECK(auth_tailscaled_up(buf_str(&path), cancel, STR(PREFS), STR("k"), STR("tag:pc"), false, true, &err) ==
          status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("tailscale up: backend error: invalid key: unable to validate API key"));
    CHECK(auth_tailscaled_up(buf_str(&path), cancel, STR(PREFS), STR("k"), STR("tag:pc"), false, true, &err) ==
          status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("tailscale up: Access denied: start access denied"));
    CHECK(auth_tailscaled_up(buf_str(&path), cancel, STR(PREFS), STR("k"), STR("tag:pc"), false, true, &err) ==
          status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("tailscale up: --advertise-exit-node is not supported"));
    fake_stop(&f, buf_str(&path));
    EXPECT_EQ(f.asked_count, 8);
    struct buf gone;
    buf_init(&gone, alloc_heap());
    buf_put(&gone, buf_str(&path));
    serve_fake_drop(&f);
    buf_drop(&path);
    struct auth_ts_answer s = {0};
    struct buf prefs;
    buf_init(&prefs, alloc_heap());
    CHECK(auth_tailscaled_state(buf_str(&gone), cancel, &s, &prefs, &err) == status_failed);
    EXPECT_STR_EQ(str_from(err.text),
                  STR("tailscale status: failed to connect to local tailscaled; it doesn't appear to be running"));
    decl_drop(&auth_ts_answer_decl, &s);
    buf_drop(&prefs);
    buf_drop(&gone);
    netclient_cancel_unref(cancel);
}
