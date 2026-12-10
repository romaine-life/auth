// tailscaled's LocalAPI (tailscaled.c; ORD-510, ORD-486 row 19) against a fake daemon on a Unix
// socket: what `tailscale status --json`, `debug prefs` and `up` asked, asked directly, and the
// CLI's words for what goes wrong. Only a live run proves a real tailscaled answers so.
#include <ammon_test.h>
#include <string.h>

#include "../src/auth_internal.h"
#include "http_fake.h"

#define PREFS                                                                                                          \
    "{\"ControlURL\":\"https://controlplane.tailscale.com\",\"RouteAll\":true,\"WantRunning\":false,"                \
    "\"LoggedOut\":true,\"AdvertiseTags\":[\"tag:pc\"],\"Hostname\":\"nelsonpc\",\"ForceDaemon\":false,"             \
    "\"Config\":{\"NodeID\":\"n1\"},\"NoStatefulFiltering\":\"true\"}"
// PREFS as up sends them: its Persist left to the daemon, wanting to run, not logged out.
#define UP_PREFS                                                                                                       \
    "{\"ControlURL\":\"https://controlplane.tailscale.com\",\"RouteAll\":true,\"AdvertiseTags\":[\"tag:pc\"],"      \
    "\"Hostname\":\"nelsonpc\",\"ForceDaemon\":false,\"NoStatefulFiltering\":\"true\",\"WantRunning\":true,"         \
    "\"LoggedOut\":false}"

static void keep_drop(struct buf *keep, size_t n) {
    for (size_t i = 0; i < n; i++) {
        buf_drop(&keep[i]);
    }
}

TEST(the_nodes_state_and_prefs_come_from_the_local_api) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct http_fake f = {0};
    struct buf keep[2];
    f.answers[0] = fake_answer(&keep[0], "200 OK",
                               "{\"Version\":\"1.80.0\",\"BackendState\":\"NeedsLogin\",\"HaveNodeKey\":true,"
                               "\"Self\":{\"ID\":\"x\"},\"Peer\":null}");
    f.answers[1] = fake_answer(&keep[1], "200 OK", PREFS);
    f.answer_count = 2;
    fake_start(&f, true);
    struct auth_ts_answer s = {0};
    struct buf prefs;
    buf_init(&prefs, alloc_heap());
    struct error err;
    CHECK(auth_tailscaled_state(buf_str(&f.path), cancel, &s, &prefs, &err) == status_ok);
    fake_stop(&f);
    EXPECT_STR_EQ(buf_str(&s.backend_state), STR("NeedsLogin"));
    EXPECT(s.have_node_key);
    EXPECT(s.route_all);
    EXPECT_STR_EQ(buf_str(&s.hostname), STR("nelsonpc"));
    CHECK(s.advertise_tags.some && s.advertise_tags.value.len == 1);
    EXPECT_STR_EQ(buf_str(&s.advertise_tags.value.items[0]), STR("tag:pc"));
    EXPECT_STR_EQ(buf_str(&prefs), STR(PREFS));
    CHECK(f.asked_count == 2);
    EXPECT_STR_EQ(fake_line(&f.asked[0]), STR("GET /localapi/v0/status?peers=false HTTP/1.1"));
    EXPECT_STR_EQ(fake_header(&f.asked[0], "Host"), STR("local-tailscaled.sock"));
    EXPECT_STR_EQ(fake_line(&f.asked[1]), STR("GET /localapi/v0/prefs HTTP/1.1"));
    fake_drop(&f);
    buf_drop(&prefs);
    decl_drop(&auth_ts_answer_decl, &s);
    netclient_cancel_unref(cancel);
    keep_drop(keep, 2);
}

// up as the CLI's: the bus watched first, the prefs checked, Start with the key, the login started
// once for a node with no key, and the bus read until Running.
TEST(up_starts_with_the_key_and_waits_for_running) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct http_fake f = {0};
    struct buf keep[4];
    f.answers[0] = fake_answer(&keep[0], "200 OK",
                               "{\"Version\":\"1.80.0\"}\n{\"State\":2}\n{\"State\":5}\n{\"State\":2}\n"
                               "{\"State\":6}\n");
    f.answers[1] = fake_answer(&keep[1], "200 OK", "{}");
    f.answers[2] = fake_answer(&keep[2], "204 No Content", "");
    f.answers[3] = fake_answer(&keep[3], "204 No Content", "");
    f.answer_count = 4;
    fake_start(&f, true);
    struct error err;
    CHECK(auth_tailscaled_up(buf_str(&f.path), cancel, STR(PREFS), STR("tskey-auth-k1"), false, false, &err) ==
          status_ok);
    fake_stop(&f);
    CHECK(f.asked_count == 4);
    EXPECT_STR_EQ(fake_line(&f.asked[0]), STR("GET /localapi/v0/watch-ipn-bus?mask=18 HTTP/1.1"));
    EXPECT_STR_EQ(fake_line(&f.asked[1]), STR("POST /localapi/v0/check-prefs HTTP/1.1"));
    EXPECT_STR_EQ(buf_str(&f.asked[1].body), STR(UP_PREFS));
    EXPECT_STR_EQ(fake_line(&f.asked[2]), STR("POST /localapi/v0/start HTTP/1.1"));
    EXPECT_STR_EQ(buf_str(&f.asked[2].body), STR("{\"AuthKey\":\"tskey-auth-k1\",\"UpdatePrefs\":" UP_PREFS "}"));
    EXPECT_STR_EQ(fake_line(&f.asked[3]), STR("POST /localapi/v0/login-interactive HTTP/1.1"));
    fake_drop(&f);
    netclient_cancel_unref(cancel);
    keep_drop(keep, 4);
}

// --force re-authenticates a running node: the bus's first Running is the state it was already in.
TEST(a_forced_up_waits_past_the_running_it_started_in) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct http_fake f = {0};
    struct buf keep[4];
    f.answers[0] = fake_answer(&keep[0], "200 OK", "{\"State\":6}\n{\"State\":5}\n{\"State\":6}\n");
    f.answers[1] = fake_answer(&keep[1], "200 OK", "{}");
    f.answers[2] = fake_answer(&keep[2], "204 No Content", "");
    f.answers[3] = fake_answer(&keep[3], "204 No Content", "");
    f.answer_count = 4;
    fake_start(&f, true);
    struct error err;
    CHECK(auth_tailscaled_up(buf_str(&f.path), cancel, STR(PREFS), STR("k"), true, true, &err) == status_ok);
    fake_stop(&f);
    EXPECT_EQ(f.asked_count, 4);
    fake_drop(&f);
    netclient_cancel_unref(cancel);
    keep_drop(keep, 4);
}

// What goes wrong, in the CLI's words: a backend error on the bus, the LocalAPI's refusal, a
// stopped daemon, and the check's refusal of the prefs.
TEST(up_fails_in_the_clis_words) {
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct http_fake f = {0};
    struct buf keep[8];
    f.answers[0] = fake_answer(&keep[0], "200 OK",
                               "{\"State\":2}\n{\"ErrMessage\":\"invalid key: unable to validate API key\"}\n");
    f.answers[1] = fake_answer(&keep[1], "200 OK", "{}");
    f.answers[2] = fake_answer(&keep[2], "204 No Content", "");
    f.answers[3] = fake_answer(&keep[3], "200 OK", "");
    f.answers[4] = fake_answer(&keep[4], "200 OK", "{}");
    f.answers[5] = fake_answer(&keep[5], "403 Forbidden", "{\"error\":\"start access denied\"}");
    f.answers[6] = fake_answer(&keep[6], "200 OK", "");
    f.answers[7] = fake_answer(&keep[7], "200 OK", "{\"Error\":\"--advertise-exit-node is not supported\"}");
    f.answer_count = 8;
    fake_start(&f, true);
    struct error err;
    // A node with a key: no login, and the bus's error ends it.
    CHECK(auth_tailscaled_up(buf_str(&f.path), cancel, STR(PREFS), STR("k"), false, true, &err) == status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("tailscale up: backend error: invalid key: unable to validate API key"));
    CHECK(auth_tailscaled_up(buf_str(&f.path), cancel, STR(PREFS), STR("k"), false, true, &err) == status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("tailscale up: Access denied: start access denied"));
    CHECK(auth_tailscaled_up(buf_str(&f.path), cancel, STR(PREFS), STR("k"), false, true, &err) == status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("tailscale up: --advertise-exit-node is not supported"));
    fake_stop(&f);
    EXPECT_EQ(f.asked_count, 8);
    struct buf gone;
    buf_init(&gone, alloc_heap());
    buf_put(&gone, buf_str(&f.path));
    fake_drop(&f);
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
    keep_drop(keep, 8);
}
