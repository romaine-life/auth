// An access file and the trust file (src/access.c, ORD-1173, ORD-1174): the shape each reads, what
// it refuses, and a token of the other instance vouching for what a grant names, and nothing else.
#include <test_harness.h>

#include "../src/auth_internal.h"

#include <stdio.h>
#include <yyjson.h>

static const struct auth_access_shape source_shape = {
    .what = "the access file",
    .targets = "repos",
    .extra = (const char *const[]){"signer", "repos", "minters"},
    .extra_count = 3,
};

// Whether json is refused in source's shape, with an error that says why.
static bool refused(const char *json, const char *why) {
    struct auth_trust *trust = auth_trust_new(nullptr, nullptr);
    struct auth_access_file *f = nullptr;
    struct error err = {};
    bool loaded = auth_access_file_load(str_from(json), &source_shape, trust, false, &f, &err) == status_ok;
    str text = str_from(err.text);
    bool said = str_find(text, str_from(why)) < text.len;
    if (!loaded && !said) {
        (void)fprintf(stderr, "refused, but saying: %s\n", err.text);
    }
    auth_access_file_free(f);
    auth_trust_free(trust);
    return !loaded && said;
}

TEST(an_access_file_is_read_in_its_programs_shape_and_a_typo_is_refused) {
    struct auth_trust *trust = auth_trust_new(nullptr, nullptr);
    struct auth_access_file *f = nullptr;
    struct error err = {};
    CHECK_EQ(auth_access_file_load(STR("{\"grants\":[{\"name\":\"steps\",\"iss\":\"https://ix.romaine.life/source\","
                                       "\"claims\":{\"sub\":\"change:*\"},\"repos\":[\"{repository}\"],"
                                       "\"access\":\"write\"}],\"public\":[\"ix/*\"],\"repos\":[\"test/push-check\"]}"),
                                   &source_shape, trust, false, &f, &err),
             status_ok);
    const struct auth_rules *r = auth_access_file_rules(f);
    CHECK(r->rule_count == 1 && str_eq(r->rules[0].name, STR("steps")) && r->rules[0].access == auth_access_write);
    CHECK(r->rules[0].claim_count == 1 && str_eq(r->rules[0].claims[0].value, STR("change:*")));
    str rule = {};
    CHECK_EQ(auth_rules_access(r, nullptr, STR("ix/platform"), &rule), auth_access_read);
    CHECK_EQ(auth_rules_access(r, nullptr, STR("test/push-check"), &rule), auth_access_none);
    // The program's own members are there for it to read.
    CHECK_EQ(yyjson_arr_size(yyjson_obj_get(auth_access_file_root(f), "repos")), 1U);
    auth_access_file_free(f);
    auth_trust_free(trust);

    CHECK(refused("{\"grant\":[]}", "\"grant\", which isn't one of its members"));
    CHECK(refused("{\"grants\":[{\"name\":\"a\",\"iss\":\"b\",\"access\":\"write\"}]}", "grant a needs \"repos\""));
    CHECK(refused("{\"grants\":[{\"name\":\"a\",\"iss\":\"b\",\"repos\":[\"*\"],\"access\":\"all\"}]}",
                 "\"read\" or \"write\""));
    CHECK(refused("{\"issuers\":[{\"iss\":\"a\",\"audience\":\"b\",\"keys\":\"c\"}]}", "can't be read here"));
    CHECK(refused("[]", "isn't an object"));
}

// The home instance, whose key set the trust file holds.
static struct auth_signer *home = nullptr;

static void home_token(str purpose, struct buf *out) {
    struct error err;
    const struct auth_pair claims[] = {{STR("purpose"), purpose}};
    buf_clear(out);
    CHECK_EQ(auth_signer_sign(home, STR("pc-1"), STR("https://cloud.example"), 600, claims, 1, out, &err), status_ok);
}

TEST(a_token_of_the_other_instance_vouches_only_for_what_the_trust_file_grants) {
    struct error err = {};
    CHECK_EQ(auth_signer_generate(STR("https://home.example/auth"), 2048, &home, &err), status_ok);
    struct buf temp, path, jwt;
    buf_init(&temp, alloc_heap());
    buf_init(&path, alloc_heap());
    buf_init(&jwt, alloc_heap());
    platform_temp_dir(&temp);
    struct buf leaf;
    buf_init(&leaf, alloc_heap());
    buf_format(&leaf, "auth-trust-%u.json", (unsigned)platform_process_id());
    platform_path_join(&path, buf_str(&temp), buf_str(&leaf));
    // Home's key set inline, as its /api/auth/jwks gives it.
    struct buf jwks, file;
    buf_init(&jwks, alloc_heap());
    buf_init(&file, alloc_heap());
    auth_signer_jwks(home, &jwks);
    buf_format(&file,
               "{\"issuers\":[{\"iss\":\"https://home.example/auth\",\"audience\":\"https://cloud.example\","
               "\"keys\":%.*s}],"
               "\"grants\":[{\"name\":\"home-pcs\",\"iss\":\"https://home.example/auth\","
               "\"claims\":{\"purpose\":\"machine\"},\"vouches\":[\"azure-federation\"],\"access\":\"read\"}]}",
               (int)jwks.len, jwks.ptr);
    CHECK_EQ(platform_file_write(buf_str(&path), buf_str(&file), &err), status_ok);
    struct auth_peers *p = nullptr;
    CHECK_EQ(auth_peers_load(buf_str(&path), &p, &err), status_ok);
    struct auth_token t;
    auth_token_init(&t, alloc_heap());

    home_token(STR("machine"), &jwt);
    CHECK_EQ(auth_peers_vouch(p, buf_str(&jwt), STR("azure-federation"), &t, &err), status_ok);
    str sub = {};
    CHECK(auth_token_claim(&t, STR("sub"), &sub) && str_eq(sub, STR("pc-1")));
    CHECK_EQ(auth_peers_vouch(p, buf_str(&jwt), STR("ssh-certificates"), &t, &err), status_failed);
    CHECK(str_eq(str_from(err.text), STR("no grant lets https://home.example/auth vouch for ssh-certificates")));
    home_token(STR("user"), &jwt);
    CHECK_EQ(auth_peers_vouch(p, buf_str(&jwt), STR("azure-federation"), &t, &err), status_failed);
    // No trust file: nothing is vouched for.
    CHECK_EQ(auth_peers_vouch(nullptr, buf_str(&jwt), STR("azure-federation"), &t, &err), status_failed);
    auth_peers_free(p);

    // A trust file has no public targets, and never sends for the other's keys.
    CHECK_EQ(platform_file_write(buf_str(&path), STR("{\"public\":[\"*\"]}"), &err), status_ok);
    CHECK_EQ(auth_peers_load(buf_str(&path), &p, &err), status_failed);
    CHECK(p == nullptr);
    CHECK_EQ(platform_file_write(buf_str(&path),
                                 STR("{\"issuers\":[{\"iss\":\"https://home.example/auth\","
                                     "\"audience\":\"https://cloud.example\","
                                     "\"keys\":\"https://home.example/jwks\"}]}"),
                                 &err),
             status_ok);
    CHECK_EQ(auth_peers_load(buf_str(&path), &p, &err), status_failed);
    CHECK(p == nullptr);

    (void)platform_file_remove(buf_str(&path), &err);
    buf_drop(&file);
    buf_drop(&jwks);
    auth_token_drop(&t);
    auth_signer_free(home);
    buf_drop(&leaf);
    buf_drop(&jwt);
    buf_drop(&path);
    buf_drop(&temp);
}

// The trust file this release declares (release/trust.json) loads as a trust file: auth.romaine.life's
// keys inline, never a URL, and no public targets.
TEST(the_declared_trust_file_loads) {
    struct error err = {};
    struct buf temp, path, leaf;
    buf_init(&temp, alloc_heap());
    buf_init(&path, alloc_heap());
    buf_init(&leaf, alloc_heap());
    platform_temp_dir(&temp);
    buf_format(&leaf, "auth-declared-trust-%u.json", (unsigned)platform_process_id());
    platform_path_join(&path, buf_str(&temp), buf_str(&leaf));
    CHECK_EQ(platform_file_write(buf_str(&path), auth_trust_declared(), &err), status_ok);
    struct auth_peers *p = nullptr;
    CHECK_EQ(auth_peers_load(buf_str(&path), &p, &err), status_ok);
    auth_peers_free(p);
    (void)platform_file_remove(buf_str(&path), &err);
    buf_drop(&leaf);
    buf_drop(&path);
    buf_drop(&temp);
}
