// --self-test (src/selftest.c, ORD-1174): the image check's run passes on a sound build.
#include <test_harness.h>

#include "../src/auth_internal.h"

TEST(the_self_test_passes) {
    struct error err;
    CHECK_EQ(auth_cmd_self_test(&err), status_ok);
}

TEST(the_command_runs_it_alone) {
    const str args[] = {STR("--self-test")};
    CHECK_EQ(auth_run(args, 1), 0);
    const str extra[] = {STR("--self-test"), STR("more")};
    CHECK(auth_run(extra, 2) != 0);
}
