// auth's save's generator (kb c-world-app-save-in-the-language): its definition embedded and read by
// the language's generator, with ix/save's handle kind before it, into out/gen/.../auth_save/.
#include "language/generate.h"
#include "save/handle_proto.h"

static const unsigned char save_proto[] = {
#embed "auth_save/save.proto"
};

int main(int argc, char **argv) {
    static const struct lang_gen_source files[] = {SAVE_HANDLE_PROTO, {"save.proto", save_proto, sizeof save_proto}};
    return lang_gen_save(argc, argv, files, 2, "auth", "auth_");
}
