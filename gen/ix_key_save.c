// The save's generator of ix's own key (kb c-world-app-save-in-the-language): its definition embedded and
// read by the language's generator, into out/gen/.../ix_key_save/.
#include "language/generate.h"

static const unsigned char save_proto[] = {
#embed "ix_key_save/save.proto"
};

int main(int argc, char **argv) {
    static const struct lang_gen_source files[] = {{"save.proto", save_proto, sizeof save_proto}};
    return lang_gen_save(argc, argv, files, 1, "ix_key", "auth_ix_key_");
}
