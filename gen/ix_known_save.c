// The save's generator of the ixes an ix knows (kb c-world-app-save-in-the-language): its definition embedded
// and read by the language's generator, into out/gen/.../ix_known_save/.
#include "language/generate.h"

static const unsigned char save_proto[] = {
#embed "ix_known_save/save.proto"
};

int main(int argc, char **argv) {
    static const struct lang_gen_source files[] = {{"save.proto", save_proto, sizeof save_proto}};
    return lang_gen_save(argc, argv, files, 1, "ix_known", "auth_ix_known_");
}
