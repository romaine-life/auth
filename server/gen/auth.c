// auth's records' generator: their definition embedded and read by the language's generator, as an
// app's save is (kb c-world-app-save-in-the-language), into out/gen/.../auth/. A record type has
// no root message Save, so this is lang_gen_save's run without one: records.h holds the types and
// their descriptors' declarations, records.inc the descriptors. ix/work-items' generator is the
// same shape.
#include "language/generate.h"

static const unsigned char records_proto[] = {
#embed "auth/records.proto"
};

int main(int argc, char **argv) {
    static const struct lang_gen_source files[] = {{"records.proto", records_proto, sizeof records_proto}};
    gen_who = "auth gen";
    if (argc != 2) {
        die("usage: auth <folder to write into>");
    }
    out_dir = argv[1];
    gen_sources = files;
    gen_source_count = 1;
    gen_package = "auth";
    gen_prefix = "auth_rec_";
    read_file(0);
    resolve();
    struct lang_gen_text guard = text_of("AUTH_RECORDS_H");
    claim(guard);
    put("// Written by ix/auth's generator (gen/auth.c) from gen/auth/records.proto. Never edited by\n"
        "// hand, never committed.\n"
        "#ifndef AUTH_RECORDS_H\n#define AUTH_RECORDS_H\n\n#include \"language.h\"\n\n");
    gen_put_types();
    put("\n#endif\n");
    write_out("records.h");
    put("// Written by ix/auth's generator (gen/auth.c): the records' descriptors. Included by\n"
        "// src/store.c alone. Never edited by hand, never committed.\n\n");
    gen_put_descriptors();
    write_out("records.inc");
    return 0;
}
