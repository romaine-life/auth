//! `romaine-auth.exe`: the program on its own, for this repository's tests and development.
//! In the world it is ordos's romaine-auth role, the library's `run`.

fn main() {
    std::process::exit(romaine_auth::run(std::env::args_os().skip(1).collect()))
}
