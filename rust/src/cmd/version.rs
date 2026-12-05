//! `version`: the Go's version.go.

use std::io::Write;

/// romaine-auth's stamp: buildinfo's, which the release suite sets while it builds and
/// which ordos sets to this role's own when the role starts. A local build has none.
pub(crate) fn print_version(out: &mut dyn Write) {
    let version = buildinfo::tag();
    if version.is_empty() {
        let _ = writeln!(out, "romaine-auth: development build, not from CI");
        return;
    }
    let _ = writeln!(out, "romaine-auth {version}");
    let (repo, server) = (buildinfo::repo(), buildinfo::server());
    if !repo.is_empty() && !server.is_empty() {
        let _ = writeln!(out, "from {}/{repo}", server.trim_end_matches('/'));
    }
    let built = buildinfo::built();
    if !built.is_empty() {
        let _ = writeln!(out, "built {built}");
    }
}
