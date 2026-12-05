//! The command line's own pieces, with the Go's answers.

use super::op_path;

#[test]
fn op_path_undoes_git_bash() {
    for (arg, want) in [
        ("C:/Program Files/Git/api/v3/projects", "/api/v3/projects"),
        ("c:/x/api/v3/a/api/v3/b", "/api/v3/a/api/v3/b"),
        ("/api/v3/x", "/api/v3/x"),
        ("C:/api/v3/x", "C:/api/v3/x"),
        ("C:/x/api/v3", "C:/x/api/v3"),
        ("C:/a\n/api/v3/x", "C:/a\n/api/v3/x"),
        ("1:/x/api/v3/y", "1:/x/api/v3/y"),
        ("C:\\x/api/v3/y", "C:\\x/api/v3/y"),
    ] {
        assert_eq!(op_path(arg), want, "{arg:?}");
    }
}
