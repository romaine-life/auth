//! ssh-host's pure parts, with the Go's answers (its ssh-host_test.go's cases among them).

use super::*;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn logins() {
    for ok in ["nelson", "a", "romaine\\claude", "a.b@c-d_e", "x\\y.z"] {
        assert!(valid_login(ok), "{ok}");
    }
    for bad in [
        "",
        "-x",
        ".x",
        "a b",
        "a\\",
        "\\a",
        "a\\b\\c",
        "abcdefghijklmnop\\x",
        &"a".repeat(65),
    ] {
        assert!(!valid_login(bad), "{bad}");
    }
}

#[test]
fn principals_name_this_login_and_host() {
    let p = |v: &[&str]| s(v);
    assert!(
        validate_ssh_principals(
            "nelson",
            &p(&["device:own_er-1/lap-top@pc.home/nelson"]),
            "PC.home",
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_ssh_principals(
            "nelson",
            &p(&["device:o/l@pc.local/nelson"]),
            "pc.home",
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_ssh_principals(
            "nelson",
            &p(&["device:o/l@up/nelson"]),
            "desktop-1",
            &s(&["UP"])
        )
        .is_ok()
    );
    let err = |user: &str, v: &[&str], host: &str, names: &[&str]| {
        validate_ssh_principals(user, &p(v), host, &s(names))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        err("nelson", &[], "pc", &[]),
        "an OS user and explicit machine principals are required"
    );
    assert_eq!(
        err("nelson", &["device:o/L@pc/nelson"], "pc", &[]),
        "invalid or mismatched SSH principal"
    );
    assert_eq!(
        err("nelson", &["device:o/l@pc/root"], "pc", &[]),
        "invalid or mismatched SSH principal"
    );
    assert_eq!(
        err("nelson", &["device:o/l@other/nelson"], "pc", &[]),
        "SSH principal names another host"
    );
    assert_eq!(
        err("nelson", &["device:o/l@pc/nelson"], "pc", &["bad_name"]),
        "invalid host name"
    );
}

#[test]
fn principal_lines_keep_the_release_line_whole() {
    let release = release_principal_line();
    assert_eq!(
        release,
        r#"command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run",restrict forgejo-release:at-update"#
    );
    let lines = principal_lines(&format!(" a b\n\n{release} \r\nc\n"));
    assert_eq!(lines, s(&["a", "b", &release, "c"]));
    assert!(validate_release_line(&release).is_ok());
    assert!(validate_release_line(&release.replace(",restrict", ",no-pty")).is_err());
    assert_eq!(
        validate_release_line("forgejo-release:other")
            .unwrap_err()
            .to_string(),
        "unknown release principal"
    );
}

#[test]
fn sshd_config_block() {
    let root = r"C:\ProgramData\ssh";
    let got = ssh_config("Port 22\r\n", root).unwrap();
    assert_eq!(
        got,
        "# BEGIN auth.romaine.life machine trust\nTrustedUserCAKeys \"C:/ProgramData/ssh/romaine-ca.pub\"\nAuthorizedPrincipalsFile \"C:/ProgramData/ssh/romaine-principals/%u\"\n# END auth.romaine.life machine trust\nPort 22\n"
    );
    assert_eq!(ssh_config(&got, root).unwrap(), got);
    let retired = "# auth.romaine.life is the sole SSH CA issuer (glimmung remote-host execution)\nTrustedUserCAKeys \"c:\\programdata\\SSH\\auth-ca.pub\"\nauthorizedprincipalsfile C:/ProgramData/ssh/auth_principals/%u\nPort 22";
    assert!(
        ssh_config(retired, root)
            .unwrap()
            .ends_with("# END auth.romaine.life machine trust\nPort 22")
    );
    assert!(ssh_config("TrustedUserCAKeys /x\n", root).is_err());
    assert_eq!(
        without_trust_block("\n\nA\n# BEGIN auth.romaine.life machine trust\nx\n# END auth.romaine.life machine trust\nB").unwrap(),
        "A\n\nB"
    );
    assert!(without_trust_block("# BEGIN auth.romaine.life machine trust\n").is_err());
}

// gopath's top level is the build's own system's rules, as Go's filepath is.
#[cfg(windows)]
#[test]
fn principals_paths() {
    let root = r"C:\ProgramData\ssh";
    assert_eq!(
        principals_path_on("windows", root, "Nelson"),
        r"C:\ProgramData\ssh\romaine-principals\nelson"
    );
    assert_eq!(
        principals_path_on("windows", root, r"ROMAINE\Claude"),
        r"C:\ProgramData\ssh\romaine-principals\romaine\claude"
    );
}
