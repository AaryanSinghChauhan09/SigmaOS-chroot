// Integration tests for SigmaOS-chroot — GNU coreutils 9.4 fidelity.
#![allow(unused_imports)]

use sigmaos_chroot as _;
use sigmaos_chroot::{
    is_root, parse_additional_groups, parse_user_spec, EXIT_CANCELED, EXIT_ENOENT,
};

#[test]
fn crate_links_and_runs() {
    assert_eq!(2 + 2, 4);
}

#[test]
fn exit_status_constants_match_gnu() {
    assert_eq!(EXIT_CANCELED, 125);
    assert_eq!(sigmaos_chroot::EXIT_CANNOT_INVOKE, 126);
    assert_eq!(EXIT_ENOENT, 127);
}

#[test]
fn is_root_detects_slash_and_resolved_slash() {
    assert!(is_root(b"/"));
    assert!(is_root(b"//"));
    // a non-root path is not "/"
    assert!(!is_root(b"/tmp"));
    assert!(!is_root(b"/definitely/not/here"));
}

#[test]
fn parse_additional_groups_numeric_and_names() {
    // numeric gids parse without NSS
    let gl = parse_additional_groups(b"0,1", false, b"chroot");
    assert!(!gl.failed);
    assert_eq!(gl.gids.as_deref(), Some(&[0u32, 1][..]));

    // strtok semantics: empty fields collapse
    let gl = parse_additional_groups(b"0,,1,", false, b"chroot");
    assert!(!gl.failed);
    assert_eq!(gl.gids.as_deref(), Some(&[0u32, 1][..]));

    // invalid group fails; with show_errors=false it stops early
    let gl = parse_additional_groups(b"0,badgroup999", false, b"chroot");
    assert!(gl.failed);
}

#[test]
fn parse_additional_groups_empty_list_fails() {
    let gl = parse_additional_groups(b",,,", true, b"chroot");
    assert!(gl.failed);
    assert!(gl.gids.is_none());
}

#[test]
fn parse_user_spec_numeric_and_plus() {
    let p = parse_user_spec(b"0", u32::MAX, u32::MAX).expect("uid 0 parses");
    assert_eq!(p.uid, 0);
    // "+0" skips the name lookup, same numeric result
    let p = parse_user_spec(b"+0", u32::MAX, u32::MAX).expect("+0 parses");
    assert_eq!(p.uid, 0);
}

#[test]
fn parse_user_spec_rejects_unknown_name() {
    assert!(parse_user_spec(b"no_such_user_xyz_999", u32::MAX, u32::MAX).is_none());
}

#[test]
fn parse_user_spec_dot_separator_silent_accept() {
    // parse_user_spec (pwarn NULL) accepts '.' silently like ':'
    let p = parse_user_spec(b"0.0", u32::MAX, u32::MAX);
    assert!(p.is_some());
}
