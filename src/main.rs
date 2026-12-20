// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI for the SigmaOS `chroot` port — faithful to GNU coreutils chroot:
//! getopt_long "+" (stop at first non-option, no short options),
//! long-only --groups/--userspec/--skip-chdir/--help/--version with
//! unique-prefix matching and glibc equivalence rules, --userspec
//! trailing-':' strip, is_root("/") gating of --skip-chdir, and the
//! chroot_run engine (pre/post-chroot NSS passes, setgroups/setgid/
//! setuid ordering, execvp). GNU-exact diagnostics and help/version.
#![forbid(unsafe_code)]

use sigmaos_chroot::{
    chroot_run, error_line, is_root, lc_messages_is_en, quoteaf, ChrootArgs, EXIT_CANCELED,
};
use std::env;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

fn prog() -> Vec<u8> {
    env::args_os()
        .next()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_else(|| b"chroot".to_vec())
}

fn stderr_write(b: &[u8]) {
    let _ = std::io::stderr().write_all(b);
}
fn stdout_write(b: &[u8]) {
    let _ = std::io::stdout().write_all(b);
}

const HELP: &str = r#"Usage: %s [OPTION] NEWROOT [COMMAND [ARG]...]
  or:  %s OPTION
Run COMMAND with root directory set to NEWROOT.

      --groups=G_LIST        specify supplementary groups as g1,g2,..,gN
      --userspec=USER:GROUP  specify user and group (ID or name) to use
      --skip-chdir           do not change working directory to %s
      --help        display this help and exit
      --version     output version information and exit

If no command is given, run '"$SHELL" -i' (default: '/bin/sh -i').

Exit status:
  125  if the chroot command itself fails
  126  if COMMAND is found but cannot be invoked
  127  if COMMAND cannot be found
  -    the exit status of COMMAND otherwise

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/chroot>
or available locally via: info '(coreutils) chroot invocation'
"#;

const TRANSLATION_BUGS: &str =
    "Report any translation bugs to <https://translationproject.org/team/>\n";

const VERSION: &str = "chroot (GNU coreutils) 9.4\n\
Copyright (C) 2023 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\
\n\
Written by Roland McGrath.\n";

fn usage_success() -> ! {
    let p = prog();
    // %s substitutions: prog name (x2) and quoteaf("/") for the
    // --skip-chdir line.
    let quoted_root = quoteaf(b"/");
    let mut out = Vec::new();
    let mut rest = HELP.as_bytes();
    let mut n = 0;
    while let Some(i) = rest.windows(2).position(|w| w == b"%s") {
        out.extend_from_slice(&rest[..i]);
        n += 1;
        if n <= 2 {
            out.extend_from_slice(&p);
        } else {
            out.extend_from_slice(&quoted_root);
        }
        rest = &rest[i + 2..];
    }
    out.extend_from_slice(rest);
    if !lc_messages_is_en() {
        let marker = b"\nFull documentation";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail: Vec<u8> = out.split_off(i + 1);
            out.extend_from_slice(TRANSLATION_BUGS.as_bytes());
            out.extend_from_slice(&tail);
        } else {
            out.extend_from_slice(TRANSLATION_BUGS.as_bytes());
        }
    }
    stdout_write(&out);
    std::process::exit(0);
}

fn try_help() -> ! {
    let mut m = b"Try '".to_vec();
    m.extend_from_slice(&prog());
    m.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&m);
    std::process::exit(EXIT_CANCELED as u8 as i32);
}

fn usage_error(msg: &[u8]) -> ! {
    let mut m = prog();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
    try_help();
}

#[derive(Clone, Copy, PartialEq)]
enum HasArg {
    None,
    Required,
}

struct LongOpt {
    name: &'static [u8],
    code: i32,
    has_arg: HasArg,
}

// enum order in chroot.c: GROUPS, USERSPEC, SKIP_CHDIR = UCHAR_MAX+1..
const GROUPS: i32 = 256;
const USERSPEC: i32 = 257;
const SKIP_CHDIR: i32 = 258;

// Order matches chroot.c long_opts[].
const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: b"groups",
        code: GROUPS,
        has_arg: HasArg::Required,
    },
    LongOpt {
        name: b"userspec",
        code: USERSPEC,
        has_arg: HasArg::Required,
    },
    LongOpt {
        name: b"skip-chdir",
        code: SKIP_CHDIR,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"help",
        code: -2,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"version",
        code: -3,
        has_arg: HasArg::None,
    },
];

fn main() -> ExitCode {
    let pr = prog();
    let args: Vec<Vec<u8>> = env::args_os()
        .skip(1)
        .map(|s| s.as_bytes().to_vec())
        .collect();

    let mut userspec: Option<Vec<u8>> = None;
    let mut groups: Option<Vec<u8>> = None;
    let mut skip_chdir = false;
    let mut operands: Vec<Vec<u8>> = Vec::new();

    // ---- getopt_long "+" : stop at the first non-option, always ----
    let mut options = true;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if options && a.as_slice() == b"--" {
            options = false;
        } else if options && a.len() > 2 && a[0] == b'-' && a[1] == b'-' {
            let body = &a[2..];
            let eq = body.iter().position(|&b| b == b'=');
            let (name, inline_arg) = match eq {
                Some(p) => (&body[..p], Some(&body[p + 1..])),
                None => (body, None),
            };
            if name.is_empty() {
                usage_error(b"unrecognized option '--'");
            }
            let mut found: Option<&LongOpt> = LONGOPTS.iter().find(|o| o.name == name);
            if found.is_none() {
                let matches: Vec<&LongOpt> = LONGOPTS
                    .iter()
                    .filter(|o| o.name.len() > name.len() && o.name.starts_with(name))
                    .collect();
                if !matches.is_empty()
                    && matches
                        .iter()
                        .all(|m| m.code == matches[0].code && m.has_arg == matches[0].has_arg)
                {
                    found = Some(matches[0]);
                } else if matches.len() > 1 {
                    let mut msg = b"option '--".to_vec();
                    msg.extend_from_slice(body);
                    msg.extend_from_slice(b"' is ambiguous; possibilities:");
                    for m in &matches {
                        msg.extend_from_slice(b" '--");
                        msg.extend_from_slice(m.name);
                        msg.push(b'\'');
                    }
                    usage_error(&msg);
                }
            }
            let lo = match found {
                Some(lo) => lo,
                None => {
                    let mut msg = b"unrecognized option '--".to_vec();
                    msg.extend_from_slice(body);
                    msg.push(b'\'');
                    usage_error(&msg);
                }
            };
            match lo.has_arg {
                HasArg::None => {
                    if inline_arg.is_some() {
                        let mut msg = b"option '--".to_vec();
                        msg.extend_from_slice(lo.name);
                        msg.extend_from_slice(b"' doesn't allow an argument");
                        usage_error(&msg);
                    }
                    match lo.code {
                        SKIP_CHDIR => skip_chdir = true,
                        -2 => usage_success(),
                        -3 => {
                            stdout_write(VERSION.as_bytes());
                            std::process::exit(0);
                        }
                        _ => unreachable!(),
                    }
                }
                HasArg::Required => {
                    let arg: Vec<u8> = match inline_arg {
                        Some(v) => v.to_vec(),
                        None => {
                            i += 1;
                            if i >= args.len() {
                                let mut msg = b"option '--".to_vec();
                                msg.extend_from_slice(lo.name);
                                msg.extend_from_slice(b"' requires an argument");
                                usage_error(&msg);
                            }
                            args[i].clone()
                        }
                    };
                    match lo.code {
                        GROUPS => groups = Some(arg),
                        USERSPEC => {
                            // chroot.c: treat 'user:' like 'user'
                            let mut us = arg;
                            if let Some(b':') = us.last() {
                                us.pop();
                            }
                            userspec = Some(us);
                        }
                        _ => unreachable!(),
                    }
                }
            }
        } else if options && a.len() > 1 && a[0] == b'-' {
            // getopt "+" with empty optstring: any short option char
            // is invalid — report the first one like getopt does.
            let c = a[1];
            let mut msg = b"invalid option -- '".to_vec();
            msg.push(c);
            msg.push(b'\'');
            usage_error(&msg);
        } else {
            operands.push(a.clone());
            options = false; // '+' : first non-option ends option scan
        }
        i += 1;
    }

    // ---- post-parse (chroot.c main) ----
    if operands.is_empty() {
        error_line(&pr, 0, b"missing operand");
        try_help();
    }

    let newroot = operands[0].clone();
    let command: Vec<Vec<u8>> = operands[1..].to_vec();
    let oldroot = is_root(&newroot);

    if !oldroot && skip_chdir {
        let mut m = b"option --skip-chdir only permitted if NEWROOT is old ".to_vec();
        m.extend_from_slice(&quoteaf(b"/"));
        error_line(&pr, 0, &m);
        try_help();
    }

    let code = chroot_run(&ChrootArgs {
        prog: pr,
        userspec,
        groups,
        skip_chdir,
        newroot,
        command,
    });
    ExitCode::from(code as u8)
}
