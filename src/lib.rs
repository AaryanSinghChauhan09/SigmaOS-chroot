// SPDX-License-Identifier: GPL-3.0-or-later
//! Faithful port of the GNU coreutils chroot(1) support core:
//! quotearg locale/shell quoting for diagnostics, lib/userspec.c
//! (parse_user_spec/parse_user_spec_warn — ':' separator with '.'
//! fallback), canonicalize_filename_mode (gnulib canonicalize.c,
//! CAN_EXISTING) for the is_root("/") check, mgetgroups/xgetgroups
//! (lib/mgetgroups.c), and the chroot.c engine: pre-chroot NSS
//! priming, chroot(2)/chdir("/"), in-chroot re-parse of
//! --userspec/--groups, setgroups/setgid/setuid ordering, and
//! execvp with the "$SHELL" -i fallback. NSS via libc — same
//! precedent as SigmaOS-id; unsafe confined to this file.
#![allow(missing_docs)]

use std::sync::OnceLock;

// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // SAFETY: one-time locale probe at first use.
        unsafe {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            let cs = libc::nl_langinfo(libc::CODESET);
            if cs.is_null() {
                return false;
            }
            let v = std::ffi::CStr::from_ptr(cs).to_string_lossy();
            let u = v.to_ascii_uppercase();
            u.contains("UTF-8") || u.contains("UTF8")
        }
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

extern "C" {
    /// POSIX iswprint(3); wint_t is u32 on Linux.
    fn iswprint(wc: u32) -> i32;
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    // SAFETY: iswprint is always safe to call; the locale was set by
    // is_utf8_locale() before any multibyte scan.
    unsafe { iswprint(ch as u32) != 0 }
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
/// Mirrors gnulib `emit_ancillary_info`: returns true when the
/// effective LC_MESSAGES locale name starts with "en_" (English
/// locales suppress the --help translation-bugs line). Applies
/// `setlocale(LC_ALL, "")` first, like `initialize_main`.
pub fn lc_messages_is_en() -> bool {
    // SAFETY: setlocale with valid category and ""/NULL pointers is
    // always safe; the returned pointer is a static C string.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
        let p = libc::setlocale(libc::LC_MESSAGES, std::ptr::null());
        if p.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr(p).to_bytes().starts_with(b"en_")
    }
}

use std::ffi::CStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[allow(dead_code)]
fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

/// strerror(3) text for `errno`, matching error(3) output.
pub fn errno_str(e: i32) -> Vec<u8> {
    // SAFETY: strerror returns a pointer to a static C string.
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            Vec::new()
        } else {
            CStr::from_ptr(p).to_bytes().to_vec()
        }
    }
}

#[allow(dead_code)]
fn c_str(bytes: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(bytes).expect("argv strings cannot contain NUL")
}

/// Copy a possibly-null C string into owned bytes.
#[allow(dead_code)]
unsafe fn cstr_bytes(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

// ==================================================================
// NSS helpers + userspec.c + chown-core.c port
// ==================================================================

/// passwd entry as owned bytes (NSS names need not be UTF-8).
#[derive(Clone)]
pub struct Passwd {
    /// pw_name
    pub name: Vec<u8>,
    /// pw_uid
    pub uid: u32,
    /// pw_gid
    pub gid: u32,
}

fn c_string_lossy(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        // SAFETY: NSS-returned pointers are valid NUL-terminated strings.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
    }
}

/// getpwnam(3): passwd entry for `name`, or None.
fn getpwnam(name: &[u8]) -> Option<Passwd> {
    let c = c_str(name);
    // SAFETY: getpwnam returns a pointer to static storage or null.
    let p = unsafe { libc::getpwnam(c.as_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null passwd pointer from NSS.
    let pw = unsafe { &*p };
    Some(Passwd {
        name: c_string_lossy(pw.pw_name).unwrap_or_default(),
        uid: pw.pw_uid,
        gid: pw.pw_gid,
    })
}

/// getpwuid(3): passwd entry for `uid`, or None.
fn getpwuid(uid: u32) -> Option<Passwd> {
    // SAFETY: getpwuid returns a pointer to static storage or null.
    let p = unsafe { libc::getpwuid(uid) };
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null passwd pointer from NSS.
    let pw = unsafe { &*p };
    Some(Passwd {
        name: c_string_lossy(pw.pw_name).unwrap_or_default(),
        uid: pw.pw_uid,
        gid: pw.pw_gid,
    })
}

/// getgrnam(3): gid for `name`, or None.
fn getgrnam(name: &[u8]) -> Option<u32> {
    let c = c_str(name);
    // SAFETY: getgrnam returns a pointer to static storage or null.
    let p = unsafe { libc::getgrnam(c.as_ptr()) };
    if p.is_null() {
        None
    } else {
        // SAFETY: non-null group pointer.
        Some(unsafe { (*p).gr_gid })
    }
}

/// getgrgid(3): group name for `gid`, or None.
fn getgrgid(gid: u32) -> Option<Vec<u8>> {
    // SAFETY: getgrgid returns a pointer to static storage or null.
    let p = unsafe { libc::getgrgid(gid) };
    if p.is_null() {
        None
    } else {
        // SAFETY: non-null group pointer.
        c_string_lossy(unsafe { (*p).gr_name })
    }
}

/// xstrtoul base-10 with "" suffixes (gnulib errno semantics).
fn xstrtoul10(s: &[u8]) -> Option<u64> {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() = 0 };
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u128 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v * 10 + (s[i] - b'0') as u128;
        if v > u64::MAX as u128 {
            // SAFETY: __errno_location is always available.
            unsafe { *libc::__errno_location() = libc::ERANGE };
            return None;
        }
        i += 1;
    }
    if i == start || i != s.len() {
        return None;
    }
    let v = v as u64;
    Some(if neg { 0u64.wrapping_sub(v) } else { v })
}

const MAXUID: u64 = u32::MAX as u64;
const MAXGID: u64 = u32::MAX as u64;
pub const UID_NONE: u32 = u32::MAX; // (uid_t)-1
pub const GID_NONE: u32 = u32::MAX; // (gid_t)-1

/// uid_to_name: getpwuid name, else decimal uid.
pub fn uid_to_name(uid: u32) -> Vec<u8> {
    getpwuid(uid)
        .map(|p| p.name)
        .unwrap_or_else(|| uid.to_string().into_bytes())
}

/// gid_to_name: getgrgid name, else decimal gid.
pub fn gid_to_name(gid: u32) -> Vec<u8> {
    getgrgid(gid).unwrap_or_else(|| gid.to_string().into_bytes())
}

fn gid_to_str(gid: u32) -> Vec<u8> {
    gid.to_string().into_bytes()
}

/// Result of a successful userspec parse.
#[derive(Default)]
pub struct SpecParts {
    /// resolved uid (unchanged input when spec has no user part)
    pub uid: u32,
    /// resolved gid
    pub gid: u32,
    /// *username output (C semantics: NULL on lookup-failed paths)
    pub user_name: Option<Vec<u8>>,
    /// *groupname output
    pub group_name: Option<Vec<u8>>,
}

/// parse_with_separator — lib/userspec.c. `sep` is the byte index of
/// the ':' or '.' separator, or None. Replicates the C quirk where a
/// failed name lookup NULLs the local username/groupname parameters,
/// suppressing the corresponding outputs.
fn parse_with_separator(
    spec: &[u8],
    sep: Option<usize>,
    uid_in: u32,
    gid_in: u32,
) -> Result<SpecParts, &'static [u8]> {
    let mut error_msg: Option<&'static [u8]> = None;
    let mut out_user: Option<Vec<u8>> = None;
    let mut out_group: Option<Vec<u8>> = None;

    let u: Option<Vec<u8>> = match sep {
        None => {
            if spec.is_empty() {
                None
            } else {
                Some(spec.to_vec())
            }
        }
        Some(s) => {
            if s != 0 {
                Some(spec[..s].to_vec())
            } else {
                None
            }
        }
    };

    let g: Option<&[u8]> = match sep {
        None => None,
        Some(s) => {
            if s + 1 < spec.len() {
                Some(&spec[s + 1..])
            } else {
                None
            }
        }
    };

    let mut unum = uid_in;
    let mut gnum = gid_in;
    // C's `username`/`groupname` params are set to NULL on the
    // lookup-failure paths, suppressing the final stores.
    let mut user_out_enabled = true;
    let mut group_out_enabled = true;
    let mut gname: Option<Vec<u8>> = None;

    if let Some(ub) = &u {
        let pwd = if ub[0] == b'+' { None } else { getpwnam(ub) };
        match pwd {
            None => {
                user_out_enabled = false;
                if sep.is_some() && g.is_none() {
                    error_msg = Some(b"invalid spec");
                } else if let Some(tmp) = xstrtoul10(ub) {
                    if tmp <= MAXUID && tmp != UID_NONE as u64 {
                        unum = tmp as u32;
                    } else {
                        error_msg = Some(b"invalid user");
                    }
                } else {
                    error_msg = Some(b"invalid user");
                }
            }
            Some(p) => {
                unum = p.uid;
                if g.is_none() && sep.is_some() {
                    gnum = p.gid;
                    gname = Some(getgrgid(p.gid).unwrap_or_else(|| gid_to_str(p.gid)));
                }
            }
        }
    }

    if let Some(gb) = g {
        if error_msg.is_none() {
            let grp = if gb[0] == b'+' { None } else { getgrnam(gb) };
            match grp {
                None => {
                    group_out_enabled = false;
                    if let Some(tmp) = xstrtoul10(gb) {
                        if tmp <= MAXGID && tmp != GID_NONE as u64 {
                            gnum = tmp as u32;
                        } else {
                            error_msg = Some(b"invalid group");
                        }
                    } else {
                        error_msg = Some(b"invalid group");
                    }
                }
                Some(gidv) => gnum = gidv,
            }
            gname = Some(gb.to_vec());
        }
    }

    if error_msg.is_none() {
        if user_out_enabled {
            out_user = u.clone();
        }
        if group_out_enabled {
            out_group = gname.clone();
        }
        return Ok(SpecParts {
            uid: unum,
            gid: gnum,
            user_name: out_user,
            group_name: out_group,
        });
    }
    Err(error_msg.unwrap())
}

/// Outcome of parse_user_spec_warn.
pub enum SpecResult {
    /// clean parse
    Ok(SpecParts),
    /// "."-as-":" extension succeeded — caller prints the warning
    /// (non-fatal) and continues with these parts.
    Warn(SpecParts),
    /// hard error — caller prints and exits
    Err(&'static [u8]),
}

/// parse_user_spec_warn — lib/userspec.c entry point.
pub fn parse_user_spec_warn(spec: &[u8], uid: u32, gid: u32) -> SpecResult {
    let colon = spec.iter().position(|&b| b == b':');
    let error_msg = parse_with_separator(spec, colon, uid, gid);

    if colon.is_none() && error_msg.is_err() {
        if let Some(dot) = spec.iter().position(|&b| b == b'.') {
            if let Ok(parts) = parse_with_separator(spec, Some(dot), uid, gid) {
                return SpecResult::Warn(parts);
            }
        }
    }
    match error_msg {
        Ok(p) => SpecResult::Ok(p),
        Err(m) => SpecResult::Err(m),
    }
}

// chown-core.c — Chown_option, describe_change, restricted_chown,
pub const CAN_EXISTING: u8 = 0;
pub const CAN_ALL_BUT_LAST: u8 = 1;
pub const CAN_MISSING: u8 = 2;
pub const CAN_NOLINKS: u8 = 4;
pub const CAN_MODE_MASK: u8 = CAN_EXISTING | CAN_ALL_BUT_LAST | CAN_MISSING;

const EINVAL: i32 = 22;
const ENOENT: i32 = 2;
const ELOOP: i32 = 40;

fn os(b: &[u8]) -> &OsStr {
    OsStr::from_bytes(b)
}

/// file_accessible: faccessat(F_OK, AT_EACCESS) — follows symlinks.
/// Returns Err(errno) on failure like the C errno side effect.
fn accessible_errno(path: &[u8]) -> Result<(), i32> {
    match std::fs::metadata(os(path)) {
        Ok(_) => Ok(()),
        Err(e) => Err(e.raw_os_error().unwrap_or(1)),
    }
}

/// suffix_requires_dir_check: END is the remainder of input after the
/// current component (starts at '/' or is empty).
fn suffix_requires_dir_check(end: &[u8]) -> bool {
    let mut i = 0;
    while i < end.len() && end[i] == b'/' {
        while i < end.len() && end[i] == b'/' {
            i += 1;
        }
        if i >= end.len() {
            return true; // trailing "/"
        }
        if end[i] == b'.' {
            i += 1;
            if i >= end.len() {
                return true; // trailing "/."
            }
            if end[i] == b'.' && (i + 1 >= end.len() || end[i + 1] == b'/') {
                return true; // "/.." component
            }
        } else {
            return false;
        }
    }
    false
}

/// dir_check: append "/." and test accessibility — fails ENOTDIR on files.
fn dir_check_errno(rname: &[u8]) -> Result<(), i32> {
    let mut p = rname.to_vec();
    p.extend_from_slice(b"/.");
    accessible_errno(&p)
}

/// (dev, ino) of the parent directory for loop detection.
fn parent_stat(rname: &[u8], comp_len: usize) -> Option<(u64, u64)> {
    let parent = &rname[..rname.len() - comp_len];
    let parent = if parent.is_empty() {
        b".".as_slice()
    } else {
        parent
    };
    std::fs::metadata(os(parent))
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// Port of canonicalize_filename_mode_stk.
pub fn canonicalize(name: &[u8], can_mode: u8) -> std::io::Result<Vec<u8>> {
    let can_exist = can_mode & CAN_MODE_MASK;
    // C names this `logical`; it is true when CAN_NOLINKS is set.
    let logical = can_mode & CAN_NOLINKS != 0;

    if name.is_empty() {
        return Err(std::io::Error::from_raw_os_error(ENOENT));
    }

    // rname: resolved prefix (dest == rname.len()); rest: unparsed input.
    let mut rname: Vec<u8>;
    let mut rest: Vec<u8>;
    let prefix_len = 0usize; // FILE_SYSTEM_PREFIX_LEN == 0 on Linux

    if name[0] == b'/' {
        rname = vec![b'/'];
        rest = name.to_vec();
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(1)))?;
        rname = cwd.as_os_str().as_bytes().to_vec();
        rest = name.to_vec();
    }

    let mut num_links = 0u32;
    let mut seen: std::collections::HashSet<(Vec<u8>, u64, u64)> = std::collections::HashSet::new();

    loop {
        // skip separators
        let mut s = 0;
        while s < rest.len() && rest[s] == b'/' {
            s += 1;
        }
        if s >= rest.len() {
            break;
        }
        rest.drain(..s);
        // find end of component
        let mut e = 0;
        while e < rest.len() && rest[e] != b'/' {
            e += 1;
        }
        let comp = rest[..e].to_vec();
        let after = rest[e..].to_vec(); // C's `end`
        let startlen = comp.len();

        if startlen == 0 {
            break;
        } else if comp == b"." {
            rest.drain(..e);
        } else if comp == b".." {
            if rname.len() > prefix_len + 1 {
                let mut d = rname.len() - 1;
                while d > 0 && rname[d - 1] != b'/' {
                    d -= 1;
                }
                rname.truncate(d);
            }
            rest.drain(..e);
        } else {
            // append component
            if !rname.ends_with(b"/") {
                rname.push(b'/');
            }
            rname.extend_from_slice(&comp);

            // readlink unless NOLINKS; Err(errno) mirrors C's n < 0.
            let link_result: Result<Vec<u8>, i32> = if !logical {
                match std::fs::read_link(os(&rname)) {
                    Ok(t) => Ok(t.as_os_str().as_bytes().to_vec()),
                    Err(err) => Err(err.raw_os_error().unwrap_or(0)),
                }
            } else {
                Err(0) // n stays -1; errno value unused on this path
            };

            match link_result {
                Ok(target) => {
                    if num_links < 20 {
                        num_links += 1;
                    } else if let Some((dev, ino)) = parent_stat(&rname, startlen) {
                        if !seen.insert((rest.clone(), dev, ino)) {
                            if can_exist == CAN_MISSING {
                                rest.drain(..e);
                                continue;
                            }
                            return Err(std::io::Error::from_raw_os_error(ELOOP));
                        }
                    }
                    // splice target ++ after into rest
                    let mut newrest = target;
                    newrest.extend_from_slice(&after);
                    rest = newrest;
                    if rest.first() == Some(&b'/') {
                        // absolute symlink target
                        rname.clear();
                        rname.push(b'/');
                    } else {
                        // relative: back up to previous component
                        if rname.len() > prefix_len + 1 {
                            let mut d = rname.len() - 1;
                            while d > 0 && rname[d - 1] != b'/' {
                                d -= 1;
                            }
                            rname.truncate(d);
                        }
                    }
                }
                Err(mut errno) => {
                    // Existence check — mirrors C lines 417-426, where the
                    // middle operand mutates errno before the tail test.
                    let mid = if can_exist == CAN_MISSING {
                        true
                    } else if suffix_requires_dir_check(&after) {
                        match dir_check_errno(&rname) {
                            Ok(()) => true,
                            Err(e) => {
                                errno = e;
                                false
                            }
                        }
                    } else if !logical {
                        errno == EINVAL
                    } else if !after.is_empty() {
                        true // *end != 0
                    } else {
                        match accessible_errno(&rname) {
                            Ok(()) => true,
                            Err(e) => {
                                errno = e;
                                false
                            }
                        }
                    };
                    let tail = can_exist == CAN_ALL_BUT_LAST
                        && errno == ENOENT
                        && after.iter().find(|&&b| b != b'/').is_none();
                    if !(can_exist == CAN_MISSING || mid || tail) {
                        return Err(std::io::Error::from_raw_os_error(if errno != 0 {
                            errno
                        } else {
                            ENOENT
                        }));
                    }
                    rest.drain(..e);
                }
            }
        }
    }

    if rname.len() > prefix_len + 1 && rname.last() == Some(&b'/') {
        rname.pop();
    }
    Ok(rname)
}

/// getgroups(2) supplementary list with `gid` prepended and the C
/// pairwise-dedup pass (mgetgroups, username == NULL).
fn mgetgroups_self(gid: u32) -> Result<Vec<u32>, i32> {
    // SAFETY: getgroups with NULL buf returns the count.
    let ng = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if ng < 0 {
        let e = errno();
        if e == libc::ENOSYS {
            return if gid != u32::MAX {
                Ok(vec![gid])
            } else {
                Ok(Vec::new())
            };
        }
        return Err(e);
    }
    let mut max_n = ng as usize;
    if max_n == 0 || gid != u32::MAX {
        max_n += 1;
    }
    let mut g: Vec<libc::gid_t> = vec![0; max_n];
    let n = if gid != u32::MAX {
        // SAFETY: buffer sized per the count above.
        let r = unsafe { libc::getgroups((max_n - 1) as libc::c_int, g[1..].as_mut_ptr()) };
        if r < 0 {
            return Err(errno());
        }
        g[0] = gid;
        r as usize + 1
    } else {
        // SAFETY: buffer sized to the earlier count.
        let r = unsafe { libc::getgroups(max_n as libc::c_int, g.as_mut_ptr()) };
        if r < 0 {
            return Err(errno());
        }
        r as usize
    };
    let mut groups = g[..n].to_vec();
    if groups.len() > 1 {
        let first = groups[0];
        let mut out: Vec<libc::gid_t> = vec![groups[0]];
        for &x in &groups[1..] {
            if x == first || x == *out.last().unwrap() {
                continue;
            }
            out.push(x);
        }
        groups = out;
    }
    Ok(groups)
}

/// getgrouplist(3) wrapper with buffer growth (mgetgroups,
/// username != NULL, HAVE_GETGROUPLIST branch).
fn mgetgroups_user(name: &[u8], gid: u32) -> Result<Vec<u32>, i32> {
    let cname = c_str(name);
    let mut max_n: libc::c_int = 10; // N_GROUPS_INIT
    let mut g: Vec<libc::gid_t> = vec![0; max_n as usize];
    loop {
        let last_max = max_n;
        // SAFETY: `g` has max_n gid_t slots; getgrouplist updates
        // max_n to the required count.
        let ng = unsafe { libc::getgrouplist(cname.as_ptr(), gid, g.as_mut_ptr(), &mut max_n) };
        if ng < 0 && last_max == max_n {
            max_n *= 2;
        }
        if max_n < 0 {
            return Err(libc::ENOMEM);
        }
        if ng >= 0 {
            g.truncate(max_n as usize);
            return Ok(g);
        }
        g = vec![0; max_n as usize];
    }
}

/// xgetgroups(username, gid): username None → self supplementary
/// groups; Some(name) → group-database membership.
fn xgetgroups(username: Option<&[u8]>, gid: u32) -> Result<Vec<u32>, i32> {
    match username {
        Some(n) => mgetgroups_user(n, gid),
        None => mgetgroups_self(gid),
    }
}

use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt;
// ==================================================================
// chroot.c engine — parse_additional_groups, is_root,
// parse_user_spec (silent '.' accept), and the main flow.
// ==================================================================

/// Exit statuses from system.h.
pub const EXIT_CANCELED: i32 = 125;
pub const EXIT_CANNOT_INVOKE: i32 = 126;
pub const EXIT_ENOENT: i32 = 127;

fn is_space_c(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// xstrtoumax(s, 10, "") — whole-string base-10 parse, LONGINT_OK only.
/// strtoumax skips leading C-locale whitespace and accepts a sign;
/// suffixes="" rejects any trailing bytes; overflow/underflow and
/// missing digits all yield None.
fn xstrtoumax_strict(s: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < s.len() && is_space_c(s[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u64 = 0;
    let mut overflow = false;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = (s[i] - b'0') as u64;
        match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(n) => v = n,
            None => overflow = true,
        }
        i += 1;
    }
    if i == start || i != s.len() || overflow {
        return None;
    }
    Some(if neg { v.wrapping_neg() } else { v })
}

/// Result of parse_additional_groups: `gids` mirrors *pgids (allocated
/// even on failure, like the C X2NREALLOC path), `n` mirrors
/// *pn_gids (only assigned on success — C leaves it untouched on
/// failure), `failed` is the nonzero return.
pub struct GroupList {
    /// parsed supplementary gids
    pub gids: Option<Vec<u32>>,
    /// number of parsed gids (valid only when `failed` is false)
    pub n: usize,
    /// parse failed
    pub failed: bool,
}

/// parse_additional_groups — chroot.c. `groups` is a comma-separated
/// list of group names or numbers; strtok collapses runs of ','.
pub fn parse_additional_groups(groups: &[u8], show_errors: bool, prog: &[u8]) -> GroupList {
    let mut gids: Vec<u32> = Vec::new();
    let mut failed = false;

    for tok in groups.split(|&b| b == b',').filter(|t| !t.is_empty()) {
        let mut tmp = tok;
        let mut value: u64 = 0;
        let mut found = false;

        if let Some(v) = xstrtoumax_strict(tmp) {
            if v <= MAXGID {
                value = v;
                while !tmp.is_empty() && is_space_c(tmp[0]) {
                    tmp = &tmp[1..];
                }
                if tmp.first() != Some(&b'+') {
                    if let Some(g) = getgrnam(tmp) {
                        value = g as u64;
                    }
                }
                found = true;
            }
        }
        if !found {
            if let Some(g) = getgrnam(tok) {
                value = g as u64;
                found = true;
            }
        }

        if !found {
            failed = true;
            if show_errors {
                let mut m = b"invalid group ".to_vec();
                m.extend(quote_locale(tok));
                error_line(prog, 0, &m);
                continue;
            }
            break;
        }
        gids.push(value as u32);
    }

    if !failed && gids.is_empty() {
        if show_errors {
            let mut m = b"invalid group list ".to_vec();
            m.extend(quote_locale(groups));
            error_line(prog, 0, &m);
        }
        failed = true;
    }

    let n = gids.len();
    GroupList {
        gids: if gids.is_empty() { None } else { Some(gids) },
        n,
        failed,
    }
}

/// is_root — chroot.c: canonicalize_file_name(dir) == "/".
pub fn is_root(dir: &[u8]) -> bool {
    matches!(canonicalize(dir, CAN_EXISTING), Ok(v) if v == b"/")
}

/// parse_user_spec — lib/userspec.c entry point with pwarn NULL:
/// identical to parse_user_spec_warn except a '.'-separator success
/// is accepted silently. Returns the parts on success.
pub fn parse_user_spec(spec: &[u8], uid: u32, gid: u32) -> Option<SpecParts> {
    match parse_user_spec_warn(spec, uid, gid) {
        SpecResult::Ok(p) | SpecResult::Warn(p) => Some(p),
        SpecResult::Err(_) => None,
    }
}

/// error(3)-style diagnostic: `prog: msg[: strerror]\n` on stderr.
/// `errno_` of 0 omits the strerror suffix (error(…, 0, …)).
pub fn error_line(prog: &[u8], errno_: i32, msg: &[u8]) {
    use std::io::Write;
    let mut out = prog.to_vec();
    out.extend_from_slice(b": ");
    out.extend_from_slice(msg);
    if errno_ != 0 {
        out.extend_from_slice(b": ");
        out.extend_from_slice(&errno_str(errno_));
    }
    out.push(b'\n');
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&out);
    let _ = std::io::stderr().flush();
}

/// Everything chroot_run needs, parsed by the CLI layer.
pub struct ChrootArgs {
    /// argv[0] verbatim — diagnostic prefix
    pub prog: Vec<u8>,
    /// --userspec value (already ':'-stripped of a trailing colon)
    pub userspec: Option<Vec<u8>>,
    /// --groups value
    pub groups: Option<Vec<u8>>,
    /// --skip-chdir
    pub skip_chdir: bool,
    /// NEWROOT operand
    pub newroot: Vec<u8>,
    /// COMMAND argv (empty → interactive "$SHELL" -i / "/bin/sh" -i)
    pub command: Vec<Vec<u8>>,
}

/// The chroot.c main flow after option parsing. Never returns on a
/// successful execvp; otherwise returns the process exit status.
pub fn chroot_run(a: &ChrootArgs) -> i32 {
    // GNU calls setlocale(LC_ALL, "") in main before chroot(2); the
    // locale archive lives under /usr/lib, unreachable after chroot,
    // so nl_langinfo must be primed now (is_utf8_locale caches).
    let _ = is_utf8_locale();
    let prog = &a.prog;
    let mut uid: u32 = UID_NONE;
    let mut gid: u32 = GID_NONE;
    let mut out_gids: Option<Vec<u32>> = None;
    let mut n_gids: usize = 0;
    let mut username: Option<Vec<u8>> = None;
    let is_oldroot = is_root(&a.newroot);

    if !is_oldroot {
        // First lookup pass, outside the chroot: load NSS plugins.
        if let Some(us) = &a.userspec {
            if let Some(p) = parse_user_spec(us, UID_NONE, GID_NONE) {
                uid = p.uid;
                gid = p.gid;
            }
        }

        if uid != UID_NONE && (a.groups.is_none() || gid == GID_NONE) {
            if let Some(pwd) = getpwuid(uid) {
                if gid == GID_NONE {
                    gid = pwd.gid;
                }
                username = Some(pwd.name);
            }
        }

        if let Some(gs) = &a.groups {
            if !gs.is_empty() {
                let gl = parse_additional_groups(gs, false, prog);
                out_gids = gl.gids;
                if !gl.failed {
                    n_gids = gl.n;
                }
            }
        } else if gid != GID_NONE && username.is_some() {
            if let Ok(v) = xgetgroups(username.as_deref(), gid) {
                if !v.is_empty() {
                    n_gids = v.len();
                    out_gids = Some(v);
                }
            }
        }
    }

    // chroot(2)
    // SAFETY: newroot is a valid NUL-terminated path; chroot either
    // succeeds or fails with errno, it does not retain the pointer.
    let rc = unsafe {
        let p = c_str(&a.newroot);
        libc::chroot(p.as_ptr())
    };
    if rc != 0 {
        let mut m = b"cannot change root directory to ".to_vec();
        m.extend(quoteaf(&a.newroot));
        error_line(prog, errno(), &m);
        return EXIT_CANCELED;
    }
    if !a.skip_chdir {
        // chdir("/")
        // SAFETY: "/" is a valid static path.
        let rc = unsafe { libc::chdir(c"/".as_ptr()) };
        if rc != 0 {
            error_line(prog, errno(), b"cannot chdir to root directory");
            return EXIT_CANCELED;
        }
    }

    // argv for execvp: either the command or the interactive shell.
    let mut cargs: Vec<Vec<u8>> = Vec::new();
    if a.command.is_empty() {
        let shell = std::env::var_os("SHELL")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_else(|| b"/bin/sh".to_vec());
        cargs.push(shell);
        cargs.push(b"-i".to_vec());
    } else {
        cargs = a.command.clone();
    }

    // Second userspec parse — inside the chroot's NSS context.
    // parse_user_spec_warn returns "warning: '.' should be ':'" as a
    // non-fatal diagnostic (warn=true) or a hard error string.
    if let Some(us) = &a.userspec {
        let r = parse_user_spec_warn(us, UID_NONE, GID_NONE);
        let warn = matches!(r, SpecResult::Warn(_));
        match r {
            SpecResult::Ok(p) | SpecResult::Warn(p) => {
                uid = p.uid;
                gid = p.gid;
            }
            SpecResult::Err(e) => {
                error_line(prog, 0, e);
                return EXIT_CANCELED;
            }
        }
        if warn {
            error_line(prog, 0, b"warning: '.' should be ':'");
        }
    }

    if uid != UID_NONE && (a.groups.is_none() || gid == GID_NONE) {
        match getpwuid(uid) {
            Some(pwd) => {
                if gid == GID_NONE {
                    gid = pwd.gid;
                }
                username = Some(pwd.name);
            }
            None => {
                if gid == GID_NONE {
                    let mut m = format!("no group specified for unknown uid: {}", uid).into_bytes();
                    let _ = &mut m;
                    error_line(prog, errno(), &m);
                    return EXIT_CANCELED;
                }
            }
        }
    }

    let mut gids = out_gids.clone();
    if let Some(gs) = &a.groups {
        if !gs.is_empty() {
            let show = n_gids == 0;
            let gl = parse_additional_groups(gs, show, prog);
            if gl.failed {
                if n_gids == 0 {
                    return EXIT_CANCELED;
                }
                // else: pre-chroot lookup result stands
            } else {
                gids = gl.gids;
            }
        }
    } else if gid != GID_NONE && username.is_some() {
        match xgetgroups(username.as_deref(), gid) {
            Ok(v) if !v.is_empty() => {
                gids = Some(v);
            }
            _ => {
                if n_gids == 0 {
                    error_line(prog, errno(), b"failed to get supplemental groups");
                    return EXIT_CANCELED;
                }
            }
        }
    }

    if uid != UID_NONE || a.groups.is_some() {
        // setgroups(2)
        // SAFETY: gids is either NULL or a valid slice of n_gids.
        let rc = unsafe {
            match &gids {
                Some(v) => libc::setgroups(v.len(), v.as_ptr()),
                None => libc::setgroups(0, std::ptr::null()),
            }
        };
        if rc != 0 {
            error_line(prog, errno(), b"failed to set supplemental groups");
            return EXIT_CANCELED;
        }
    }

    if gid != GID_NONE {
        // SAFETY: setgid with a gid_t value.
        let rc = unsafe { libc::setgid(gid) };
        if rc != 0 {
            error_line(prog, errno(), b"failed to set group-ID");
            return EXIT_CANCELED;
        }
    }

    if uid != UID_NONE {
        // SAFETY: setuid with a uid_t value.
        let rc = unsafe { libc::setuid(uid) };
        if rc != 0 {
            error_line(prog, errno(), b"failed to set user-ID");
            return EXIT_CANCELED;
        }
    }

    // execvp(3) — never returns on success.
    let c_strings: Vec<std::ffi::CString> = cargs.iter().map(|a| c_str(a)).collect();
    let mut argv_ptrs: Vec<*const libc::c_char> = c_strings.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    // SAFETY: argv_ptrs is a valid NULL-terminated argv array and
    // c_strings outlives the call (execvp only returns on failure).
    unsafe { libc::execvp(argv_ptrs[0], argv_ptrs.as_ptr()) };
    let e = errno();
    let mut m = b"failed to run command ".to_vec();
    m.extend(quote_locale(&cargs[0]));
    error_line(prog, e, &m);
    if e == libc::ENOENT {
        EXIT_ENOENT
    } else {
        EXIT_CANNOT_INVOKE
    }
}
