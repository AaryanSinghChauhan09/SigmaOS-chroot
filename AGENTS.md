# AGENTS.md — SigmaOS-chroot

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Rules

- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- No hardcoded secrets — env vars or secret manager only.
- Single `main` branch; tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.
- `unsafe` is confined to FFI blocks in `src/lib.rs` (chroot/chdir/
  setgroups/setgid/setuid/execvp, NSS getpwnam/getpwuid/getgrnam/
  getgrouplist/getgroups, strerror/setlocale/nl_langinfo); `src/main.rs`
  stays `#![forbid(unsafe_code)]`.

## Component notes

- chroot(1)-compatible command runner (GNU coreutils 9.4): faithful port
  of chroot.c + lib/userspec.c + lib/mgetgroups.c + gnulib
  canonicalize_filename_mode.
- getopt_long "+" — no short options, stop at first non-option always;
  long-only --groups/--userspec/--skip-chdir/--help/--version with
  unique-prefix matching and glibc equivalence rules.
- --userspec trailing ':' stripped at parse time ('user:' == 'user').
- is_root(NEWROOT): canonicalize_file_name == "/" (handles "//", "///",
  symlink-to-/) — gates --skip-chdir permission and the pre-chroot NSS
  priming pass.
- Two-pass NSS: pre-chroot parse_user_spec (errors ignored) +
  getpwuid/getgrnam/xgetgroups prime NSS plugins; post-chroot re-parse
  with parse_user_spec_warn diagnostics ("warning: '.' should be ':'"
  is non-fatal, hard errors exit 125).
- parse_additional_groups: strtok ','-collapse, xstrtoumax base-10
  whole-string <= MAXGID with getgrnam override (name wins over number),
  '+'-prefix skips name lookup, "invalid group"/"invalid group list"
  diagnostics, *pn_gids only assigned on success.
- Ordering: chroot(2) -> chdir("/") unless --skip-chdir -> userspec
  re-parse -> getpwuid ("no group specified for unknown uid") ->
  in-chroot groups/xgetgroups -> setgroups -> setgid -> setuid ->
  execvp; "$SHELL" -i (default /bin/sh -i) when no COMMAND.
- Exit statuses: 125 chroot-internal failure, 126 command found but not
  invocable, 127 command not found (ENOENT), else command's status.
- Locale: is_utf8_locale() is primed BEFORE chroot(2) because the locale
  archive under /usr/lib becomes unreachable afterwards (GNU calls
  setlocale in main for the same reason).
- Differential contract: stdout/stderr/exit byte-identical to GNU
  chroot 9.4, verified incl. real chroot under `unshare -Urm` and a
  custom-root /etc/passwd divergence case.

## Repository Skill

- Read `.agents/skills/sigmaos-chroot-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
