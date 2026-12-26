# Contributing to MIMIC

Thanks for looking. This file exists because two of the project's conventions
are not obvious from the code: the module boundary, and the `// ponytail:`
marker.

## The module boundary, and why a test guards it

MIMIC lets attackers in on purpose. That is only acceptable because the shell
they get starts no process, opens no real path and dials no socket.

So `src/shell/`, `src/vfs/` and `src/commands/` may never import `std::process`,
real `std::fs`, or anything that opens a socket. The compiler cannot enforce
this, because any module can import `std::fs`. Instead,
[`tests/escape_vectors.rs`](tests/escape_vectors.rs) scans the source of those
directories for the forbidden APIs and fails `cargo test`, and with it CI, if one
appears. The reasons for a test rather than a review rule:

- **A review-time rule is a rule someone eventually merges past.** Reviewers get
  tired; a `std::fs::read` inside an otherwise reasonable 400-line diff is easy
  to miss. A failing test is not.
- **The invariant is architectural, not local.** No single call site looks
  dangerous. The property that matters — *nothing in the emulation layers can
  reach the host* — is only visible across all files of a layer, which a test
  reads every time and a reviewer does not.

The test matches literal substrings, which is why it also bans brace-grouped
`std::{…}` imports outright: `use std::{fs, process};` contains neither
`std::fs` nor `std::process` and would otherwise slip past every other entry. It
does not follow calls into other modules or dependencies, so a new import in the
emulation layers still needs a look in review.

**If a change genuinely needs real-OS access outside `src/network/`, stop and
open an issue rather than adding it.** That is an architecture decision, not a
code change. Real I/O belongs in `src/network/` (listener, host keys, quarantine
store), `src/logging/` (log files) and `src/config.rs` (reading the config file).

## The `// ponytail:` marker

MIMIC emulates about a hundred commands. Emulating all of any of them is not the
goal; emulating enough of them that an attacker keeps going is. That takes
shortcuts, and an undocumented shortcut looks like a bug. The main gaps are
listed in [docs/emulation.md](docs/emulation.md#where-the-emulation-deliberately-stops).

In the code, a `// ponytail:` comment marks a shortcut that is **known, bounded,
and deliberate**. It states two things:

```rust
// ponytail: <what the ceiling actually is>, upgrade when <the trigger>
```

For example, in `src/commands/system/interpreter.rs`:

```rust
// ponytail: every listed binary counts as an applet, use Debian's applet list
// once a client is seen checking for one of the others.
```

Two rules keep the convention honest:

1. **The stated ceiling must match what the code actually does.** A marker that
   understates its own limitation is worse than no marker, because it stops the
   next reader from looking.
2. **It never replaces a security bound.** A marker may describe how a bounded
   structure behaves when it is full, but the bound itself is not a shortcut.
   Bounds are listed in
   [SECURITY.md](SECURITY.md#every-attacker-driven-bound-in-one-place) and are
   built in full. If you find yourself writing `// ponytail:` because attacker
   input is *not* bounded, you are marking a bug.

## Before you open a PR

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
```

All three are gates in CI. `cargo test` includes `escape_vectors`, so run it on
any change under `src/shell/`, `src/vfs/` or `src/commands/`.

Also:

- **Update the docs in the same PR as the code**, not after — the matching page
  under [docs/](docs/) for behaviour, config, commands or setup (`README.md`
  only if the pitch, quick start or doc index changes); `SECURITY.md` for an
  invariant, mitigation or bound; `deploy/mimic.toml` for any config key, since
  it is the reference example.
- **Add a `CHANGELOG.md` entry under `## [Unreleased]`** in the same PR. Use
  only the Keep a Changelog categories (`Added`, `Changed`, `Fixed`, `Security`,
  `Removed`, `Deprecated`). Security-relevant fixes go under `Security` even
  when they would also fit `Fixed` — that is what makes the changelog useful to
  someone auditing which version fixed what.
- **Write commit messages that say *why*.** What changed is in the diff.

## Reporting a security issue

Please do not open a public issue. See
[SECURITY.md](SECURITY.md#reporting-a-vulnerability) for the disclosure process.
