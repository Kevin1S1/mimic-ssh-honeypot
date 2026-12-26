# Architecture

MIMIC is split into five layers. The first two handle the network and may do real
I/O. The three emulation layers below them work on in-memory state only.

```
┌──────────────────────────────────────────┐
│  1. Network Layer (TCP/SSH)              │  tokio TCP listener, accept-time
│     src/network/                         │  rate limiting, russh handshake
├──────────────────────────────────────────┤
│  2. SSH Protocol Engine                  │  KEX, auth capture, PTY / exec /
│     src/network/ssh/                     │  SCP / SFTP channel routing
├──────────────────────────────────────────┤
│  3. Shell Emulator (State Machine)       │  Line editing, pipes, env vars,
│     src/shell/                           │  $PS1, $?, $$, quoting, exit
├──────────────────────────────────────────┤
│  4. Virtual Filesystem (VFS)             │  In-memory inode tree, path
│     src/vfs/                             │  resolution, symlinks, /proc
├──────────────────────────────────────────┤
│  5. Command Registry                     │  ~100 emulated commands — each is
│     src/commands/                        │  a Rust function without real I/O
└──────────────────────────────────────────┘
         ║                      ║
    ┌────╨────┐            ┌────╨────┐
    │ Logging │            │ Config  │
    │  (JSON) │            │ (TOML)  │
    └─────────┘            └─────────┘
```

## Security invariant

The emulation layers (3–5) have **no process, file or network access**. The only
thing they take from the host is the system clock. The virtual filesystem is a
separate data structure in memory with no link to the real one.

Two mechanisms protect this, and they cover different things:

- **The compiler** rejects `unsafe` code in this crate, because `main.rs` and
  `lib.rs` set `#![forbid(unsafe_code)]`. It does not enforce the layer boundary,
  since any Rust module can import `std::fs`.
- **`tests/escape_vectors.rs`** guards the boundary. It scans the source of
  `src/shell/`, `src/vfs/` and `src/commands/` for process, file and socket APIs
  and fails `cargo test`, and with it CI, if one appears.

Real I/O happens in three places:

| Where | What |
|---|---|
| `src/network/` | Listener and connections, host keys, quarantined uploads |
| `src/logging/` | Log lines on stdout, optional log files and their retention |
| `src/config.rs` | Reads the config file at startup |

The full threat model and attack-surface matrix live in [SECURITY.md](../SECURITY.md).

## Connection limiting

Limits are enforced at TCP **accept time**, before the SSH handshake, so a
connection over the limit never allocates crypto state. Two caps are configurable: a
global concurrent session cap (`max_sessions`) and a per-source-IP cap
(`per_ip_connections`). The shipped 32-session limit is simultaneous, not a daily
traffic quota, and is paired with the deployment's 1 GiB memory ceiling; raise
both together if a larger host needs more concurrency. Rejected connections are
logged as `connection_rejected` events.

## Host key persistence

An Ed25519, an RSA and an ECDSA host key are generated on first run and written to
`host_key_dir`. Subsequent starts load the same keys, so the server fingerprint
never changes — a rotating fingerprint is a classic honeypot tell.

## Project structure

```
mimic-ssh-honeypot/
├── src/
│   ├── main.rs              Entry point: config, logging, runtime
│   ├── lib.rs               Crate root
│   ├── config.rs            TOML config parsing + validation
│   ├── clock.rs             Emulated boot time, the source of every timestamp
│   ├── persona.rs           Hardware, addresses and uptime of the emulated box
│   ├── network/
│   │   ├── ssh/             SSH engine (russh): listener, login, channels,
│   │   │                    terminal input, output limits, quarantine store
│   │   ├── limiter.rs       Connection registry (global + per-IP caps)
│   │   ├── scp.rs           SCP upload protocol
│   │   ├── sftp.rs          SFTP subsystem (v3) on top of the VFS
│   │   └── hostkey.rs       Persistent Ed25519, RSA + ECDSA host keys
│   ├── shell/               Parser, expansion, globs, redirects, arithmetic,
│   │                        line editor, tab completion, execution
│   ├── vfs/                 In-memory filesystem tree
│   │   └── snapshot/        Debian 12 files, binary names and /proc content
│   ├── commands/
│   │   ├── mod.rs           Command dispatch and output cap
│   │   ├── fs/              ls, find, grep, cp, chmod, tar, stat, …
│   │   ├── text/            sed, awk, cut, tr, sort, base64, checksums, vi
│   │   ├── system/          uname, ps, top, df, sudo, sh, busybox, …
│   │   ├── net/             wget, curl, ping, ss, ip, nc, python3, perl
│   │   ├── admin.rs         passwd, useradd, systemctl, getent, sleep, …
│   │   └── pkg.rs           apt, apt-get, dpkg
│   └── logging/
│       ├── mod.rs           JSON output, log files, retention
│       ├── capped.rs        Size limit for log files
│       └── event/           One typed function per event
├── tests/
│   ├── escape_vectors.rs    Scans the emulation layers for real I/O APIs
│   └── output_truncation.rs Checks the per-command output cap
├── docs/
│   ├── architecture.md      Layer model, invariants, project structure
│   ├── configuration.md     Config reference and auth modes
│   ├── deployment.md        Docker, systemd, and daily reset setup
│   ├── emulation.md         Filesystem snapshot, commands, boundaries
│   ├── logging.md           Event catalogue and SIEM integration
│   └── assets/              Demo video
├── deploy/
│   ├── mimic.toml           Reference configuration
│   ├── mimic.service        Systemd unit (honeypot service)
│   ├── mimic-reset.service  Systemd unit (daily reset one-shot)
│   ├── mimic-reset.timer    Systemd timer (fires the daily reset)
│   └── daily-reset.sh       Reset script (wipe + restart with random jitter)
├── Dockerfile               Multi-stage: rust:1.89 → distroless/cc-debian12:nonroot
└── docker-compose.yml       Compose stack: honeypot + daily reset
```
