# Security Policy and Architecture

MIMIC is a medium-interaction SSH honeypot: attackers get a shell that answers, but every answer is emulated in memory and no real shell or second system is behind it. Because it is meant to be attacked, its internal security model is its most critical feature.

This document explains how MIMIC protects the host system, which limits it enforces, and how to report a vulnerability.

## Security Architecture

MIMIC is built on a philosophy of **Strict Architectural Isolation**. The shell and the filesystem are rebuilt in memory in a memory-safe language, so an attacker is not in a "jail" around a real system but in a simulated terminal. What remains as attack surface is the code that parses attacker input: MIMIC itself, `russh`, and their dependencies.

### 1. Zero `unsafe` Code (Compiler Enforced)
MIMIC's own code is written in Rust. At the root of the project (`main.rs` and `lib.rs`), we use `#![forbid(unsafe_code)]`. The compiler therefore rejects any `unsafe` block in this crate, which rules out raw pointer dereferences and unchecked memory access in MIMIC's own code. Dependencies are not covered: some of them, such as the cryptography libraries, contain `unsafe` or C code.

### 2. No Real Command Execution
When an attacker connects and types a command, they are not interacting with a real UNIX shell. The entire emulation layer (including `src/commands/`) never imports or uses `std::process::Command`, and neither does the rest of the crate. No code path leads from attacker input to a real process, so running a command on the host would take a memory-safety bug, which in practice means one in a dependency. `tests/escape_vectors.rs` checks the emulation layers for this on every test run.

### 3. The Virtual Filesystem (VFS) is a Pure-Memory Sandbox
All emulated commands (`ls`, `cat`, `rm`, `touch`, etc.) operate purely on the `Vfs` struct (`src/vfs/mod.rs`), which is a collection of `BTreeMap` and `Vec` objects in RAM.
- An attacker running `rm -rf /` will only delete the fake structs in their session's memory.
- There are no symlink traversal vulnerabilities to the real host because the real host's filesystem is completely decoupled from the VFS.
- The node arena is kept **acyclic**: `Vfs::rename` refuses to move a directory into itself or into its own subtree (`mv a a/b`), exactly as real `mv` does. A cycle would make every tree walk — path rendering, `find`, `grep -r`, `chmod -R` — run forever, which is a whole-process failure rather than a per-session one. `path_of` is additionally bounded by the arena size as defence-in-depth.

### 4. Fake Networking (`wget`, `curl`, `ping`, `nc`) and Fake Interpreters (`python3`, `perl`)
When an attacker attempts to download a malicious payload via `wget` or `curl`, the honeypot fakes the download progress, generates a fake IP resolution, and drops a placeholder of the reported size — bounded by the VFS content cap — into the in-memory VFS. It never actually opens a network socket to fetch the file, preventing the honeypot from being used in DDoS amplification attacks or as an open proxy.

`nc` follows the same rule: no socket is opened, and every connect reports `Connection refused`. The remote endpoint is recorded as a `download` event, so the intelligence is kept without the traffic.

`python3` and `perl` are emulated **at the invocation only — no interpreter exists and no attacker code is ever run**, which is the same guarantee T1 makes for every other command. The `-c`/`-e` payload is already captured verbatim in the `command` event, which is where the value is; what the emulation adds is a plausible outcome rather than `command not found`. A one-liner that opens a socket is answered with the traceback a failed connect produces — its endpoint captured the same way `nc`'s is — and anything else exits quietly. Nothing in the payload string is parsed as code: it is scanned only for a quoted host and a nearby integer, and is otherwise treated as opaque text.

### 5. Safe SCP and SFTP Quarantining
Attacker input reaches the real disk in two places: SCP and SFTP uploads, described here, and the optional log files, described in section 6. Uploads are handled as follows:
- Control bytes (including NUL) are stripped **first**, to prevent log/VFS injection and to stop them reconstituting a separator or `..` after the replacements below. Stripping them last was a real ordering bug: `".\0."` holds no literal `..`, so it survived the collapse untouched and the filter then produced exactly `..`.
- Path separators (`/`, `\`) and `..` are then replaced with `_` in that order — separators first, so the dotless replacement can never let `..` re-form after the collapse.
- Files are deduplicated and saved by their SHA-256 hash, so the attacker-supplied name never influences the stored path on disk.
- The upload size is strictly capped to prevent disk exhaustion.
- A per-session cap on cumulative real-disk quarantine writes (`max_upload_bytes` × 32) bounds disk growth from a flood of many distinct small files within one session — content-addressed dedup alone only bounds *repeated* payloads. Files past the cap still land safely in the in-memory VFS (which has its own independent bounds); only the real-disk copy is skipped.
- A global cap on total real-disk quarantine usage (`quarantine_max_total_bytes`, default `max_upload_bytes * 64`) prevents multi-session or parallel upload floods from filling the host disk.
Even if thousands of malware samples are uploaded, they are safely written as inert blobs into the `quarantine` folder and cannot overwrite system files.

### 6. Denial of Service (DoS) Resilience
MIMIC limits what one line, session or source can use:
- **Connection limits** shed TCP floods before SSH crypto is even negotiated.
- **VFS limits** cap each filesystem tree to 2,000 nodes and 8 MiB of total file content and names, preventing RAM exhaustion from recursive `mkdir` loops or `cp`-amplifying an SCP upload (the quarantine store keeps the configured upload capture, so no forensic data is lost). Output redirection (`cmd > file`) writes through the same cap, and a refused write is reported to the client as `No space left on device` rather than being silently dropped.
- **Environment limits** cap the number of variables (256) and the length of each name (256 bytes) and value (4096 bytes).
- **Per-command output cap** (`MAX_COMMAND_OUTPUT_BYTES = 1 MiB`) truncates any single command's output at the dispatch layer, preventing memory amplification from `cat`/`find`/`grep` on large VFS content. The cap is shared between the command's stdout and stderr, so splitting what it writes across the two streams cannot buy a second helping. The same ceiling applies to a whole command line, so chaining (`cat big; cat big; …`) cannot multiply it by the number of segments the 4096-byte input limit allows; to the command-substitution output and variable values one line may splice into itself (`echo $(cat big)$(cat big)…`), here-document bodies included, which glob expansion draws on as well, since symlinks let a short pattern match exponentially often, and so does `~`, whose value the client sets through `HOME`; and to the stderr those substitutions accumulate on the way, which is held for the outer line rather than spliced into the value.
- **Time per line.** The caps above count dispatches and output, not work: hashing one file a thousand times is a single dispatch that prints little. A submitted line is therefore cut off after 2 s (`Shell::MAX_LINE_TIME`), checked at every dispatch, redirect, expansion, variable assignment, file read, directory walk and symlink followed. Parsing happens between those checks, so its cost is bounded up front: a line longer than 256 KiB, or one whose unclosed substitutions would take more than 16 MiB of scanning, is refused as if the system were out of processes. This matters for lines inside a script, which the 4096-byte input limit does not cover. Commands also run off the async worker, so the accept loop and other sessions keep going meanwhile.
- **Time for line editing.** The Tab completions and history searches (Ctrl-R) in one packet share 500 ms (`MAX_EDITING_TIME`) and run off the async worker, like commands. One that runs out of time looks the same as one without a match, so neither a partial listing nor a wrong match reaches the client.
- **Time for SFTP and SCP.** The SFTP requests or SCP files in one packet share 2 s (`MAX_TRANSFER_PACKET_TIME`), which includes hashing and storing finished uploads. They run off the async worker, except for packets that only continue a transfer: SFTP reads and writes that together fill or move at most 1 MiB, counting at least 32 KiB for each, and up to 64 KiB of data within an SCP file. Only when a client disconnects are its unfinished uploads stored on it; they are limited by the buffer sizes below. The time is checked between requests or files, so one that has started is finished. If more are left when the time is up, the channel is closed and unfinished uploads are quarantined. The same happens when the SFTP replies to one packet pass 8 MiB. Each upload is stored before the next request or file is handled, so finished uploads do not pile up in memory.
- **Event budget per line.** Commands run by a script, downloads and password changes are held in memory until the line ends and then logged. Each text is cut at 4096 bytes and one line may add at most 1 MiB; what does not fit is counted in a `captures_dropped` event.
- **Log size.** `logging.max_total_bytes` stops file logging at a total size. Retention alone bounds only the age of the files.
- **Command-substitution nesting cap.** `$(…)` and `$((…))` recurse during expansion, before any command is dispatched, so the shell checks the command-nesting cap (`MAX_NESTED_COMMANDS = 16`) itself rather than relying on `dispatch` to notice. A deeply nested line (`$($($(…)))`) would otherwise overflow the stack and abort the whole daemon rather than one session.
- **One active channel per connection** prevents SSH channel floods from bypassing the connection limiter and keeps connection-scoped shell/SCP state isolated. A new channel may open after the active one closes.
- **Idle timeout** — a connection without traffic is closed after `idle_timeout_secs` (default 300).
- **Absolute session lifetime cap** (`max_session_secs`) wraps every session, so a client cannot hold resources indefinitely with periodic keep-alive traffic. The clock starts when the connection is accepted. Once the time is up, lines, SFTP requests and SCP files that have arrived but are still waiting no longer run, and the client is told to disconnect. A session that has not ended 5 s later is dropped together with its connection slot, even if the client does not cooperate. Work already in progress is finished first; for a line that is at most 2 s.
- **Login grace time** — a connection that has not logged in within 120 s is disconnected (Debian sshd's `LoginGraceTime`), so clients that never authenticate cannot camp on the connection slots for the full session lifetime and blind the sensor.
- **Line-editor bounds** cap the interactive input line (4096 bytes) and per-session command history (1000 entries), so the readline emulation cannot be driven into unbounded memory growth. One-shot `exec` commands are capped at the same 4096 bytes, so an oversized exec request cannot bloat the logs or parser.
- **Per-session crash isolation**: each connection runs in its own task; a panic in one session cannot take down the listener. This depends on unwinding, so the release profile deliberately does **not** set `panic = "abort"` — under abort there would be nothing for `tokio::spawn` to contain and any panic would kill every session at once. Note that a stack overflow aborts regardless of panic strategy, which is why recursion depth and the acyclic-arena invariant are enforced separately.
- **Bounded log file retention** — optional file logging (`logging.dir`) writes daily-rotated files whose size depends on what attackers send. With `logging.retention_days` unset, files are kept forever, so set it whenever `logging.dir` is set. The shipped `deploy/mimic.toml` uses 30 days and a 2 GiB total. The cap is enforced by age: rotated files are deleted once their mtime is older than the configured window, swept at startup and hourly while running, so downtime cannot leave files behind the way a file-count cap does. Only `mimic.<date>.jsonl` files in that directory are eligible for deletion.
- **Owner-only log directory** — captured credentials are written to the log files in cleartext by design, so `logging.dir` is set to `0700` on Unix at startup. `tracing-appender` creates each rotated file itself and offers no hook for its mode (0644 under a normal umask), but a 0644 file inside a 0700 directory is unreachable for other local users. This matters on bare-metal/systemd deployments that share the host with other accounts; in the Docker deployment the directory already lives on a dedicated volume owned by uid 65534.

### 7. Daily Reset (Ephemeral State Hygiene)
A deployment-level daily reset restarts the honeypot and wipes the quarantine about once a day. It has these effects:
- **Limits quarantine disk growth** — captured SCP uploads are purged daily, bounding the on-disk footprint without operator intervention.
- **Clears shared in-memory state** — the logins that `accept_after` has granted are forgotten. Virtual files, shell history and environment need no reset: they belong to one connection and end with it.
- **Randomised timing** — each reset is delayed by a random time within a configurable window (default: 0–3 hours), so it is not predictable from `uptime` output or connection-drop patterns. Fixed-schedule restarts are a honeypot fingerprinting vector. Note that the emulated uptime is anchored to process start, so it advances while MIMIC runs and returns to its starting value on restart — the randomised window is what keeps the moment of that reset unpredictable.
- **Host keys are preserved** — Ed25519, RSA and ECDSA keys survive the reset so the SSH fingerprint stays stable (a rotating fingerprint is a classic honeypot tell).

In Docker deployments, this is handled by a lightweight sidecar container. For systemd, a timer + one-shot service unit pair is provided. See [Daily reset](docs/deployment.md#daily-reset) for configuration.

**Privilege note — read this before using the Docker sidecar.** To restart the honeypot container, `mimic-reset` is given the host's Docker socket (`/var/run/docker.sock`). The `:ro` mount flag makes the *socket file* read-only; it does **not** restrict Docker API calls, so any process in that container has root-equivalent control of the host daemon. This is a deliberate tradeoff, bounded by three things: the sidecar is `network_mode: none`, it never processes attacker input (it only sleeps, deletes files under `/data/quarantine`, and issues one `docker restart`), and it is a separate container from the attacker-facing one. Operators who are not comfortable with that should use the **systemd timer path** (`deploy/mimic-reset.timer` + `deploy/mimic-reset.service`), which needs no Docker socket, or drop the sidecar and drive the reset from the host's own cron/systemd. Unlike the "operator misconfiguration" case below, this one ships as a default, so it is called out here rather than left to the deployer.

---

## Threat Model

### Assets to protect
1. **The host / container** — must never execute attacker code or suffer real filesystem, network, or process compromise.
2. **Availability** — the listener must keep serving despite floods, malformed input, or a single misbehaving session.
3. **Captured intelligence** — credentials, commands, downloads, and quarantined uploads must be recorded faithfully and stored inertly.
4. **Deception** — the honeypot's nature should not be trivially detectable, or its intelligence value collapses.

### Trust boundary
Everything an attacker sends crosses a single trust boundary into the **network layer** (`src/network/`). It performs real I/O for three purposes: serving the listener, persisting host keys, and writing quarantined uploads. Two other modules use the real filesystem: `src/config.rs` reads the config file at startup, and `src/logging/` writes, measures and prunes log files. The **emulation layers** (`src/shell/`, `src/vfs/`, `src/commands/`) are downstream of the boundary and have **no process, file or network access**; the only thing they take from the host is the system clock.

The compiler does not enforce this boundary, since any Rust module can import `std::fs`. `tests/escape_vectors.rs` guards it: it scans the source of those modules and fails if `std::process`, `std::fs`, `tokio::net`, `TcpStream` or a similar API appears. It is a text scan of these three directories. It does not follow calls into other modules or dependencies, so a new import there still needs review.

```
   attacker  ──TCP/SSH──▶  Network layer (real I/O, the only entry point)
                                  │  in-memory state only, no OS access
                                  ▼
                     Shell ▶ VFS ▶ Commands   ← tests/escape_vectors.rs guards this
```

### Adversary model
- **Capabilities:** can open arbitrary TCP connections; speak SSH; attempt unlimited credentials; type arbitrary bytes (including malformed UTF-8, ANSI escapes, oversized lines, control floods); run any command string; upload arbitrary files via SCP or SFTP.
- **Assumed goals:** RCE on the host, escaping the emulation, reading the real filesystem, using the host as a pivot/proxy/DDoS amplifier, exhausting host resources, or fingerprinting the honeypot.
- **Out of scope:** attacks on the host kernel/hypervisor, supply-chain compromise of the build toolchain, and a privileged operator misconfiguring the deployment (see the README Disclaimer).

### Attack surface → mitigation

| # | Attack | Vector | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Remote code execution | Any typed command / exec request, including `python3 -c` / `perl -e` / `sh` payloads | No `std::process` in the emulation layers, checked by the `escape_vectors` test. The interpreters emulate the *invocation* only — no payload is ever evaluated | None by design in MIMIC's own code; dependency bugs, see T3 |
| T2 | Real filesystem read/write | `cat`, `rm`, `cp`, path traversal | All ops act on the in-memory `Vfs`; real FS decoupled | None by design |
| T3 | Memory-safety exploit | Malformed packets, parser edge cases | `#![forbid(unsafe_code)]` in this crate; Rust ownership; unit tests covering malformed UTF-8, control-byte floods, oversized lines and truncated packets in the line editor and the SFTP/SCP decoders | Unknown bug in a dependency |
| T4 | Pivot / DDoS amplification | `wget`/`curl`/`ping`/`nc`, or a `python3`/`perl` socket one-liner, aimed at an attacker host | Network commands are faked; no real socket opened. Endpoints are logged, never contacted | None by design |
| T5 | Disk exhaustion | SCP / SFTP upload flood | Size-capped, SHA-256 content-addressed (dedup), filename sanitised (separators → `_`, then `..` → `_`, control bytes dropped), written `0600` non-exec, per-session quarantine disk-write cap (`max_upload_bytes` × 32), global quarantine disk-usage cap (`quarantine_max_total_bytes`) | Bounded per session and globally; purged by daily reset |
| T6 | RAM exhaustion | Recursive `mkdir`, `cp`-amplified uploads, huge env, long lines, history, large command output, SSH channel flood | Shipped defaults cap connections at 32 globally/4 per IP under a 1 GiB process ceiling; each connection permits one active channel; VFS ≤ 2k nodes and ≤ 8 MiB content bytes; uploads ≤ 8 MiB; bounded env, command line (4096, interactive, exec and the `:` line of `vi`) and history (1000); per-command output capped at 1 MiB (`MAX_COMMAND_OUTPUT_BYTES`) in dispatch | Bounded per session and by deployment memory controls |
| T7 | Connection flood | TCP/SSH flood | Per-IP + global caps enforced at accept time, before crypto | Bounded by OS accept rate |
| T8 | Hung / zombie sessions | Slowloris, idle hold, unauthenticated slot camping | Idle timeout + 120 s login grace time + absolute `max_session_secs` cap | Bounded |
| T9 | Daemon crash via one session | Panic-inducing input | Each session isolated in its own task; release builds unwind (no `panic = "abort"`) so a panicking session is contained and the listener survives | Bounded to one session; a stack overflow still aborts the process, so unbounded recursion is prevented separately (acyclic arena, depth caps) |
| T10 | Honeypot fingerprinting | Banner/KEX/timing/`/proc`/missing-feature probes | Debian 12 OpenSSH-shaped handshake, persistent host key, readline emulation, dynamic `/proc/uptime` and `/proc/loadavg` generation, response jitter, recon-command coverage, randomised daily restart (not at fixed time), explicit `SSH_MSG_CHANNEL_SUCCESS`/`FAILURE` replies to `pty-req`/`env`/`window-change`/subsystem/agent requests (matching real sshd instead of leaving them unanswered) | Ongoing — anti-detection is an evolving discipline; TCP/IP-stack fingerprinting (TTL, window sizes) is host-kernel territory, addressed by host `sysctl`/firewall tuning, not the application |
| T11 | Credential/payload leakage | Captured data at rest | Quarantine files inert (`0600`, no exec bit); log directory (`logging.dir`) restricted to `0700` since captured passwords are stored cleartext; quarantine purged daily. **The `0600`/`0700` modes apply on Unix deployment targets only** — Windows is a development platform and the `#[cfg(not(unix))]` fallbacks write with default permissions | Operator data-handling duty |
| T12 | Accumulated state / forensic contamination | Previous attacker's files, history, or VFS artifacts visible to next attacker | Files, history and environment belong to one connection and end with it. The daily restart clears the logins `accept_after` remembers, and the quarantine is wiped on disk at a random time | Which logins were accepted is shared between sources until the next restart |
| T13 | Whole-process hang or abort from an emulated command | Cyclic VFS move (`mv a a/b`), pathological `find -name` glob, deep directory chain walked by `find`/`du`/`tar` | `Vfs::rename` keeps the arena acyclic and `path_of` is arena-bounded; `glob_match` is an iterative single-backtrack matcher instead of exponential recursion; tree depth capped at 128 levels in `Vfs::insert` and `Vfs::rename`, so recursive walkers cannot overflow the stack | Bounded — no unbounded walk or match remains on an attacker-reachable path |

### Security invariants (must always hold)
1. **No `unsafe`** anywhere in this crate (`#![forbid(unsafe_code)]`).
2. **No real process execution** reachable from attacker input.
3. **No real filesystem or network access** in `src/shell`, `src/vfs`, `src/commands` (checked by `tests/escape_vectors.rs`).
4. **Every attacker-controlled allocation in MIMIC's own code has an explicit bound** (connections, sessions, VFS nodes and content bytes, env, command length, history, upload size, per-command output). Memory that dependencies such as `russh` allocate is covered by the memory limit of the deployment, 1 GiB in both `docker-compose.yml` and `deploy/mimic.service`.
5. **Real disk writes are confined** to host keys, the content-addressed, non-executable quarantine store, and the log files in `logging.dir` if it is set.
6. **One session cannot affect another** or the listener (task isolation + RAII connection slots + unwinding release builds). The only state sessions share on purpose is which logins `accept_after` has granted and how much of the global quarantine cap is used; files, history and environment never carry over.
7. **The VFS arena stays acyclic and every walk over it terminates** — no emulated command may construct state that makes path rendering or a recursive walk run forever.
8. **Ephemeral state does not persist across daily resets** — VFS modifications and session artifacts end with their connection, and quarantine data and remembered logins are wiped by the reset. Only host keys, which keep the fingerprint stable, and log files survive it.

### Every attacker-driven bound, in one place

These are the bounds behind invariant 4. They are enforced in many different
files, so this table is the place to check them. Paths are relative to `src/`:

| Bound | Value | Enforced in | Protects against |
|---|---|---|---|
| Global connections | 32 (`max_sessions`) | `network/limiter.rs` | Connection flood |
| Per-IP connections | 4 (`per_ip_connections`) | `network/limiter.rs` | Single-source flood |
| Active channels per connection | 1 | `network/ssh/mod.rs` | Channel flood past the limiter |
| Packet size and initial window a client asks for | at least 256 bytes, or the channel is refused | `network/ssh/mod.rs` | Output split into tiny packets that cost far more than their content |
| Auth attempts per connection | 6 | `config.rs`, `network/ssh/server.rs` | Password spraying on one socket |
| Idle time | 300 s (`idle_timeout_secs`) | `network/ssh/server.rs` | Dead connections holding slots |
| Session lifetime | 1800 s (`max_session_secs`), then up to 5 s to disconnect | `network/ssh/server.rs` watchdog, `network/ssh/mod.rs`, `network/ssh/input.rs` | Indefinite resource hold |
| Logins remembered for `accept_after` | 4,096 entries per table, hashed | `network/ssh/logins.rs` | Memory growth from many sources or credentials |
| Login grace time | 120 s | `network/ssh/server.rs` watchdog | Unauthenticated slot exhaustion |
| Command line (interactive, exec and the `:` line of `vi`) | 4096 bytes | `network/ssh/mod.rs`, `network/ssh/input.rs`, `network/ssh/screen.rs`, `shell/line.rs` | Parser/log bloat |
| Commands one line may dispatch | 100,000 | `commands/mod.rs` | Scripts that call themselves several times per line |
| Time one line may run | 2 s | `shell/mod.rs`, `vfs/mod.rs` | CPU burn that dispatch and output caps do not see |
| Time for the Tab completions and history searches in one packet | 500 ms | `network/ssh/mod.rs`, `shell/complete.rs`, `shell/line.rs` | CPU burn from keys that are not part of a submitted line |
| Time for the SFTP requests or SCP files in one packet | 2 s, then channel close | `network/ssh/mod.rs`, `network/ssh/input.rs`, `network/sftp.rs` | Many expensive requests or tiny files in one packet |
| Line of a script | 256 KiB, 16 MiB of scanning for unclosed `$(` | `shell/exec.rs` | Parser CPU burn between two time checks |
| File name a pattern is matched against | 255 bytes (`NAME_MAX`) | `shell/glob.rs` | Quadratic backtracking |
| Pause one line may ask for (`sleep`) | 30 s | `shell/mod.rs` | Sessions parked without reading input |
| Events one line may log | 1 MiB, 4096 bytes per text | `shell/mod.rs` | Nested scripts multiplying log and memory use |
| Log files on disk | `logging.max_total_bytes` (2 GiB in the shipped config, unset by default) | `logging/capped.rs` | Event flood filling the disk |
| Text one line may splice in (`$(…)`, variables, globs, `~`) | 1 MiB | `shell/expand.rs`, `shell/glob.rs` | Short lines that expand to huge ones |
| Shell history | 1000 entries | `network/ssh/mod.rs`, `shell/line.rs`, `shell/mod.rs` | Per-session growth |
| Environment | 256 vars × 4096 bytes | `shell/env.rs` | `export` flood |
| Environment sent by the SSH client | 32 vars, name and value 256 characters each | `network/ssh/mod.rs`, `network/ssh/terminal.rs` | `env` request flood |
| Client version string kept for the log | 255 bytes | `network/ssh/banner.rs` | Endless first line |
| Command output (stdout + stderr, shared) | 1 MiB | `commands/mod.rs` dispatch | Output amplification |
| Shell, exec, screen and SCP output not yet read by the peer | 8 MiB, then disconnect | `network/ssh/mod.rs` | A peer that withholds its SSH window |
| SFTP replies held for a peer that is not reading | 8 MiB, then channel close | `network/ssh/input.rs` | Pipelined reads with a withheld window |
| Filter input (`sed`, `tr`, `base64`, …) | 1 MiB | `commands/text/mod.rs` | Transforms that inflate their input |
| `tr` set expansion | 1024 chars | `commands/text/tr.rs` | 2 bytes of argument → 1.1M-char set |
| Script lines run by `sh` | 4096 | `commands/system/interpreter.rs` | CPU burn with no output to truncate |
| Command nesting (`sudo`, `sh -c`, `$( )`) | 16 | `commands/mod.rs`, `shell/expand.rs` | Stack overflow (aborts the process) |
| Nesting inside `$((…))` | 32 | `shell/arith.rs` | Stack overflow (aborts the process) |
| VFS nodes | 2,000 | `vfs/mod.rs` | Recursive `mkdir` |
| VFS tree depth | 128 | `vfs/mod.rs` | Stack overflow in recursive walkers (aborts the process) |
| VFS content, names and link targets included | 8 MiB | `vfs/create.rs`, `vfs/mutate.rs` | Upload/`cp` amplification |
| VFS copy depth | 64 | `vfs/mutate.rs` | Deep-copy recursion |
| Symlinks followed per path lookup | 40 in total, each target up to 4095 bytes | `vfs/lookup.rs`, `vfs/create.rs` | Symlink loops, lookups that cost far more than their path |
| Heredoc body | 1 MiB | `shell/pending.rs` | Unbounded line accumulation |
| Upload size | 8 MiB (`max_upload_bytes`) | `network/scp.rs`, `network/sftp.rs` | Single-file exhaustion |
| SFTP handles per session | 64 | `network/sftp.rs` | Handle flood |
| SFTP directory listings held open per session | 16 MiB | `network/sftp.rs` | Many open copies of a directory with long names |
| SFTP buffered bytes per session | `max_upload_bytes` × 2 | `network/sftp.rs` | Sparse-write amplification across handles |
| SFTP replies built before they are passed on | 1 MiB, plus the reply that crosses it | `network/sftp.rs` | Pipelined-read amplification |
| SFTP replies to one packet | 8 MiB, then channel close | `network/ssh/input.rs` | Pipelined reads with a huge window |
| SFTP and SCP uploads finished but not yet stored | 1 | `network/sftp.rs`, `network/scp.rs` | Many uploads in one packet |
| SFTP path | 4095 bytes (`PATH_MAX`) | `network/sftp.rs` | Long paths and names kept per handle, node and reply |
| SFTP packet | 256 KiB | `network/sftp.rs` | Oversized single packet |
| SCP control line | 8 KiB | `network/scp.rs` | Unbounded control message |
| SCP file and directory name | cut at 255 bytes (`NAME_MAX`) | `network/scp.rs` | Long paths repeated for every file |
| SCP directory depth | 32 | `network/scp.rs` | Deep-tree recursion |
| Quarantine disk writes per session | `max_upload_bytes` × 32 | `network/ssh/quarantine.rs` | Disk growth from many distinct payloads |
| Quarantine size on disk | `quarantine_max_total_bytes` (default `max_upload_bytes` × 64) | `network/ssh/quarantine.rs` | Many sessions filling the disk together |

Gaps in realism are not security bounds. The main ones are listed in
[Where the emulation deliberately stops](docs/emulation.md#where-the-emulation-deliberately-stops).

Any change that would weaken one of these invariants must be rejected — security takes priority over realism or features.

---

### Dependency advisories

CI runs `cargo audit` and `cargo deny` on every push and weekly, and fails on any advisory for a dependency. No advisory is currently accepted as an exception.

---

## Reporting a Vulnerability

No software is flawless. If you discover a vulnerability that allows an attacker to escape the emulation layer, crash the honeypot, or otherwise compromise the host system, please report it.

### How to Report
Please **do not** open a public issue for a security vulnerability. 

Instead, please report the issue privately using GitHub's built-in Private Vulnerability Reporting feature. This allows you to securely disclose vulnerabilities directly to the maintainer without any email addresses changing hands.

To report:
1. Go to the "Security" tab on the GitHub repository.
2. Click on "Report a vulnerability".
3. Fill out the secure form with the details of your finding.

### Scope
I am primarily interested in vulnerabilities that lead to:
- Remote Code Execution (RCE) on the host system or Docker container.
- Real filesystem access (reading or writing files outside the `quarantine` directory).
- Denial of Service (DoS) attacks that crash the honeypot or exhaust host resources despite the built-in limits.
- Information leaks about the real host system.

Please note that "vulnerabilities" affecting the *emulated* shell (e.g., a bug in the fake `ls` command that causes it to behave weirdly) are generally considered standard bugs unless they can be leveraged to escape the sandbox.
