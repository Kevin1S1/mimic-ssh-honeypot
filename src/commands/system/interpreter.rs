use crate::commands::{dispatch, CommandResult, MAX_COMMAND_OUTPUT_BYTES};
use crate::shell::{Capture, Shell};
use crate::vfs::snapshot::{USR_BIN, USR_SBIN};

pub(super) const MAX_SCRIPT_LINES: usize = 4096;
const BINARY_SAMPLE_CHARS: usize = 80;

const SSH_PORT: u16 = 22;

const NOT_FOUND_STATUS: i32 = 127;
const CANNOT_EXECUTE_STATUS: i32 = 126;
const ELF_MAGIC: &[u8] = b"\x7fELF";
const SYNTAX_ERROR_STATUS: i32 = 2;
const SHELL_NAMES: &[&str] = &["sh", "bash", "dash", "ash"];

const BUSYBOX_USAGE: &str = "\
BusyBox v1.35.0 (Debian 1:1.35.0-4+b3) multi-call binary.
BusyBox is copyrighted by many authors between 1998-2015.
Licensed under GPLv2. See source distribution for detailed
copyright notices.

Usage: busybox [function [arguments]...]
   or: busybox --list[-full]
   or: busybox --show SCRIPT
   or: busybox --install [-s] [DIR]
   or: function [arguments]...
";

#[derive(Clone, Copy)]
enum Program {
    Bash,
    // Debian's `sh`.
    Dash,
}

impl Program {
    fn refuse_binary_file(self, path: &str) -> CommandResult {
        match self {
            Program::Bash => CommandResult::err(
                format!("{path}: {path}: cannot execute binary file\n"),
                CANNOT_EXECUTE_STATUS,
            ),
            Program::Dash => dash_syntax_error(path),
        }
    }

    // bash looks for binary data only in files. From a pipe it fails to parse it.
    fn refuse_binary_stdin(self, text: &str) -> CommandResult {
        match self {
            Program::Bash => {
                let line = text.lines().next().unwrap_or_default();
                CommandResult::err(
                    format!(
                        "bash: line 1: syntax error near unexpected token `)'\n\
                         bash: line 1: `{line}'\n"
                    ),
                    SYNTAX_ERROR_STATUS,
                )
            }
            Program::Dash => dash_syntax_error("sh"),
        }
    }
}

// dash has no check for binary data. This is its most common answer to random bytes.
fn dash_syntax_error(name: &str) -> CommandResult {
    CommandResult::err(
        format!("{name}: 1: Syntax error: \")\" unexpected\n"),
        SYNTAX_ERROR_STATUS,
    )
}

/// Only the start counts, and nothing after a `#!` line: a self-extracting
/// script carries its payload behind the commands.
fn is_binary(text: &str) -> bool {
    !text.starts_with("#!")
        && text
            .chars()
            .take(BINARY_SAMPLE_CHARS)
            .any(|c| c.is_ascii_control() && !matches!(c, '\x07'..='\r' | '\x1b'))
}

pub fn bash(shell: &mut Shell, args: &[String]) -> CommandResult {
    run_shell(shell, Program::Bash, args)
}

pub fn sh(shell: &mut Shell, args: &[String]) -> CommandResult {
    run_shell(shell, Program::Dash, args)
}

fn run_shell(shell: &mut Shell, program: Program, args: &[String]) -> CommandResult {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            flags if takes_command_line(flags) => {
                let Some(line) = iter.next() else {
                    return CommandResult::err("bash: -c: option requires an argument\n", 2);
                };
                return run_script(shell, line);
            }

            other if other.starts_with('-') => {}
            script => return run_script_file(shell, program, script),
        }
    }

    match shell.stdin.clone() {
        Some(text) if is_binary(&text) => program.refuse_binary_stdin(&text),
        Some(text) if !text.trim().is_empty() => run_script(shell, &text),
        _ => CommandResult::ok(""),
    }
}

fn takes_command_line(arg: &str) -> bool {
    arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c')
}

/// Runs a command named by a path: a listed binary, or a file the client made.
pub fn run_path(shell: &mut Shell, argv: &[String]) -> CommandResult {
    let path = argv[0].as_str();
    let failed =
        |reason: &str, status| CommandResult::err(format!("-bash: {path}: {reason}\n"), status);

    let Some(id) = shell.vfs.resolve(shell.cwd, path) else {
        return failed("No such file or directory", NOT_FOUND_STATUS);
    };
    let node = shell.vfs.node(id);
    let Some(bytes) = node.file_bytes() else {
        return failed("Is a directory", CANNOT_EXECUTE_STATUS);
    };
    // Root may read and write anything, but execute only what has an x bit.
    if node.meta.mode & 0o111 == 0 || !node.meta.executable_by(shell.uid, shell.gid) {
        return failed("Permission denied", CANNOT_EXECUTE_STATUS);
    }
    if bytes.is_empty() && is_listed_binary(&shell.vfs.path_of(id)) {
        let mut argv = argv.to_vec();
        argv[0] = node.name.clone();
        return dispatch(shell, &argv);
    }
    // Exits quietly, like a dropper that has moved to the background.
    if bytes.starts_with(ELF_MAGIC) {
        return CommandResult::empty();
    }
    let Ok(text) = String::from_utf8(bytes.to_vec()) else {
        return failed(
            "cannot execute binary file: Exec format error",
            CANNOT_EXECUTE_STATUS,
        );
    };
    match foreign_interpreter(&text) {
        Some(interpreter) => dispatch(shell, &[interpreter.to_string(), path.to_string()]),
        None => run_script(shell, &text),
    }
}

fn is_listed_binary(path: &str) -> bool {
    let listed = |dir, names: &[&str]| path.strip_prefix(dir).is_some_and(|n| names.contains(&n));
    listed("/usr/bin/", USR_BIN) || listed("/usr/sbin/", USR_SBIN)
}

/// The program a `#!` line names, unless it is a shell.
fn foreign_interpreter(text: &str) -> Option<&str> {
    let mut words = text.lines().next()?.strip_prefix("#!")?.split_whitespace();
    let program = words.next()?.rsplit('/').next()?;
    let program = if program == "env" {
        words.next()?
    } else {
        program
    };
    (!SHELL_NAMES.contains(&program)).then_some(program)
}

// Every listed binary counts as an applet, which is more than Debian's busybox has.
pub fn busybox(shell: &mut Shell, args: &[String]) -> CommandResult {
    let Some(applet) = args.first().map(String::as_str) else {
        return CommandResult::ok(BUSYBOX_USAGE);
    };
    if !USR_BIN.contains(&applet) && !USR_SBIN.contains(&applet) {
        // Bots ask for a made-up applet and wait for exactly this line.
        return CommandResult::err(format!("{applet}: applet not found\n"), NOT_FOUND_STATUS);
    }
    dispatch(shell, args)
}

fn run_script_file(shell: &mut Shell, program: Program, path: &str) -> CommandResult {
    let Some(id) = shell.vfs.resolve(shell.cwd, path) else {
        return CommandResult::err(format!("bash: {path}: No such file or directory\n"), 127);
    };
    let Some(bytes) = shell.vfs.node(id).file_bytes() else {
        return CommandResult::err(format!("bash: {path}: Is a directory\n"), 126);
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if is_binary(&text) {
        return program.refuse_binary_file(path);
    }
    run_script(shell, &text)
}

fn run_script(shell: &mut Shell, text: &str) -> CommandResult {
    shell.in_child_shell(|shell| run_lines(shell, text))
}

fn run_lines(shell: &mut Shell, text: &str) -> CommandResult {
    let mut out = String::new();
    let mut errs = String::new();
    let mut status = 0;

    let mut collected = std::mem::take(&mut shell.captures);

    for line in text.lines().take(MAX_SCRIPT_LINES).map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if shell.vfs.out_of_time() {
            break;
        }
        let result = shell.execute(line);

        let inner = std::mem::take(&mut shell.captures);
        shell.capture(Capture::ScriptCommand {
            line: line.to_string(),
            status: result.status,
        });
        collected.append(&mut shell.captures);
        collected.extend(inner);

        out.push_str(&result.stdout);
        errs.push_str(&result.stderr);
        status = result.status;

        if result.exit || out.len() + errs.len() > MAX_COMMAND_OUTPUT_BYTES {
            break;
        }
    }
    shell.captures = collected;
    CommandResult::streams(out, errs, status)
}

pub fn scp(shell: &mut Shell, args: &[String]) -> CommandResult {
    let operands: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if operands.len() < 2 {
        return CommandResult::err(
            "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           \
             [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n           \
             [-P port] [-S program] [-X sftp_option] source ... target\n",
            1,
        );
    }

    if let Some(host) = operands.iter().find_map(|op| remote_host(op)) {
        return CommandResult::err(
            format!(
                "ssh: connect to host {host} port {SSH_PORT}: Connection refused\nlost connection\n"
            ),
            1,
        );
    }

    let argv: Vec<String> = std::iter::once("cp".to_string())
        .chain(operands.into_iter().cloned())
        .collect();
    dispatch(shell, &argv)
}

fn remote_host(operand: &str) -> Option<&str> {
    let (user_at_host, _) = operand.split_once(':')?;
    let host = user_at_host.rsplit('@').next().unwrap_or(user_at_host);
    (!host.is_empty()).then_some(host)
}
