use crate::commands;
use crate::shell::Shell;
use crate::vfs::Vfs;

pub const COMMANDS: &[&str] = &[
    "addgroup",
    "adduser",
    "apt",
    "apt-get",
    "arch",
    "awk",
    "base64",
    "basename",
    "bash",
    "cat",
    "cd",
    "chattr",
    "chgrp",
    "chmod",
    "chown",
    "chpasswd",
    "clear",
    "cp",
    "crontab",
    "curl",
    "cut",
    "date",
    "deluser",
    "df",
    "dir",
    "dirname",
    "dmesg",
    "dpkg",
    "du",
    "echo",
    "env",
    "exit",
    "export",
    "false",
    "find",
    "free",
    "getent",
    "grep",
    "groupadd",
    "groups",
    "head",
    "history",
    "hostname",
    "id",
    "ip",
    "kill",
    "killall",
    "last",
    "ln",
    "logout",
    "ls",
    "lsattr",
    "lsb_release",
    "lscpu",
    "mawk",
    "md5sum",
    "mkdir",
    "mount",
    "mv",
    "nano",
    "nc",
    "netcat",
    "netstat",
    "nl",
    "nohup",
    "nologin",
    "nproc",
    "passwd",
    "perl",
    "pgrep",
    "pidof",
    "ping",
    "ping6",
    "pkill",
    "printenv",
    "printf",
    "ps",
    "pwd",
    "python3",
    "rev",
    "rm",
    "rmdir",
    "scp",
    "sed",
    "seq",
    "service",
    "sh",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "sleep",
    "sort",
    "ss",
    "stat",
    "su",
    "sudo",
    "sync",
    "systemctl",
    "tail",
    "tar",
    "tee",
    "top",
    "touch",
    "tr",
    "true",
    "tty",
    "uname",
    "uniq",
    "unset",
    "uptime",
    "useradd",
    "userdel",
    "vi",
    "w",
    "wc",
    "wget",
    "which",
    "whoami",
    "xargs",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Completion {
    None,

    Single {
        replacement: String,
        add_space: bool,
    },

    Listing(Vec<String>),
}

pub fn complete(shell: &Shell, word: &str, is_command: bool) -> Completion {
    let completion = if is_command && !word.contains('/') {
        complete_command(shell, word)
    } else {
        complete_path(shell, word)
    };
    // Past the deadline entries are missing and symlinked directories look like
    // files. Nothing at all is what a word without a match gets.
    if shell.vfs.out_of_time() {
        return Completion::None;
    }
    completion
}

fn complete_command(shell: &Shell, word: &str) -> Completion {
    let mut names: Vec<String> = Vec::new();
    for dir in ["/usr/bin", "/usr/sbin"] {
        if let Some(id) = shell.vfs.resolve(shell.vfs.root(), dir) {
            if let Some(entries) = shell.vfs.entries(id) {
                names.extend(entries.into_iter().map(|(name, _)| name));
            }
        }
    }
    names.extend(
        crate::commands::system::BUILTINS
            .iter()
            .map(|s| s.to_string()),
    );

    let mut names: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|c| c.starts_with(word))
        .collect();
    names.sort_unstable();
    names.dedup();

    match names.len() {
        0 => Completion::None,
        1 => Completion::Single {
            replacement: names[0].to_string(),
            add_space: true,
        },
        _ => match common_extension(&names, word) {
            Some(replacement) => Completion::Single {
                replacement,
                add_space: false,
            },
            None => Completion::Listing(names.into_iter().map(str::to_string).collect()),
        },
    }
}

fn complete_path(shell: &Shell, word: &str) -> Completion {
    let (dir_part, base) = match word.rfind('/') {
        Some(i) => (&word[..=i], &word[i + 1..]),
        None => ("", word),
    };

    let Some(dir_id) = resolve_dir(&shell.vfs, shell.cwd, dir_part) else {
        return Completion::None;
    };

    let Some(entries) = shell.vfs.entries(dir_id) else {
        return Completion::None;
    };

    let mut cands: Vec<(String, bool)> = entries
        .into_iter()
        .filter(|(name, _)| name.starts_with(base))
        .filter(|(name, _)| base.starts_with('.') || !name.starts_with('.'))
        .take_while(|_| !shell.vfs.out_of_time())
        .map(|(name, id)| {
            let is_dir = follow_is_dir(&shell.vfs, id);
            (name, is_dir)
        })
        .collect();
    cands.sort_by(|a, b| a.0.cmp(&b.0));

    match cands.len() {
        0 => Completion::None,
        1 => {
            let (name, is_dir) = &cands[0];
            let mut replacement = format!("{dir_part}{name}");
            if *is_dir {
                replacement.push('/');
            }
            Completion::Single {
                replacement,
                add_space: !is_dir,
            }
        }
        _ => {
            let names: Vec<&str> = cands.iter().map(|(n, _)| n.as_str()).collect();
            match common_extension(&names, base) {
                Some(lcp) => Completion::Single {
                    replacement: format!("{dir_part}{lcp}"),
                    add_space: false,
                },
                None => {
                    let listing = cands
                        .into_iter()
                        .map(|(n, is_dir)| if is_dir { format!("{n}/") } else { n })
                        .collect();
                    Completion::Listing(listing)
                }
            }
        }
    }
}

fn resolve_dir(vfs: &Vfs, cwd: crate::vfs::NodeId, dir_part: &str) -> Option<crate::vfs::NodeId> {
    let id = if dir_part.is_empty() {
        cwd
    } else {
        vfs.resolve(cwd, dir_part)?
    };
    if vfs.node(id).meta.is_dir() {
        Some(id)
    } else {
        None
    }
}

fn follow_is_dir(vfs: &Vfs, id: crate::vfs::NodeId) -> bool {
    if vfs.node(id).meta.is_symlink() {
        let path = vfs.path_of(id);
        if let Some(target) = vfs.resolve(vfs.root(), &path) {
            return vfs.node(target).meta.is_dir();
        }
        return false;
    }
    vfs.node(id).meta.is_dir()
}

fn common_extension(names: &[&str], typed: &str) -> Option<String> {
    let lcp = longest_common_prefix(names);
    (lcp.len() > typed.len()).then_some(lcp)
}

fn longest_common_prefix(items: &[&str]) -> String {
    let Some(&first) = items.first() else {
        return String::new();
    };
    let mut end = first.len();
    for s in &items[1..] {
        end = first
            .bytes()
            .zip(s.bytes())
            .take(end)
            .take_while(|(a, b)| a == b)
            .count();
    }

    first[..commands::floor_char_boundary(first, end)].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn command_unique_completion() {
        let shell = Shell::new("root", "debian");

        assert_eq!(
            complete(&shell, "whoam", true),
            Completion::Single {
                replacement: "whoami".to_string(),
                add_space: true
            }
        );
    }

    #[test]
    fn command_common_prefix() {
        let shell = Shell::new("root", "debian");

        match complete(&shell, "us", true) {
            Completion::Single {
                replacement,
                add_space,
            } => {
                assert_eq!(replacement, "user");
                assert!(!add_space);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn command_listing_when_ambiguous() {
        let shell = Shell::new("root", "debian");

        match complete(&shell, "c", true) {
            Completion::Listing(items) => {
                assert!(items.contains(&"cat".to_string()));
                assert!(items.contains(&"cd".to_string()));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn path_completion_unique_dir_gets_slash() {
        let shell = Shell::new("root", "debian");

        assert_eq!(
            complete(&shell, "/ho", false),
            Completion::Single {
                replacement: "/home/".to_string(),
                add_space: false
            }
        );
    }

    #[test]
    fn path_completion_file_gets_space() {
        let shell = Shell::new("root", "debian");

        match complete(&shell, "/etc/os-rel", false) {
            Completion::Single {
                replacement,
                add_space,
            } => {
                assert_eq!(replacement, "/etc/os-release");
                assert!(add_space);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn hidden_entries_need_leading_dot() {
        let shell = Shell::new("root", "debian");

        if let Completion::Listing(items) = complete_path(&shell, "/root/") {
            assert!(!items.iter().any(|i| i.starts_with(".bashrc")));
        }
    }

    #[test]
    fn path_completion_over_names_sharing_a_lead_byte() {
        let mut shell = Shell::new("root", "debian");
        shell.execute("mkdir /tmp/éa /tmp/êb");

        match complete(&shell, "/tmp/", false) {
            Completion::Listing(items) => {
                assert!(items.iter().any(|i| i.starts_with("éa")));
                assert!(items.iter().any(|i| i.starts_with("êb")));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    fn shell_with_links(links: usize) -> Shell {
        let mut shell = Shell::new("root", "debian");
        shell.execute("mkdir -p /tmp/d/real; touch /tmp/d/file");
        let dir = shell.vfs.resolve(shell.vfs.root(), "/tmp/d").unwrap();
        shell.vfs.add_symlink(dir, "gone", "nowhere");
        for n in 0..links {
            shell.vfs.add_symlink(dir, &format!("link{n}"), "real");
        }
        shell
    }

    #[test]
    fn only_links_to_directories_get_a_slash() {
        let shell = shell_with_links(1);

        assert_eq!(
            complete(&shell, "/tmp/d/", false),
            Completion::Listing(["file", "gone", "link0/", "real/"].map(String::from).into())
        );
        for (word, replacement, add_space) in [
            ("/tmp/d/l", "/tmp/d/link0/", false),
            ("/tmp/d/g", "/tmp/d/gone", true),
        ] {
            assert_eq!(
                complete(&shell, word, false),
                Completion::Single {
                    replacement: replacement.to_string(),
                    add_space
                }
            );
        }
    }

    #[test]
    fn a_completion_out_of_time_shows_nothing() {
        let mut shell = shell_with_links(1);
        let words = [
            ("/tmp/d/", false),
            ("/tmp/d/l", false),
            ("c", true),
            ("whoam", true),
        ];

        shell.vfs.set_work_deadline(Some(Instant::now()));
        for (word, is_command) in words {
            assert_eq!(complete(&shell, word, is_command), Completion::None);
        }

        shell.vfs.set_work_deadline(None);
        for (word, is_command) in words {
            assert_ne!(complete(&shell, word, is_command), Completion::None);
        }
    }

    #[test]
    fn a_completion_cut_short_is_never_a_partial_listing() {
        let mut shell = shell_with_links(300);
        let whole = complete(&shell, "/tmp/d/", false);

        for micros in (0..20_000).step_by(100) {
            let deadline = Instant::now() + Duration::from_micros(micros);
            shell.vfs.set_work_deadline(Some(deadline));
            let shown = complete(&shell, "/tmp/d/", false);
            assert!(
                shown == Completion::None || shown == whole,
                "partial result after {micros} us: {shown:?}"
            );
        }
    }

    #[test]
    fn the_common_prefix_of_long_names_takes_one_pass() {
        let half = 1024 * 1024;
        let names = ["b", "c"].map(|end| "a".repeat(half) + &end.repeat(half));

        let started = Instant::now();
        assert_eq!(longest_common_prefix(&[&names[0], &names[1]]).len(), half);
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    }

    #[test]
    fn lcp_basic() {
        assert_eq!(longest_common_prefix(&["apt", "apt-get"]), "apt");
        assert_eq!(longest_common_prefix(&["cat", "cd"]), "c");
        assert_eq!(longest_common_prefix(&["ls", "rm"]), "");

        assert_eq!(longest_common_prefix(&["éa", "êb"]), "");
        assert_eq!(longest_common_prefix(&["éa", "éb"]), "é");
    }
}
