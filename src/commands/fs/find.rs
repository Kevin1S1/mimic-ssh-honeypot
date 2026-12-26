use crate::commands::CommandResult;
use crate::shell::glob::Glob;
use crate::shell::Shell;
use crate::vfs::{NodeId, Vfs};

pub fn find(shell: &Shell, args: &[String]) -> CommandResult {
    let mut start_path = ".";
    let mut name_pattern: Option<Glob> = None;
    let mut type_filter: Option<char> = None;
    let mut first_operand = true;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-name" | "-iname" => name_pattern = iter.next().map(|p| Glob::new(p)),
            "-type" => type_filter = iter.next().and_then(|s| s.chars().next()),
            "-maxdepth" | "-mindepth" => {
                iter.next();
            }
            other if first_operand && !other.starts_with('-') => {
                start_path = other;
                first_operand = false;
            }
            _ => {}
        }
    }

    let Some(root) = shell.vfs.resolve(shell.cwd, start_path) else {
        return CommandResult::err(
            format!("find: '{start_path}': No such file or directory\n"),
            1,
        );
    };

    let mut out = String::new();
    find_walk(
        &shell.vfs,
        root,
        start_path,
        name_pattern.as_ref(),
        type_filter,
        &mut out,
    );
    CommandResult::ok(out)
}

fn find_walk(
    vfs: &Vfs,
    id: NodeId,
    path: &str,
    name: Option<&Glob>,
    type_filter: Option<char>,
    out: &mut String,
) {
    if vfs.out_of_time() {
        return;
    }
    let node = vfs.node(id);
    let is_dir = node.meta.is_dir();
    let base = if node.name.is_empty() {
        path
    } else {
        node.name.as_str()
    };
    let type_ok = match type_filter {
        Some('d') => is_dir,
        Some('f') => !is_dir,
        _ => true,
    };
    let name_ok = name.is_none_or(|glob| glob.matches(base));
    if type_ok && name_ok {
        out.push_str(path);
        out.push('\n');
    }

    if is_dir {
        if let Some(entries) = vfs.entries(id) {
            for (child_name, child_id) in entries {
                let child_path = format!("{}/{}", path.trim_end_matches('/'), child_name);
                find_walk(vfs, child_id, &child_path, name, type_filter, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::shell::Shell;

    fn run(shell: &mut Shell, line: &str) -> String {
        shell.execute(line).text
    }

    #[test]
    fn find_walks_and_filters_by_name_and_type() {
        let mut shell = Shell::new("root", "debian");
        run(&mut shell, "mkdir -p /tmp/d/sub");
        run(&mut shell, "touch /tmp/d/a.txt");
        run(&mut shell, "touch /tmp/d/sub/b.txt");
        let out = run(&mut shell, "find /tmp/d -name *.txt");
        assert!(out.contains("/tmp/d/a.txt"));
        assert!(out.contains("/tmp/d/sub/b.txt"));
        let dirs_only = run(&mut shell, "find /tmp/d -type d");
        assert!(dirs_only.contains("/tmp/d/sub"));
        assert!(!dirs_only.contains("a.txt"));
    }

    #[test]
    fn a_find_that_is_out_of_time_visits_nothing_more() {
        let mut shell = Shell::new("root", "debian");
        shell.vfs.set_work_deadline(Some(std::time::Instant::now()));
        assert_eq!(super::find(&shell, &["/etc".to_string()]).output, "");
    }
}
