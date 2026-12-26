use super::Shell;
use crate::vfs::NodeId;

// NAME_MAX. Matching backtracks, which is quadratic in the length of the name.
const MAX_NAME_BYTES: usize = 255;

enum Element {
    Star,
    Any,
    Char(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Element {
    fn accepts(&self, c: char) -> bool {
        match self {
            Element::Star | Element::Any => true,
            Element::Char(own) => *own == c,
            Element::Class { negated, ranges } => {
                ranges.iter().any(|&(from, to)| (from..=to).contains(&c)) != *negated
            }
        }
    }
}

/// A shell pattern: `*`, `?`, `[a-z]`, `[!a-z]`, and `\` before a literal.
pub struct Glob(Vec<Element>);

impl Glob {
    pub fn new(pattern: &str) -> Self {
        let chars: Vec<char> = pattern.chars().collect();
        let mut elements = Vec::new();
        // Without this, every `[` of an unclosed run would be scanned to the end.
        let mut may_close = true;
        let mut i = 0;
        while let Some(&c) = chars.get(i) {
            i += 1;
            let element = match c {
                '*' => Element::Star,
                '?' => Element::Any,
                '\\' if i < chars.len() => {
                    i += 1;
                    Element::Char(chars[i - 1])
                }
                '[' if may_close => match class(&chars, i) {
                    Some((class, end)) => {
                        i = end;
                        class
                    }
                    None => {
                        may_close = false;
                        Element::Char('[')
                    }
                },
                c => Element::Char(c),
            };
            elements.push(element);
        }
        Self(elements)
    }

    pub fn matches(&self, text: &str) -> bool {
        if text.len() > MAX_NAME_BYTES {
            return false;
        }
        let text: Vec<char> = text.chars().collect();
        let (mut at, mut i) = (0, 0);
        let mut star: Option<(usize, usize)> = None;

        while let Some(&c) = text.get(i) {
            match self.0.get(at) {
                Some(Element::Star) => {
                    at += 1;
                    star = Some((at, i));
                }
                Some(element) if element.accepts(c) => {
                    at += 1;
                    i += 1;
                }
                _ => {
                    let Some((after_star, resume)) = star else {
                        return false;
                    };
                    at = after_star;
                    i = resume + 1;
                    star = Some((after_star, i));
                }
            }
        }
        self.0[at..].iter().all(|e| matches!(e, Element::Star))
    }
}

fn class(chars: &[char], start: usize) -> Option<(Element, usize)> {
    let negated = matches!(chars.get(start), Some('!' | '^'));
    let first = start + usize::from(negated);
    let mut ranges = Vec::new();
    let mut i = first;
    loop {
        let mut from = *chars.get(i)?;
        if from == ']' && i > first {
            return Some((Element::Class { negated, ranges }, i + 1));
        }
        if from == '\\' {
            i += 1;
            from = *chars.get(i)?;
        }
        match (chars.get(i + 1), chars.get(i + 2)) {
            (Some('-'), Some(&to)) if to != ']' => {
                ranges.push((from, to));
                i += 3;
            }
            _ => {
                ranges.push((from, from));
                i += 1;
            }
        }
    }
}

fn unescape(component: &str) -> String {
    let mut out = String::with_capacity(component.len());
    let mut chars = component.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    out
}

fn has_unescaped_glob(component: &str) -> bool {
    let mut chars = component.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '*' | '?' | '[' => return true,
            _ => {}
        }
    }
    false
}

impl Shell {
    /// The paths matching `pattern`, or none, in which case the shell passes the
    /// word on as typed. What it visits is charged to the budget for text one
    /// line may splice into itself: with symlinks, `*/*/*/…` names the same few
    /// directories exponentially often.
    pub(super) fn expand_glob(&mut self, pattern: &str) -> Vec<String> {
        let mut found = if pattern.starts_with('/') {
            vec![("/".to_string(), self.vfs.root())]
        } else {
            vec![(String::new(), self.cwd)]
        };
        for component in pattern.split('/').filter(|c| !c.is_empty()) {
            let glob = has_unescaped_glob(component).then(|| Glob::new(component));
            let literal = unescape(component);
            let mut next = Vec::new();
            for (path, dir) in found {
                let names = match &glob {
                    Some(glob) => self.matching_names(dir, component, glob),
                    None => Some(vec![literal.clone()]),
                };
                let Some(names) = names else {
                    return Vec::new();
                };
                for name in names {
                    if !self.spend_splice_budget(path.len() + name.len()) {
                        return Vec::new();
                    }
                    let node = self.vfs.resolve(dir, &name);
                    let Some(node) = node.or_else(|| self.vfs.child(dir, &name)) else {
                        continue;
                    };
                    let separator = if path.is_empty() || path.ends_with('/') {
                        ""
                    } else {
                        "/"
                    };
                    next.push((format!("{path}{separator}{name}"), node));
                }
            }
            found = next;
        }
        if pattern.ends_with('/') {
            found.retain(|(_, node)| self.vfs.node(*node).meta.is_dir());
            found.iter_mut().for_each(|(path, _)| path.push('/'));
        }
        found.into_iter().map(|(path, _)| path).collect()
    }

    fn matching_names(&mut self, dir: NodeId, component: &str, glob: &Glob) -> Option<Vec<String>> {
        let meta = &self.vfs.node(dir).meta;
        if !meta.is_dir() || !meta.readable_by(self.uid, self.gid) {
            return Some(Vec::new());
        }
        let mut names = Vec::new();
        for (name, _) in self.vfs.entries(dir).unwrap_or_default() {
            if !self.spend_splice_budget(name.len() + component.len()) {
                return None;
            }
            let hidden = name.starts_with('.') && !component.starts_with('.');
            if !hidden && glob.matches(&name) {
                names.push(name);
            }
        }
        Some(names)
    }

    fn spend_splice_budget(&mut self, bytes: usize) -> bool {
        let left = self.subst_budget.checked_sub(bytes);
        self.subst_budget = left.unwrap_or(0);
        left.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob_match(pattern: &str, text: &str) -> bool {
        Glob::new(pattern).matches(text)
    }

    #[test]
    fn glob_match_semantics_and_pathological_pattern() {
        assert!(glob_match("*.txt", "a.txt"));
        assert!(glob_match("a?c", "abc"));
        assert!(glob_match("*", ""));
        assert!(glob_match("**b", "ab"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("*.txt", "a.txtx"));
        assert!(glob_match("a*b*c", "axxbyyc"));

        let pattern = "*a".repeat(24) + "b";
        let text = "a".repeat(2048);
        assert!(!glob_match(&pattern, &text));
    }

    #[test]
    fn classes_escapes_and_unclosed_brackets() {
        assert!(glob_match("[a-c]x", "bx"));
        assert!(!glob_match("[!a-c]x", "bx"));
        assert!(glob_match("[]a]", "]"));
        assert!(glob_match("[", "["));
        assert!(glob_match(r"\*", "*"));
        assert!(!glob_match(r"\*", "a"));
        assert!(!glob_match(&r"[\]".repeat(200_000), "a"));
    }

    #[test]
    fn only_a_name_a_real_filesystem_can_hold_is_matched() {
        let longest = "a".repeat(MAX_NAME_BYTES);
        assert!(glob_match("*a", &longest));
        assert!(!glob_match(&("*a".repeat(24) + "b"), &longest));
        assert!(!glob_match("*a", &(longest + "a")));
    }

    fn echo(shell: &mut Shell, words: &str) -> String {
        shell.execute(&format!("echo {words}")).stdout
    }

    #[test]
    fn an_unquoted_pattern_becomes_the_matching_paths() {
        let mut shell = Shell::new("root", "debian");
        shell.execute("mkdir -p /tmp/g/sub && cd /tmp/g && touch b.sh a.sh .hidden sub/c.sh");
        assert_eq!(echo(&mut shell, "*"), "a.sh b.sh sub\n");
        assert_eq!(echo(&mut shell, "*.sh"), "a.sh b.sh\n");
        assert_eq!(echo(&mut shell, "/tmp/g/*/*.sh"), "/tmp/g/sub/c.sh\n");
        assert_eq!(echo(&mut shell, "./[ab].sh"), "./a.sh ./b.sh\n");
        assert_eq!(echo(&mut shell, "*/"), "sub/\n");
        assert_eq!(echo(&mut shell, ".h*"), ".hidden\n");
        assert_eq!(echo(&mut shell, "*.none"), "*.none\n");
        assert_eq!(echo(&mut shell, r#"'*' "*.sh" \*"#), "* *.sh *\n");
    }

    #[test]
    fn a_pattern_does_not_look_into_an_unreadable_directory() {
        let mut shell = Shell::new("attacker", "debian");
        assert_eq!(echo(&mut shell, "/root/.*"), "/root/.*\n");
    }

    #[test]
    fn symlink_loops_cannot_multiply_the_matches() {
        let mut shell = Shell::new("root", "debian");
        shell.execute("mkdir /tmp/l && cd /tmp/l && ln -s . a && ln -s . b && ln -s . c");
        let pattern = vec!["*"; 200].join("/");
        let started = std::time::Instant::now();
        assert_eq!(echo(&mut shell, &pattern), format!("{pattern}\n"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
