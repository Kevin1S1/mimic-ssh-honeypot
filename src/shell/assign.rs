use super::{parser, Shell};

impl Shell {
    // ponytail: every variable shows up in `env`, track exported names once a
    // client is seen checking for that.
    pub(super) fn assign(&mut self, assignments: &[(&str, &str)]) -> i32 {
        let mut status = 0;
        for (name, raw) in assignments {
            let value = self.assigned_value(raw);
            if raw.contains("$(") || raw.contains('`') {
                status = self.last_status;
            }
            self.env.set(name, &value);
        }
        status
    }

    pub(super) fn with_assignments<T>(
        &mut self,
        assignments: &[(&str, &str)],
        run: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let before: Vec<_> = assignments
            .iter()
            .map(|(name, _)| (*name, self.env.get(name).map(str::to_string)))
            .collect();
        self.assign(assignments);
        let result = run(self);
        for (name, value) in before.into_iter().rev() {
            match value {
                Some(value) => self.env.set(name, &value),
                None => {
                    self.env.unset(name);
                }
            }
        }
        result
    }

    fn assigned_value(&mut self, raw: &str) -> String {
        let expanded = self.expand(raw);
        parser::unquote_value(&expanded)
    }
}

#[cfg(test)]
mod tests {
    use crate::shell::Shell;

    fn run(line: &str) -> String {
        Shell::new("root", "debian").execute(line).stdout
    }

    #[test]
    fn a_variable_is_set_for_the_lines_after_it() {
        assert_eq!(run("X=5; echo $X"), "5\n");
        assert_eq!(run("A=1 B=$A; echo $B"), "1\n");
        assert_eq!(run(r#"X="a  b"; echo "$X""#), "a  b\n");
        assert_eq!(run(r#"X=$(echo 'a  b'); echo "$X""#), "a  b\n");
        assert_eq!(run("X=; echo [$X]"), "[]\n");
        assert_eq!(run("D=/tmp && cd $D && pwd"), "/tmp\n");
        assert_eq!(run("X=*; echo \"$X\""), "*\n");
    }

    #[test]
    fn an_assignment_before_a_command_lasts_for_that_command() {
        assert_eq!(run("X=1; X=2 printenv | grep ^X= ; echo $X"), "1\n");
        assert_eq!(run("Y=2 env | grep Y=2; echo [$Y]"), "Y=2\n[]\n");
    }

    #[test]
    fn an_assignment_reports_the_status_of_its_substitution() {
        assert_eq!(run("false; X=5; echo $?"), "0\n");
        assert_eq!(run("X=$(false) || echo missing"), "missing\n");
    }

    #[test]
    fn only_a_name_before_the_equals_sign_assigns() {
        let mut shell = Shell::new("root", "debian");
        assert_eq!(shell.execute("1X=5").status, 127);
        assert_eq!(shell.execute("echo X=5").stdout, "X=5\n");
    }
}
