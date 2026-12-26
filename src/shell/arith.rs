use super::env::Env;

const MAX_DEPTH: u32 = 32;
// Anything longer is no number, and trimming it for every mention adds up.
const MAX_NUMBER_BYTES: usize = 64;
const TWO_CHAR_OPS: &[&str] = &["==", "!=", "<=", ">=", "**"];
const ONE_CHAR_OPS: &[&str] = &["+", "-", "*", "/", "%", "(", ")", "<", ">"];
const COMPARISON_OPS: &[&str] = &["==", "!=", "<=", ">=", "<", ">"];
const ADDITIVE_OPS: &[&str] = &["+", "-"];
const MULTIPLICATIVE_OPS: &[&str] = &["*", "/", "%"];

pub fn eval(env: &Env, expr: &str) -> Option<i64> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        env,
    };
    let value = parser.comparison()?;

    if parser.pos == tokens.len() {
        Some(value)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Num(i64),

    Name(String),

    Op(&'static str),
}

fn tokenize(expr: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = expr.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            let value = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                Some(hex) => i64::from_str_radix(hex, 16).ok()?,
                None => text.parse().ok()?,
            };
            tokens.push(Token::Num(value));
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            tokens.push(Token::Name(chars[start..i].iter().collect()));
            continue;
        }

        let pair: String = chars[i..chars.len().min(i + 2)].iter().collect();
        if let Some(&op) = TWO_CHAR_OPS.iter().find(|&&op| op == pair) {
            tokens.push(Token::Op(op));
            i += 2;
            continue;
        }
        let one = ONE_CHAR_OPS
            .iter()
            .find(|op| op.chars().eq(std::iter::once(c)))
            .copied()?;
        tokens.push(Token::Op(one));
        i += 1;
    }
    Some(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: u32,
    env: &'a Env,
}

impl Parser<'_> {
    fn eat(&mut self, op: &'static str) -> bool {
        if self.tokens.get(self.pos) == Some(&Token::Op(op)) {
            self.pos += 1;
            return true;
        }
        false
    }

    fn eat_any(&mut self, ops: &[&'static str]) -> Option<&'static str> {
        let &Token::Op(op) = self.tokens.get(self.pos)? else {
            return None;
        };
        if ops.contains(&op) {
            self.pos += 1;
            return Some(op);
        }
        None
    }

    fn comparison(&mut self) -> Option<i64> {
        let mut left = self.additive()?;
        while let Some(op) = self.eat_any(COMPARISON_OPS) {
            let right = self.additive()?;
            let truth = match op {
                "==" => left == right,
                "!=" => left != right,
                "<=" => left <= right,
                ">=" => left >= right,
                "<" => left < right,
                _ => left > right,
            };
            left = i64::from(truth);
        }
        Some(left)
    }

    fn additive(&mut self) -> Option<i64> {
        let mut left = self.multiplicative()?;
        while let Some(op) = self.eat_any(ADDITIVE_OPS) {
            let right = self.multiplicative()?;
            left = if op == "+" {
                left.wrapping_add(right)
            } else {
                left.wrapping_sub(right)
            };
        }
        Some(left)
    }

    fn multiplicative(&mut self) -> Option<i64> {
        let mut left = self.power()?;
        while let Some(op) = self.eat_any(MULTIPLICATIVE_OPS) {
            let right = self.power()?;
            left = match op {
                "*" => left.wrapping_mul(right),

                "/" => left.checked_div(right)?,
                _ => left.checked_rem(right)?,
            };
        }
        Some(left)
    }

    // Right-associative, but collected in a loop for the same reason as the signs
    // in `unary`: a long chain must not grow the call stack.
    fn power(&mut self) -> Option<i64> {
        let mut operands = vec![self.unary()?];
        while self.eat("**") {
            operands.push(self.unary()?);
        }
        let mut value = operands.pop()?;
        for base in operands.into_iter().rev() {
            value = base.wrapping_pow(u32::try_from(value).ok()?);
        }
        Some(value)
    }

    fn unary(&mut self) -> Option<i64> {
        // Consume a run of leading signs iteratively rather than recursively:
        // `- - - … x` must not grow the call stack, or a long chain inside
        // `$(( ))` would overflow it and abort the whole process (a stack
        // overflow is not an unwinding panic and is not contained per-session).
        let mut negate = false;
        loop {
            if self.eat("-") {
                negate = !negate;
            } else if self.eat("+") {
                // Unary plus is a no-op.
            } else {
                break;
            }
        }
        let value = self.primary()?;
        Some(if negate { value.wrapping_neg() } else { value })
    }

    fn primary(&mut self) -> Option<i64> {
        if self.eat("(") {
            if self.depth >= MAX_DEPTH {
                return None;
            }
            self.depth += 1;
            let value = self.comparison();
            self.depth -= 1;
            let value = value?;
            return self.eat(")").then_some(value);
        }
        let token = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        match token {
            Token::Num(value) => Some(value),

            Token::Name(name) => Some(
                self.env
                    .get(&name)
                    .filter(|value| value.len() <= MAX_NUMBER_BYTES)
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0),
            ),
            Token::Op(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::login("root", "/root", "debian")
    }

    #[test]
    fn a_value_too_long_for_a_number_counts_as_zero() {
        let mut env = env();
        env.set("N", " 5 ");
        assert_eq!(eval(&env, "N+1"), Some(6));
        env.set("N", &format!("{}5", " ".repeat(MAX_NUMBER_BYTES)));
        assert_eq!(eval(&env, "N+1"), Some(1));
    }

    #[test]
    fn precedence_and_parentheses() {
        let env = env();
        assert_eq!(eval(&env, "2+3*4"), Some(14));
        assert_eq!(eval(&env, "(2+3)*4"), Some(20));
        assert_eq!(eval(&env, " 10 / 3 "), Some(3));
        assert_eq!(eval(&env, "10 % 3"), Some(1));
        assert_eq!(eval(&env, "-5 + 2"), Some(-3));
        assert_eq!(eval(&env, "0x10 + 1"), Some(17));
    }

    #[test]
    fn comparisons_yield_one_or_zero() {
        let env = env();
        assert_eq!(eval(&env, "3 > 2"), Some(1));
        assert_eq!(eval(&env, "3 == 2"), Some(0));
        assert_eq!(eval(&env, "2 <= 2"), Some(1));
    }

    #[test]
    fn names_resolve_and_default_to_zero() {
        let mut env = env();
        env.set("N", "41");
        env.set("WORD", "abc");
        assert_eq!(eval(&env, "N + 1"), Some(42));
        assert_eq!(eval(&env, "WORD + 1"), Some(1));
        assert_eq!(eval(&env, "NOPE + 7"), Some(7));
    }

    #[test]
    fn malformed_expressions_and_division_by_zero_fail() {
        let env = env();
        assert_eq!(eval(&env, "1 +"), None);
        assert_eq!(eval(&env, "1 2"), None);
        assert_eq!(eval(&env, "(1"), None);
        assert_eq!(eval(&env, "1 / 0"), None);
        assert_eq!(eval(&env, "1 % 0"), None);
        assert_eq!(eval(&env, "a $ b"), None);
    }

    #[test]
    fn overflow_wraps_instead_of_panicking() {
        let env = env();
        assert_eq!(eval(&env, "9223372036854775807 + 1"), Some(i64::MIN));
        assert_eq!(eval(&env, "-9223372036854775807 - 2"), Some(i64::MAX));
    }

    #[test]
    fn deeply_nested_parentheses_are_refused() {
        let env = env();
        let expr = format!("{}1{}", "(".repeat(64), ")".repeat(64));
        assert_eq!(eval(&env, &expr), None);
    }

    #[test]
    fn a_long_sign_chain_does_not_overflow_the_stack() {
        let env = env();
        // A flat run of unary signs must be handled without recursion. An even
        // count leaves the value unchanged; an odd count negates it.
        let even = format!("{}7", "-".repeat(500_000));
        assert_eq!(eval(&env, &even), Some(7));
        let odd = format!("{}7", "-".repeat(500_001));
        assert_eq!(eval(&env, &odd), Some(-7));
        let mixed = format!("{}7", "+-".repeat(250_000));
        assert_eq!(eval(&env, &mixed), Some(7));
    }
}
