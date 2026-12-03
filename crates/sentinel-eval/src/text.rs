//! Make attacker-controlled text safe to print on a terminal.

/// Longest string echoed from data, in characters.
pub const MAX_ECHO: usize = 240;

/// Escape control characters (so data cannot drive the terminal with escape sequences)
/// and truncate to [`MAX_ECHO`] characters.
#[must_use]
pub fn sanitise(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_ECHO + 8));
    for (n, c) in s.chars().enumerate() {
        if n == MAX_ECHO {
            out.push('…');
            break;
        }
        if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_control_and_bidi() {
        assert_eq!(sanitise("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(sanitise("x\u{202e}y"), "x\\u{202e}y");
        assert_eq!(sanitise("line\nbreak"), "line\\u{a}break");
    }

    #[test]
    fn truncates() {
        let long = "a".repeat(MAX_ECHO + 10);
        assert_eq!(sanitise(&long).chars().count(), MAX_ECHO + 1);
    }
}
