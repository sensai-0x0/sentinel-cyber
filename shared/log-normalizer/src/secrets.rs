//! Credential-shaped text, found anywhere in a string (security review M5).
//!
//! The scan runs on text that has already been cleaned (controls and invisible characters
//! replaced by U+FFFD, tab/CR/LF by a space), is unanchored and, except where a format fixes the
//! case, case-insensitive. A U+FFFD inside a keyword is skipped, so `Bea<ZWSP>rer` still matches.
//! What it finds:
//!
//! - `bearer` or `basic`, whitespace, then a token (for `basic`, at least 8 base64 characters, so
//!   `basic check` is prose, not a credential);
//! - a JWT: `eyJ<b64url>.<b64url>.` (case-sensitive: the base64 of `{"`);
//! - URL user info: `://<user>:<password>@` (the pattern `://[^/@\s]+:[^@\s]*@`);
//! - token prefixes at a word start: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`,
//!   `glpat-`, `xox[abposr]-`, `sk_live_`, `rk_live_`, and `sk-` followed by 20 or more token
//!   characters; `AKIA`/`ASIA` followed by 16 upper-case letters or digits (case-sensitive);
//! - a PEM header, `-----begin`, in any case: everything after it is withheld.
//!
//! Hand-written scanners rather than a regex engine: no new dependency, and every check is a
//! forward scan from one position over text the caller has already bounded to a little over the
//! length it keeps, so the cost is small and predictable.

use std::ops::Range;

const REPLACEMENT: char = '\u{FFFD}';

/// Token prefixes and the fewest token characters that must follow each.
const PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 1),
    ("ghp_", 1),
    ("gho_", 1),
    ("ghu_", 1),
    ("ghs_", 1),
    ("ghr_", 1),
    ("glpat-", 1),
    ("xoxa-", 1),
    ("xoxb-", 1),
    ("xoxo-", 1),
    ("xoxp-", 1),
    ("xoxr-", 1),
    ("xoxs-", 1),
    ("sk_live_", 1),
    ("rk_live_", 1),
    ("sk-", 20),
];

/// The char ranges of `text` that hold a credential, sorted and merged.
pub(crate) fn secret_spans(text: &[char]) -> Vec<Range<usize>> {
    let mut spans: Vec<Range<usize>> = Vec::new();
    let mut i = 0;
    while i < text.len() {
        match match_at(text, i) {
            Some(span) => {
                let end = span.end.max(i + 1);
                match spans.last_mut() {
                    Some(last) if span.start <= last.end => last.end = last.end.max(end),
                    _ => spans.push(span.start..end),
                }
                i = end;
            }
            None => i += 1,
        }
    }
    spans
}

fn match_at(text: &[char], i: usize) -> Option<Range<usize>> {
    let c = *text.get(i)?;
    match c.to_ascii_lowercase() {
        'b' => scheme_credential(text, i),
        'e' => jwt(text, i),
        ':' => url_userinfo(text, i),
        '-' => keyword(text, i, "-----begin").map(|_| i..text.len()),
        'a' if word_start(text, i) => aws_key(text, i),
        'g' | 'x' | 's' | 'r' if word_start(text, i) => token_prefix(text, i),
        _ => None,
    }
}

/// `bearer <token>` or `basic <base64>`.
fn scheme_credential(text: &[char], i: usize) -> Option<Range<usize>> {
    let (after, basic) = match keyword(text, i, "bearer") {
        Some(end) => (end, false),
        None => (keyword(text, i, "basic")?, true),
    };
    let token = after + run(text, after, |c| c.is_whitespace() || c == REPLACEMENT);
    if token == after {
        return None; // `bearer` alone, or `basically`
    }
    let len = run(text, token, |c| !c.is_whitespace());
    let base64 = run(text, token, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
    });
    let ok = if basic { base64 >= 8 } else { len >= 1 };
    ok.then_some(i..token + len)
}

/// `eyJ<b64url>.<b64url>.` and the rest of the token.
fn jwt(text: &[char], i: usize) -> Option<Range<usize>> {
    let b64url = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let mut j = keyword_exact(text, i, "eyJ")?;
    for _ in 0..2 {
        let n = run(text, j, b64url);
        if n == 0 || text.get(j + n) != Some(&'.') {
            return None;
        }
        j += n + 1;
    }
    Some(i..j + run(text, j, |c| b64url(c) || matches!(c, '.' | '=')))
}

/// `://user:password@` (any user, any password, even empty), from the start of the scheme to the
/// end of the URL.
fn url_userinfo(text: &[char], i: usize) -> Option<Range<usize>> {
    let k = keyword_exact(text, i, "://")?;
    // `[^/@\s]+` up to the first `/`, `@` or space; the colon must come after at least one char.
    let stop = k + run(text, k, |c| !(c == '/' || c == '@' || c.is_whitespace()));
    let colon = (k + 1..stop).find(|&p| text.get(p) == Some(&':'))?;
    // `[^@\s]*@`
    let at = colon + 1 + run(text, colon + 1, |c| !(c == '@' || c.is_whitespace()));
    if text.get(at) != Some(&'@') {
        return None;
    }
    let scheme = (0..i)
        .rev()
        .take_while(|&p| {
            text.get(p)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        })
        .last()
        .unwrap_or(i);
    Some(scheme..at + run(text, at, |c| !c.is_whitespace()))
}

fn aws_key(text: &[char], i: usize) -> Option<Range<usize>> {
    let j = keyword_exact(text, i, "AKIA").or_else(|| keyword_exact(text, i, "ASIA"))?;
    let n = run(text, j, |c| c.is_ascii_uppercase() || c.is_ascii_digit());
    (n >= 16).then_some(i..j + n)
}

fn token_prefix(text: &[char], i: usize) -> Option<Range<usize>> {
    PREFIXES.iter().find_map(|&(prefix, min)| {
        let j = keyword(text, i, prefix)?;
        let n = run(text, j, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
        });
        (n >= min).then_some(i..j + n)
    })
}

/// No letter or digit just before `i`: a prefix inside a word (`task-…`, `risk-…`) is not one.
fn word_start(text: &[char], i: usize) -> bool {
    i == 0 || text.get(i - 1).is_none_or(|c| !c.is_ascii_alphanumeric())
}

/// How many characters from `start` satisfy `f`.
fn run(text: &[char], start: usize, f: impl Fn(char) -> bool) -> usize {
    text.get(start..)
        .map_or(0, |rest| rest.iter().take_while(|&&c| f(c)).count())
}

/// The end of `word` at `i`, ASCII case-insensitive, skipping U+FFFD after its first character.
fn keyword(text: &[char], i: usize, word: &str) -> Option<usize> {
    matches_at(text, i, word, |a, b| a.eq_ignore_ascii_case(&b))
}

/// The end of `word` at `i`, exact case, skipping U+FFFD after its first character.
fn keyword_exact(text: &[char], i: usize, word: &str) -> Option<usize> {
    matches_at(text, i, word, |a, b| a == b)
}

fn matches_at(
    text: &[char],
    i: usize,
    word: &str,
    eq: impl Fn(char, char) -> bool,
) -> Option<usize> {
    let mut j = i;
    for (n, w) in word.chars().enumerate() {
        if n > 0 {
            j += run(text, j, |c| c == REPLACEMENT);
        }
        if !eq(*text.get(j)?, w) {
            return None;
        }
        j += 1;
    }
    Some(j)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(s: &str) -> Vec<(usize, usize)> {
        secret_spans(&s.chars().collect::<Vec<_>>())
            .into_iter()
            .map(|r| (r.start, r.end))
            .collect()
    }

    #[test]
    fn spans_cover_only_the_credential() {
        assert_eq!(spans("auth Bearer abc rest"), [(5, 15)]);
        assert_eq!(spans("to https://u:xxxx@h.example/p ok"), [(3, 29)]);
        assert_eq!(spans("t=eyJa.eyJb.sig;"), [(2, 15)]);
        assert_eq!(spans("k -----begin x\ny"), [(2, 16)]);
        assert_eq!(spans("Bearer a Bearer b"), [(0, 8), (9, 17)]);
        assert!(spans("nothing to see").is_empty());
    }

    proptest::proptest! {
        /// Hostile text never panics the scanner, and its spans are in bounds, sorted and
        /// disjoint, so the body can be rebuilt from them.
        #[test]
        fn spans_are_sorted_disjoint_and_in_bounds(
            s in "(bearer |basic |eyJ|://|:|@|/|-----begin|ghp_|sk-|AKIA|[a-zA-Z0-9 ._=-]|\u{FFFD}){0,64}"
        ) {
            let chars: Vec<char> = s.chars().collect();
            let found = secret_spans(&chars);
            let mut last_end = 0;
            for (n, span) in found.iter().enumerate() {
                proptest::prop_assert!(span.start < span.end && span.end <= chars.len());
                proptest::prop_assert!(n == 0 || span.start > last_end);
                last_end = span.end;
            }
        }
    }
}
