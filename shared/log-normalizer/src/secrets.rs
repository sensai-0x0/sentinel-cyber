//! Credential-shaped text, found anywhere in a string (security review M5, re-review M-2).
//!
//! The scan runs on text that has already been cleaned (controls and invisible characters
//! replaced by U+FFFD, tab/CR/LF by a space), is unanchored and, except where a format fixes the
//! case, case-insensitive. A U+FFFD inside a keyword is skipped, so `Bea<ZWSP>rer` still matches.
//! What it finds:
//!
//! - a named secret: a name holding a [`SECRET_STEMS`] stem (with `_`, `.`, `-` removed, as for
//!   attribute keys) or ending in the word `pass`, `pwd` or `dsn`, then `=`, `=>`, `:` or `:=`
//!   (an optional closing quote and any whitespace before it), any whitespace and an optional
//!   quote, then the value: `password=…`, `Password      : …`, `password => …`, `Password=…;` in a
//!   connection string, `?access_token=…`, `"bearer":"…"`, `X-Api-Key: …`. Only the value is
//!   withheld. A value that is a header scheme
//!   (`Authorization: Token abc`) is withheld with the word after it. A count under a `tokens`
//!   name (`max_tokens=512`) is not a secret;
//! - a long command-line flag naming a secret, then whitespace and the value: `--password …`,
//!   `--api-token '…'` (re-review Low-1). A value that is another long flag is not withheld;
//! - `bearer` or `basic` then whitespace, `%20`, `:` or `=`, then a token (for `basic`, at least 8
//!   base64 characters, so `basic check` is prose, not a credential); `token` then `%20`, `:` or
//!   `=` (not whitespace: `the token expired` is prose);
//! - a JWT: `eyJ<b64url>.<b64url>.` (case-sensitive: the base64 of `{"`);
//! - URL user info: `://<user>@`, `://<user>:<password>@` (the user may be empty), and
//!   `://<user>:<password with / ? #>@`, from the start of the scheme to the end of the URL;
//! - token prefixes at a word start: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`,
//!   `glpat-`, `xox[abposr]-`, `sk_live_`, `rk_live_`, `sk-` followed by 20 or more token
//!   characters, and `npm_`, `hf_` followed by 30 or more; `AKIA`/`ASIA` followed by 16 upper-case
//!   letters or digits and `AIza` followed by 30 or more token characters (case-sensitive);
//! - a PEM header, `-----begin`, in any case: everything after it is withheld.
//!
//! When the caller cut the text (`horizon`), a credential still running at the end of the text is
//! a match (re-review L-1): its end lies past the cut, so the start must not be kept.
//!
//! The work is linear in the length of the text (re-review L-2): each position costs a bounded
//! number of steps, the runs a failed check would rescan from every position (base64url runs,
//! the next `/`, `@`, `:` or space) are computed once, and a successful check moves the scan past
//! what it read. Hand-written scanners rather than a regex engine: no new dependency.

use std::ops::Range;

const REPLACEMENT: char = '\u{FFFD}';

/// Stems that mark a secret, matched as substrings of a name with `.`, `_` and `-` removed, so
/// `accesstoken`, `pass_word`, `api_key` and `session_id` all match. Attribute keys use the same
/// list.
pub(crate) const SECRET_STEMS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "accesskey",
    "signingkey",
    "sessionid",
    "credential",
    "cookie",
    "bearer",
    "authorization",
];

/// Last words of a name that mark a secret in text (`Pwd=` in an ODBC string, `db_pass=`,
/// `dsn=`): too short to match inside words.
const SECRET_LAST_WORDS: &[&str] = &["pass", "pwd", "dsn"];

/// Header schemes: a secret value that is one of these continues with the word after it.
const SCHEMES: &[&str] = &["bearer", "basic", "token", "digest", "negotiate", "ntlm"];

/// The longest name read back from a `=` or `:`.
const MAX_NAME: usize = 64;

/// Token prefixes, ASCII case-insensitive, and the fewest token characters that must follow each.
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
    ("npm_", 30),
    ("hf_", 30),
];

/// The char ranges of `text` that hold a credential, sorted and merged. `horizon`: the caller cut
/// the text, so a credential may run past its end.
pub(crate) fn secret_spans(text: &[char], horizon: bool) -> Vec<Range<usize>> {
    let scanner = Scan::new(text, horizon);
    let mut spans: Vec<Range<usize>> = Vec::new();
    let mut i = 0;
    while i < text.len() {
        step(1);
        match scanner.match_at(i) {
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

struct Scan<'a> {
    text: &'a [char],
    horizon: bool,
    /// For each position, the end of the base64url run starting there.
    b64url_end: Vec<usize>,
    /// The next `/`, `@`, `?`, `#` or whitespace (where URL user info must have ended).
    authority_end: Vec<usize>,
    /// The next `:`.
    next_colon: Vec<usize>,
    /// The next `@` or whitespace.
    next_at: Vec<usize>,
}

impl<'a> Scan<'a> {
    fn new(text: &'a [char], horizon: bool) -> Self {
        Self {
            text,
            horizon,
            b64url_end: next_index(text, |c| !b64url(c)),
            authority_end: next_index(text, |c| {
                matches!(c, '/' | '@' | '?' | '#') || c.is_whitespace()
            }),
            next_colon: next_index(text, |c| c == ':'),
            next_at: next_index(text, |c| c == '@' || c.is_whitespace()),
        }
    }

    fn len(&self) -> usize {
        self.text.len()
    }

    fn at(&self, p: usize) -> Option<char> {
        self.text.get(p).copied()
    }

    /// Whether a run that ended at `end` reached the cut: the credential may go on past it.
    fn cut_at(&self, end: usize) -> bool {
        self.horizon && end >= self.len()
    }

    fn match_at(&self, i: usize) -> Option<Range<usize>> {
        let text = self.text;
        match self.at(i)?.to_ascii_lowercase() {
            'b' | 't' => self.scheme_credential(i),
            'e' => self.jwt(i),
            ':' => self.url_userinfo(i).or_else(|| self.named_secret(i)),
            '=' => self.named_secret(i),
            '-' => keyword(text, i, "-----begin")
                .map(|_| i..text.len())
                .or_else(|| self.cli_flag(i)),
            'a' if word_start(text, i) => self
                .exact_prefix(i, "AKIA", 16, |c| {
                    c.is_ascii_uppercase() || c.is_ascii_digit()
                })
                .or_else(|| {
                    self.exact_prefix(i, "ASIA", 16, |c| {
                        c.is_ascii_uppercase() || c.is_ascii_digit()
                    })
                })
                .or_else(|| self.exact_prefix(i, "AIza", 30, token_char)),
            'g' | 'x' | 's' | 'r' | 'n' | 'h' if word_start(text, i) => self.token_prefix(i),
            _ => None,
        }
    }

    /// `bearer <token>`, `basic <base64>`, `token=<token>`, with `%20`, `:` or `=` as well as
    /// whitespace after `bearer` and `basic`. After `:` or `=` only the token is withheld.
    fn scheme_credential(&self, i: usize) -> Option<Range<usize>> {
        let text = self.text;
        let (word, end) = ["bearer", "basic", "token"]
            .into_iter()
            .find_map(|w| keyword(text, i, w).map(|end| (w, end)))?;
        let (mut j, mut encoded, mut assigned) = (end, false, false);
        loop {
            step(1);
            match self.at(j) {
                Some(c) if c.is_whitespace() || c == REPLACEMENT => j += 1,
                Some(':' | '=') => {
                    assigned = true;
                    j += 1;
                }
                Some('%') if keyword(text, j, "%20").is_some() => {
                    encoded = true;
                    j += 3;
                }
                _ => break,
            }
        }
        if j == end || (word == "token" && !assigned && !encoded) {
            return None; // `bearer` alone, `basically`, `the token expired`
        }
        let start = if assigned { j } else { i };
        if self.cut_at(j) {
            return (start < j).then_some(start..j);
        }
        if word == "basic" {
            let n = run_max(text, j, 8, |c| {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
            });
            if n < 8 && !self.cut_at(j + n) {
                return None;
            }
        }
        let n = run(text, j, value_char);
        (n > 0).then_some(start..j + n)
    }

    /// `eyJ<b64url>.<b64url>.` and the rest of the token.
    fn jwt(&self, i: usize) -> Option<Range<usize>> {
        let mut j = keyword_exact(self.text, i, "eyJ")?;
        for _ in 0..2 {
            let end = self.b64url_end.get(j).copied().unwrap_or(j);
            if self.cut_at(end) {
                return Some(i..end);
            }
            if end == j || self.at(end) != Some('.') {
                return None;
            }
            j = end + 1;
        }
        Some(i..j + run(self.text, j, |c| b64url(c) || matches!(c, '.' | '=')))
    }

    /// `://user@`, `://user:password@` (either may be empty), from the start of the scheme to the
    /// end of the URL.
    fn url_userinfo(&self, i: usize) -> Option<Range<usize>> {
        let text = self.text;
        let k = keyword_exact(text, i, "://")?;
        let stop = self.authority_end.get(k).copied().unwrap_or(k);
        let found = if self.at(stop) == Some('@') {
            stop > k
        } else if self.cut_at(stop) {
            true
        } else {
            // A password holding `/`, `?` or `#`: `[^/@\s]*:[^@\s]*@`.
            let colon = self.next_colon.get(k).copied().unwrap_or(k);
            let at = self.next_at.get(colon).copied().unwrap_or(colon);
            colon < stop && (self.at(at) == Some('@') || self.cut_at(at))
        };
        if !found {
            return None;
        }
        let mut scheme = i;
        while scheme > 0
            && self
                .at(scheme - 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        {
            step(1);
            scheme -= 1;
        }
        Some(scheme..k + run(text, k, |c| !c.is_whitespace()))
    }

    /// `name=value` or `name: value` where the name marks a secret; `i` is the `=` or `:`.
    fn named_secret(&self, i: usize) -> Option<Range<usize>> {
        let text = self.text;
        // Any whitespace before the delimiter (aligned columns). Linear: the run ends at the
        // name, so no other delimiter walks it.
        let mut name_end = i;
        while name_end > 0 && self.at(name_end - 1).is_some_and(char::is_whitespace) {
            step(1);
            name_end -= 1;
        }
        if name_end > 0 && matches!(self.at(name_end - 1), Some('"' | '\'')) {
            name_end -= 1;
        }
        let mut name_start = name_end;
        while name_start > 0
            && name_end - name_start < MAX_NAME
            && self.at(name_start - 1).is_some_and(name_char)
        {
            step(1);
            name_start -= 1;
        }
        let name = text.get(name_start..name_end)?;
        // `=>` (Ruby, PHP, Perl) and `:=` (Go, Pascal) are one delimiter.
        let mut v = i + 1;
        if matches!(
            (self.at(i), self.at(v)),
            (Some('='), Some('>')) | (Some(':'), Some('='))
        ) {
            v += 1;
        }
        if name.is_empty() || !names_a_secret(name, text.get(v..)?) {
            return None;
        }
        self.secret_value(v)
    }

    /// `--name value` where the name marks a secret (a command line); `i` is the first `-`. The
    /// value is withheld; `--name=value` is a [`Self::named_secret`]. A value that is itself a
    /// long flag (`--no-password --verbose`) is not a secret.
    fn cli_flag(&self, i: usize) -> Option<Range<usize>> {
        let text = self.text;
        if self.at(i + 1) != Some('-') || (i > 0 && self.at(i - 1).is_some_and(name_char)) {
            return None;
        }
        let start = i + 2;
        let n = run_max(text, start, MAX_NAME + 1, name_char);
        if n == 0 || n > MAX_NAME {
            return None;
        }
        let name_end = start + n;
        let v = name_end + run(text, name_end, char::is_whitespace);
        if v == name_end || self.at(v) == Some('-') && self.at(v + 1) == Some('-') {
            return None;
        }
        if !names_a_secret(text.get(start..name_end)?, text.get(name_end..)?) {
            return None;
        }
        self.secret_value(v)
    }

    /// The secret value from `v`, after any whitespace: a quoted string, or up to a separator.
    /// A header scheme (`Token abc`) continues with the word after it.
    fn secret_value(&self, v: usize) -> Option<Range<usize>> {
        let text = self.text;
        let mut v = v + run(text, v, char::is_whitespace);
        let quote = self.at(v).filter(|&c| matches!(c, '"' | '\''));
        let end = if let Some(q) = quote {
            v += 1;
            v + run(text, v, |c| c != q)
        } else {
            let end = v + run(text, v, value_char);
            let word: String = text.get(v..end)?.iter().collect();
            let w = end + run(text, end, char::is_whitespace);
            if w > end && SCHEMES.iter().any(|s| word.eq_ignore_ascii_case(s)) {
                // `Authorization: Token abc`: the credential is the word after the scheme.
                w + run(text, w, value_char)
            } else {
                end
            }
        };
        (end > v).then_some(v..end)
    }

    /// A case-sensitive prefix at `i`, then at least `min` characters satisfying `f`.
    fn exact_prefix(
        &self,
        i: usize,
        prefix: &str,
        min: usize,
        f: impl Fn(char) -> bool,
    ) -> Option<Range<usize>> {
        let j = keyword_exact(self.text, i, prefix)?;
        let n = run(self.text, j, f);
        (n >= min || self.cut_at(j + n)).then_some(i..j + n)
    }

    fn token_prefix(&self, i: usize) -> Option<Range<usize>> {
        PREFIXES.iter().find_map(|&(prefix, min)| {
            let j = keyword(self.text, i, prefix)?;
            let n = run(self.text, j, token_char);
            (n >= min || self.cut_at(j + n)).then_some(i..j + n)
        })
    }
}

/// Whether `name` (the characters before a `=` or `:`) names a secret. `rest` is what follows
/// the delimiter: a number under a `tokens` name is a count (`max_tokens=512`), not a token.
fn names_a_secret(name: &[char], rest: &[char]) -> bool {
    let lower: String = name.iter().map(char::to_ascii_lowercase).collect();
    let mut words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if words.contains(&"tokens") && is_count(rest) {
        words.retain(|w| *w != "tokens");
    }
    let joined = words.concat();
    SECRET_STEMS.iter().any(|stem| joined.contains(stem))
        || words.last().is_some_and(|w| SECRET_LAST_WORDS.contains(w))
}

/// Whether the value at the start of `rest` is a number: its digits are read once, and a digit
/// run holds no `=` or `:`, so no later check reads them again.
fn is_count(rest: &[char]) -> bool {
    let v = run(rest, 0, char::is_whitespace);
    let n = run(rest, v, |c| c.is_ascii_digit());
    n > 0 && rest.get(v + n).is_none_or(|&c| !value_char(c))
}

fn b64url(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// A name before `=` or `:`: letters, digits, `_`, `.`, `-`, and U+FFFD (a removed invisible).
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | REPLACEMENT)
}

/// A value: up to whitespace, a quote, or a separator of query strings, connection strings,
/// lists and JSON (`&`, `;`, `,`, `)`, `]`, `}`).
fn value_char(c: char) -> bool {
    !(c.is_whitespace() || matches!(c, '"' | '\'' | '&' | ';' | ',' | ')' | ']' | '}'))
}

/// For each position (and the end), the first index at or after it whose character satisfies
/// `f`, or the length of the text.
fn next_index(text: &[char], f: impl Fn(char) -> bool) -> Vec<usize> {
    step(text.len() + 1);
    let mut out = Vec::with_capacity(text.len() + 1);
    let mut next = text.len();
    out.push(next);
    for (p, &c) in text.iter().enumerate().rev() {
        if f(c) {
            next = p;
        }
        out.push(next);
    }
    out.reverse();
    out
}

/// No letter or digit just before `i`: a prefix inside a word (`task-…`, `risk-…`) is not one.
fn word_start(text: &[char], i: usize) -> bool {
    i == 0 || text.get(i - 1).is_none_or(|c| !c.is_ascii_alphanumeric())
}

/// How many characters from `start` satisfy `f`.
fn run(text: &[char], start: usize, f: impl Fn(char) -> bool) -> usize {
    run_max(text, start, usize::MAX, f)
}

/// How many characters from `start` satisfy `f`, counting at most `max`.
fn run_max(text: &[char], start: usize, max: usize, f: impl Fn(char) -> bool) -> usize {
    let n = text.get(start..).map_or(0, |rest| {
        rest.iter().take(max).take_while(|&&c| f(c)).count()
    });
    step(n + 1);
    n
}

#[cfg(test)]
thread_local! {
    /// Characters examined by the scan, for the linear-work test.
    static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn step(n: usize) {
    #[cfg(test)]
    STEPS.with(|s| s.set(s.get() + n));
    let _ = n;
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
        step(1);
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

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    fn spans(s: &str) -> Vec<(usize, usize)> {
        secret_spans(&chars(s), false)
            .into_iter()
            .map(|r| (r.start, r.end))
            .collect()
    }

    /// `s` with each credential span replaced by `#`.
    fn masked(s: &str, horizon: bool) -> String {
        let text = chars(s);
        let mut out = String::new();
        let mut from = 0;
        for span in secret_spans(&text, horizon) {
            out.extend(text.get(from..span.start).unwrap_or_default());
            out.push('#');
            from = span.end;
        }
        out.extend(text.get(from..).unwrap_or_default());
        out
    }

    #[test]
    fn spans_cover_only_the_credential() {
        assert_eq!(spans("auth Bearer abc rest"), [(5, 15)]);
        assert_eq!(spans("to https://u:xxxx@h.example/p ok"), [(3, 29)]);
        assert_eq!(spans("t=eyJa.eyJb.sig;"), [(2, 15)]);
        assert_eq!(spans("k -----begin x\ny"), [(2, 16)]);
        assert_eq!(spans("Bearer a Bearer b"), [(0, 8), (9, 17)]);
        let unexpected = spans("nothing to see");
        assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    }

    /// Review M-2: secrets named in the text, header schemes after `:`, `=` or `%20`, URLs with
    /// an empty or a lone user, and more token prefixes. Placeholder values only.
    #[test]
    fn named_secrets_schemes_urls_and_prefixes_are_found() {
        let cases = [
            ("password=hunter2 ok", "password=# ok"),
            (
                "Server=db;User Id=sa;Password=hunter2;",
                "Server=db;User Id=sa;Password=#;",
            ),
            ("Pwd=hunter3; DB_PASS = 'x y'", "Pwd=#; DB_PASS = '#'"),
            (
                "/api?access_token=abcdef123456 ok",
                "/api?access_token=# ok",
            ),
            ("/x?token=s3cr3t&page=2", "/x?token=#&page=2"),
            ("X-Api-Key: k1 next", "X-Api-Key: # next"),
            ("pass\u{FFFD}word: k1", "pass\u{FFFD}word: #"),
            ("Authorization: Token abc next", "Authorization: # next"),
            ("Authorization: Bearer abc", "Authorization: #"),
            (
                r#"{"authorization":"Basic ZXhh"}"#,
                r##"{"authorization":"#"}"##,
            ),
            ("h=Bearer%20abc end", "h=# end"),
            (r#"{"bearer":"abc","n":1}"#, r##"{"bearer":"#","n":1}"##),
            ("Basic: ZXhhbXBsZTpleGFtcGxl x", "Basic: # x"),
            ("bearer=abc x", "bearer=# x"),
            ("redis://:pass@cache.example/0 ok", "# ok"),
            ("https://tokenexample@git.example/r ok", "# ok"),
            ("npm_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ok", "# ok"),
            ("hf_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ok", "# ok"),
            ("AIzaxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ok", "# ok"),
            // Re-review Low-1: any whitespace around the delimiter, `=>`, `:=`, long flags.
            ("Password      : hunter2 ok", "Password      : # ok"),
            ("password => hunter2 ok", "password => # ok"),
            ("password := hunter2 ok", "password := # ok"),
            ("password=\u{A0}hunter2 ok", "password=\u{A0}# ok"),
            (
                "password\u{2003}:\u{3000}hunter2 ok",
                "password\u{2003}:\u{3000}# ok",
            ),
            (
                "Authorization:\u{A0}Token\u{A0}abc ok",
                "Authorization:\u{A0}# ok",
            ),
            ("run --password hunter2 ok", "run --password # ok"),
            ("--db-password  'x y' ok", "--db-password  '#' ok"),
            ("--api-token\u{A0}abc ok", "--api-token\u{A0}# ok"),
        ];
        for (text, want) in cases {
            assert_eq!(masked(text, false), want, "{text}");
        }
    }

    /// Prose and counts that look like the rules above are kept.
    #[test]
    fn look_alikes_are_kept() {
        for text in [
            "the token expired",
            "max_tokens=512 input_tokens: 40",
            "token count: 3 tokens",
            "pass_rate=0.9 passed=4",
            "author: someone",
            "https://host.example/path ok",
            "https://host.example/?email=a@b.example ok",
            "hf_model npm_run AIza basically",
            "a=b c:d",
            "--max-tokens 512 --user admin --verbose",
            "--no-password --verbose",
            "a--token x -- password x --password",
            "password => ",
        ] {
            assert_eq!(masked(text, false), text, "{text}");
        }
    }

    /// Review L-1: a credential the caller's cut runs through is withheld to the end when the
    /// text was cut (`horizon`), and kept when the text simply ends there.
    #[test]
    fn a_credential_cut_at_the_horizon_is_withheld() {
        let long = "p".repeat(40);
        for (text, want) in [
            (format!("to https://user:{long}"), "to #"),
            (format!("to https://{long}"), "to #"),
            (format!("t eyJ{long}"), "t #"),
            (format!("t eyJa.{long}"), "t #"),
            ("k AKIAABCD".to_owned(), "k #"),
            ("k sk-abcd".to_owned(), "k #"),
            ("k Basic ZXh".to_owned(), "k #"),
        ] {
            assert_eq!(masked(&text, true), want, "{text}");
            assert_eq!(masked(&text, false), text, "{text}");
        }
    }

    fn steps(text: &str) -> usize {
        let text = chars(text);
        STEPS.with(|s| s.set(0));
        let _ = secret_spans(&text, false);
        STEPS.with(std::cell::Cell::get)
    }

    /// Review L-2: the scan does a bounded amount of work per character, whatever repeats.
    #[test]
    fn scan_work_is_linear_in_the_text() {
        for unit in [
            "eyJ",
            "eyJa.",
            "://a:",
            ":///",
            "a=",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
            "basic\u{FFFD}",
            "bearer\u{FFFD}",
            "token%20",
            "-\u{FFFD}",
            "sk-a",
            "AKIA",
            "x",
            " =",
            "a =>",
            "password ",
            "password :",
            "--",
            "--a ",
            "--password ",
            "--password --",
        ] {
            let small = unit.repeat(1536 / unit.chars().count());
            let large = unit.repeat(8 * 1536 / unit.chars().count());
            let (s, l) = (steps(&small), steps(&large));
            assert!(
                l <= 10 * s.max(1) && l <= 80 * large.chars().count(),
                "{unit:?}: {s} steps for {} chars, {l} for {}",
                small.chars().count(),
                large.chars().count()
            );
        }
    }

    proptest::proptest! {
        /// Hostile text never panics the scanner, and its spans are in bounds, sorted and
        /// disjoint, so the body can be rebuilt from them.
        #[test]
        fn spans_are_sorted_disjoint_and_in_bounds(
            s in "(bearer |basic |token=|Authorization: |password=|\"|eyJ|://|:|=|@|/|%20|-----begin|ghp_|sk-|AKIA|AIza|npm_|[a-zA-Z0-9 ._=-]|\u{FFFD}){0,64}",
            horizon in proptest::bool::ANY,
        ) {
            let chars: Vec<char> = s.chars().collect();
            let found = secret_spans(&chars, horizon);
            let mut last_end = 0;
            for (n, span) in found.iter().enumerate() {
                proptest::prop_assert!(span.start < span.end && span.end <= chars.len());
                proptest::prop_assert!(n == 0 || span.start > last_end);
                last_end = span.end;
            }
        }
    }
}
