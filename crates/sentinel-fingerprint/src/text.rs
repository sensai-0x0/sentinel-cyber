//! Allocation-free ASCII case-insensitive text tests for the per-event path (rules/performance.md:
//! no `to_lowercase` per event). Every literal the stubs compare against is ASCII; non-ASCII input
//! simply fails to match it.

/// `a` equals `b`, ignoring ASCII case.
pub(crate) fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// `hay` ends with `needle`, ignoring ASCII case.
pub(crate) fn ends_with_ci(hay: &str, needle: &str) -> bool {
    hay.len() >= needle.len()
        && hay
            .as_bytes()
            .get(hay.len() - needle.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(needle.as_bytes()))
}

/// `hay` contains `needle`, ignoring ASCII case.
pub(crate) fn contains_ci(hay: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    n.is_empty()
        || hay
            .as_bytes()
            .windows(n.len())
            .any(|w| w.eq_ignore_ascii_case(n))
}

/// The last segment of a Windows or POSIX path.
pub(crate) fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(eq_ci("LSASS.EXE", "lsass.exe"));
        assert!(ends_with_ci("C:\\X\\Setup.EXE", ".exe"));
        assert!(!ends_with_ci("e", ".exe"));
        assert!(contains_ci("C:\\Users\\Public\\a.exe", "\\users\\public\\"));
        assert!(!contains_ci("abc", "abcd"));
        assert_eq!(basename("C:\\Windows\\System32\\lsass.exe"), "lsass.exe");
        assert_eq!(basename("/usr/bin/git"), "git");
        assert_eq!(basename("plain"), "plain");
    }
}
