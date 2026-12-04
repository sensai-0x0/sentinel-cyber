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

/// `hay` contains `needle` after both are folded byte by byte with `fold`.
pub(crate) fn contains_folded(hay: &str, needle: &str, fold: fn(u8) -> u8) -> bool {
    let n = needle.as_bytes();
    n.is_empty()
        || hay
            .as_bytes()
            .windows(n.len())
            .any(|w| w.iter().zip(n).all(|(a, b)| fold(*a) == fold(*b)))
}

/// Path folding: ASCII lower case, and `/` read as `\`, so `C:/Windows/Temp` matches `\temp\`.
pub(crate) fn fold_path(b: u8) -> u8 {
    if b == b'/' {
        b'\\'
    } else {
        b.to_ascii_lowercase()
    }
}

/// Word folding: ASCII lower case, and `-`, `_` and `/` read as a space, so vendor spellings of one
/// category (`online-storage`, `FILE_HOST`, `File Storage/Sharing`) match one literal.
pub(crate) fn fold_words(b: u8) -> u8 {
    match b {
        b'-' | b'_' | b'/' => b' ',
        _ => b.to_ascii_lowercase(),
    }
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
        assert!(contains_folded(
            "C:/Windows/TEMP/x.exe",
            "\\temp\\",
            fold_path
        ));
        assert!(contains_folded(
            "online-storage-and-backup",
            "online storage",
            fold_words
        ));
        assert!(contains_folded("FILE_HOST", "file host", fold_words));
        assert!(!contains_folded("filehost", "file host", fold_words));
    }
}
