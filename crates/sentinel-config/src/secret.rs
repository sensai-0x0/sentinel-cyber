//! Secrets from files (ADR 0015 §4, Amendment 1 A1.2), and the redacting [`Secret`].
//!
//! Every check runs on one open handle, so a symlink swap, a FIFO or `/dev/zero` can neither hang
//! startup nor slip past a check:
//! 1. the path does not resolve under `restricted_ground_truth`, and is absolute;
//! 2. it is opened once, `O_RDONLY | O_NONBLOCK | O_CLOEXEC`, following symlinks;
//! 3. `fstat` on the handle: the same file (device and inode) that step 1 resolved and checked, so
//!    a link swapped between the check and the open is refused; a regular file; in `test` and
//!    `prod` no world bits, no group write, and owned by root or the effective uid;
//! 4. at most 65 537 bytes are read, and more than 64 KiB is refused;
//! 5. the content is UTF-8, non-empty after one trailing newline is stripped, with no NUL or other
//!    control character.
//!
//! The file system sits behind [`FileOpener`], so the parity vectors can supply fake metadata.

use std::fmt;
use std::io;
use std::path::{Component, Path};

use crate::profile::Environment;

/// The largest secret accepted, in bytes (64 KiB). One more byte is read to detect a larger file.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// The directory no service but the simulator and the harness may read (invariant 10).
pub const RESTRICTED_DIR: &str = "restricted_ground_truth";

/// A secret value. It has no `Display`, its `Debug` prints `Secret(<redacted>)`, and it is never
/// serialised: read it with [`Secret::expose`] where it is used, and nowhere else.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub(crate) const fn new(value: String) -> Self {
        Self(value)
    }

    /// The value, for the one call that needs it (a client constructor). Never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// What `fstat` says about the opened file, after symlinks were followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileKind {
    Regular,
    Directory,
    Fifo,
    CharDevice,
    BlockDevice,
    Socket,
    Other,
}

/// Who owns the opened file, relative to this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOwner {
    Root,
    EffectiveUid,
    Other,
}

/// A file's identity: device and inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

/// What resolving a path found, before it is opened: whether it lies under
/// `restricted_ground_truth` once symlinks are followed, and which file it named then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Resolved {
    pub under_restricted: bool,
    /// `None` when the path did not resolve to an existing file.
    pub id: Option<FileId>,
}

/// The `fstat` facts the checks need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub id: FileId,
    pub kind: FileKind,
    /// The permission bits (`0o777` mask).
    pub mode: u32,
    pub owner: FileOwner,
}

/// One open handle. Every check after the open runs on it.
pub trait OpenedFile: fmt::Debug {
    /// `fstat` on the handle.
    fn stat(&self) -> io::Result<FileStat>;
    /// Read until end of file or `limit` bytes, whichever comes first.
    fn read_at_most(&mut self, limit: usize) -> io::Result<Vec<u8>>;
}

/// Opens files for the secret reader and the path checks.
pub trait FileOpener {
    /// Open `path` once, read-only, non-blocking, close-on-exec, following symlinks.
    fn open(&self, path: &Path) -> io::Result<Box<dyn OpenedFile + '_>>;
    /// Resolve `path` with symlinks followed: whether it lies under `restricted_ground_truth`, and
    /// the identity of the file it names. The lexical check of the path as given is the caller's.
    fn resolve(&self, path: &Path) -> Resolved;
}

/// Why a secret file was refused. Never holds the content.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretFileError {
    #[error("the path is not absolute")]
    NotAbsolute,
    #[error("the path resolves under restricted_ground_truth")]
    Restricted,
    #[error("the file cannot be opened: {0}")]
    Open(#[source] io::Error),
    #[error("the file cannot be inspected or read: {0}")]
    Io(#[source] io::Error),
    #[error(
        "the opened file is not the one whose path was checked (swapped between check and open)"
    )]
    Swapped,
    #[error("not a regular file ({0:?})")]
    NotRegular(FileKind),
    #[error("the file has world bits or group write")]
    Mode,
    #[error("the file is owned by neither root nor the effective uid")]
    Owner,
    #[error("the file is larger than 64 KiB")]
    TooLarge,
    #[error("the content is not UTF-8")]
    NotUtf8,
    #[error("the content holds a NUL or another control character")]
    Control,
    #[error("the content is empty")]
    Empty,
}

/// Whether `path` names, or resolves to, something under `restricted_ground_truth`.
pub fn is_restricted(opener: &dyn FileOpener, path: &Path) -> bool {
    lexically_restricted(path) || opener.resolve(path).under_restricted
}

/// Resolve and check `path`, then open it and confirm on the handle that it is the file that was
/// checked (`Swapped` otherwise).
fn open_checked<'o>(
    opener: &'o dyn FileOpener,
    path: &Path,
) -> Result<(Box<dyn OpenedFile + 'o>, FileStat), SecretFileError> {
    let resolved = opener.resolve(path);
    if lexically_restricted(path) || resolved.under_restricted {
        return Err(SecretFileError::Restricted);
    }
    if !path.is_absolute() {
        return Err(SecretFileError::NotAbsolute);
    }
    let file = opener.open(path).map_err(SecretFileError::Open)?;
    let stat = file.stat().map_err(SecretFileError::Io)?;
    if resolved.id != Some(stat.id) {
        return Err(SecretFileError::Swapped);
    }
    Ok((file, stat))
}

pub(crate) fn lexically_restricted(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(part) if part == RESTRICTED_DIR))
}

/// Read one secret file with every check of ADR 0015 §4. Mode and owner are checked in `test` and
/// `prod` (Amendment 1); kind, size and content in every environment.
pub fn read_secret_file(
    opener: &dyn FileOpener,
    path: &Path,
    env: Environment,
) -> Result<Secret, SecretFileError> {
    let (mut file, stat) = open_checked(opener, path)?;
    if stat.kind != FileKind::Regular {
        return Err(SecretFileError::NotRegular(stat.kind));
    }
    if !matches!(env, Environment::Dev) {
        // No world bits (0o007) and no group write (0o020).
        if stat.mode & 0o027 != 0 {
            return Err(SecretFileError::Mode);
        }
        if stat.owner == FileOwner::Other {
            return Err(SecretFileError::Owner);
        }
    }
    let bytes = file
        .read_at_most(MAX_SECRET_BYTES + 1)
        .map_err(SecretFileError::Io)?;
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(SecretFileError::TooLarge);
    }
    let text = String::from_utf8(bytes).map_err(|_| SecretFileError::NotUtf8)?;
    secret_from_text(text)
}

fn secret_from_text(mut text: String) -> Result<Secret, SecretFileError> {
    if text.ends_with('\n') {
        text.pop();
    }
    if text.is_empty() {
        return Err(SecretFileError::Empty);
    }
    if text.chars().any(|c| c.is_ascii_control()) {
        return Err(SecretFileError::Control);
    }
    Ok(Secret::new(text))
}

/// Whether a CA path names a regular file that is neither group- nor world-writable (ADR 0015 §3).
/// Opened and checked on one handle, without reading; the handle must be the file that was resolved.
pub(crate) fn ca_file_is_safe(opener: &dyn FileOpener, path: &Path) -> bool {
    open_checked(opener, path)
        .is_ok_and(|(_, stat)| stat.kind == FileKind::Regular && stat.mode & 0o022 == 0)
}

/// The real file system.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsFileOpener;

#[cfg(unix)]
mod os {
    use std::fs::File;
    use std::io::{self, Read as _};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    use std::path::Path;

    use rustix::fs::{Mode, OFlags};

    use super::{
        FileId, FileKind, FileOpener, FileOwner, FileStat, OpenedFile, OsFileOpener, Resolved,
    };

    impl FileOpener for OsFileOpener {
        fn open(&self, path: &Path) -> io::Result<Box<dyn OpenedFile + '_>> {
            // O_NONBLOCK: opening a FIFO with no writer returns at once instead of blocking, and
            // fstat then refuses it before any read.
            let fd = rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            Ok(Box::new(OsFile(File::from(fd))))
        }

        fn resolve(&self, path: &Path) -> Resolved {
            let Ok(real) = std::fs::canonicalize(path) else {
                return Resolved::default();
            };
            Resolved {
                under_restricted: super::lexically_restricted(&real),
                id: std::fs::metadata(&real).ok().map(|m| FileId {
                    dev: m.dev(),
                    ino: m.ino(),
                }),
            }
        }
    }

    #[derive(Debug)]
    struct OsFile(File);

    impl OpenedFile for OsFile {
        fn stat(&self) -> io::Result<FileStat> {
            // File::metadata is fstat on this handle, not a second lookup of the path.
            let meta = self.0.metadata()?;
            let t = meta.file_type();
            let kind = if t.is_file() {
                FileKind::Regular
            } else if t.is_dir() {
                FileKind::Directory
            } else if t.is_fifo() {
                FileKind::Fifo
            } else if t.is_char_device() {
                FileKind::CharDevice
            } else if t.is_block_device() {
                FileKind::BlockDevice
            } else if t.is_socket() {
                FileKind::Socket
            } else {
                FileKind::Other
            };
            let uid = meta.uid();
            let owner = if uid == 0 {
                FileOwner::Root
            } else if uid == rustix::process::geteuid().as_raw() {
                FileOwner::EffectiveUid
            } else {
                FileOwner::Other
            };
            Ok(FileStat {
                id: FileId {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
                kind,
                mode: meta.mode() & 0o777,
                owner,
            })
        }

        fn read_at_most(&mut self, limit: usize) -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            let limit = u64::try_from(limit).unwrap_or(u64::MAX);
            (&mut self.0).take(limit).read_to_end(&mut bytes)?;
            Ok(bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_rules() {
        assert_eq!(secret_from_text("abc\n".into()).unwrap().expose(), "abc");
        assert!(matches!(
            secret_from_text("\n".into()),
            Err(SecretFileError::Empty)
        ));
        assert!(matches!(
            secret_from_text(String::new()),
            Err(SecretFileError::Empty)
        ));
        assert!(matches!(
            secret_from_text("a\0b".into()),
            Err(SecretFileError::Control)
        ));
        assert!(matches!(
            secret_from_text("a\r\n".into()),
            Err(SecretFileError::Control)
        ));
        assert!(matches!(
            secret_from_text("a\n\n".into()),
            Err(SecretFileError::Control)
        ));
    }

    #[test]
    fn restricted_is_a_whole_path_component() {
        assert!(lexically_restricted(Path::new(
            "/data/restricted_ground_truth/x"
        )));
        assert!(!lexically_restricted(Path::new(
            "/data/restricted_ground_truth_old/x"
        )));
    }

    #[test]
    fn a_secret_never_prints_its_value() {
        let s = Secret::new("marker-value".into());
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
    }
}
