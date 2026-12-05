//! The secret reader against the real file system (ADR 0015 §4, plan 0008 C3): a FIFO, a character
//! device, a symlink swapped to either, an oversized file, a loose mode and a foreign owner are each
//! refused, and none of them can hang startup. Every case runs under a timeout guard.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]
#![cfg(unix)]

use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sentinel_config::{
    Environment, FileOpener, FileOwner, FileStat, Input, OpenedFile, OsFileOpener, Registry,
    Resolved, SecretFileError, Service, Snapshot, evaluate, read_secret_file,
};

const GUARD: Duration = Duration::from_secs(10);

/// Runs `f` on its own thread and fails the test if it has not returned within the guard, so a
/// reader that blocks on a FIFO or streams /dev/zero fails rather than hangs the suite. (Polls the
/// join handle: the workspace allows no std channel, rules/rust.md.)
fn guarded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let handle = thread::spawn(f);
    let deadline = Instant::now() + GUARD;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the secret reader did not return within the timeout guard"
        );
        thread::sleep(Duration::from_millis(5));
    }
    handle.join().expect("the guarded call panicked")
}

fn scratch() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "secret-files-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    // A previous case may have left it read-only.
    let _ = fs::remove_file(path);
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo failed");
}

fn read(path: PathBuf, env: Environment) -> Result<String, SecretFileError> {
    guarded(move || read_secret_file(&OsFileOpener, &path, env).map(|s| s.expose().to_owned()))
}

#[test]
fn a_regular_private_file_is_read_and_one_newline_stripped() {
    let dir = scratch();
    let path = dir.join("token");
    // Only one trailing newline is stripped; a second is a control character, so it is refused.
    write(&path, b"placeholder-not-a-secret\n\n", 0o600);
    assert!(matches!(
        read(path.clone(), Environment::Prod),
        Err(SecretFileError::Control)
    ));
    write(&path, b"placeholder-not-a-secret\n", 0o400);
    assert_eq!(
        read(path, Environment::Prod).unwrap(),
        "placeholder-not-a-secret"
    );
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let dir = scratch();
    let path = dir.join("fifo");
    mkfifo(&path);
    for env in [Environment::Dev, Environment::Test, Environment::Prod] {
        assert!(matches!(
            read(path.clone(), env),
            Err(SecretFileError::NotRegular(_))
        ));
    }
}

#[test]
fn a_character_device_is_refused_without_reading_it() {
    assert!(matches!(
        read(PathBuf::from("/dev/zero"), Environment::Dev),
        Err(SecretFileError::NotRegular(_))
    ));
}

#[test]
fn a_directory_and_a_missing_path_are_refused() {
    let dir = scratch();
    assert!(matches!(
        read(dir.clone(), Environment::Dev),
        Err(SecretFileError::NotRegular(_))
    ));
    assert!(matches!(
        read(dir.join("absent"), Environment::Dev),
        Err(SecretFileError::Open(_))
    ));
}

#[test]
fn a_relative_path_is_refused() {
    assert!(matches!(
        read(PathBuf::from("run/secrets/token"), Environment::Dev),
        Err(SecretFileError::NotAbsolute)
    ));
}

#[test]
fn a_symlink_is_followed_and_what_it_opened_is_checked() {
    let dir = scratch();
    let good = dir.join("good");
    write(&good, b"placeholder\n", 0o400);
    let link = dir.join("link");
    symlink(&good, &link).unwrap();
    assert_eq!(
        read(link.clone(), Environment::Prod).unwrap(),
        "placeholder"
    );

    // Swap the link to a FIFO, then to /dev/zero: each is refused on the handle, without blocking.
    let fifo = dir.join("fifo");
    mkfifo(&fifo);
    for target in [fifo.as_path(), Path::new("/dev/zero")] {
        let next = dir.join("link.next");
        let _ = fs::remove_file(&next);
        symlink(target, &next).unwrap();
        fs::rename(&next, &link).unwrap();
        assert!(matches!(
            read(link.clone(), Environment::Prod),
            Err(SecretFileError::NotRegular(_))
        ));
    }
}

#[test]
fn more_than_64_kib_is_refused_and_exactly_64_kib_accepted() {
    let dir = scratch();
    let path = dir.join("big");
    write(&path, &vec![b'a'; 65_537], 0o400);
    assert!(matches!(
        read(path.clone(), Environment::Dev),
        Err(SecretFileError::TooLarge)
    ));
    write(&path, &vec![b'a'; 65_536], 0o400);
    assert_eq!(read(path, Environment::Dev).unwrap().len(), 65_536);
}

#[test]
fn a_world_readable_or_group_writable_file_is_refused_in_test_and_prod_only() {
    let dir = scratch();
    let path = dir.join("loose");
    for mode in [0o644, 0o604, 0o620] {
        write(&path, b"placeholder\n", mode);
        for env in [Environment::Test, Environment::Prod] {
            assert!(
                matches!(read(path.clone(), env), Err(SecretFileError::Mode)),
                "{mode:o} in {env:?}"
            );
        }
        assert_eq!(read(path.clone(), Environment::Dev).unwrap(), "placeholder");
    }
}

/// The real opener with the owner replaced: the test cannot chown to a foreign uid without root.
#[derive(Debug)]
struct ForeignOwner;

impl FileOpener for ForeignOwner {
    fn open(&self, path: &Path) -> io::Result<Box<dyn OpenedFile + '_>> {
        Ok(Box::new(Foreign(OsFileOpener.open(path)?)))
    }

    fn resolve(&self, path: &Path) -> Resolved {
        OsFileOpener.resolve(path)
    }
}

struct Foreign<'a>(Box<dyn OpenedFile + 'a>);

impl std::fmt::Debug for Foreign<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Foreign")
    }
}

impl OpenedFile for Foreign<'_> {
    fn stat(&self) -> io::Result<FileStat> {
        let stat = self.0.stat()?;
        Ok(FileStat {
            owner: FileOwner::Other,
            ..stat
        })
    }

    fn read_at_most(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        self.0.read_at_most(limit)
    }
}

#[test]
fn a_foreign_owner_is_refused_in_test_and_prod_only() {
    let dir = scratch();
    let path = dir.join("foreign");
    write(&path, b"placeholder\n", 0o400);
    for env in [Environment::Test, Environment::Prod] {
        let p = path.clone();
        let got = guarded(move || read_secret_file(&ForeignOwner, &p, env).map(|_| ()));
        assert!(matches!(got, Err(SecretFileError::Owner)), "{env:?}");
    }
    let p = path.clone();
    assert!(guarded(move || read_secret_file(&ForeignOwner, &p, Environment::Dev)).is_ok());
}

#[test]
fn a_path_under_restricted_ground_truth_is_refused_before_it_is_opened() {
    let dir = scratch();
    let restricted = dir.join("restricted_ground_truth");
    fs::create_dir_all(&restricted).unwrap();
    let path = restricted.join("labels");
    write(&path, b"placeholder\n", 0o400);
    assert!(matches!(
        read(path.clone(), Environment::Dev),
        Err(SecretFileError::Restricted)
    ));
    // A symlink from an innocent name into it resolves there, and is refused too.
    let link = dir.join("innocent");
    symlink(&path, &link).unwrap();
    assert!(matches!(
        read(link, Environment::Dev),
        Err(SecretFileError::Restricted)
    ));
}

#[test]
fn an_evaluation_with_a_fifo_secret_reports_secret_file_unsafe_without_hanging() {
    let dir = scratch();
    let fifo = dir.join("token");
    mkfifo(&fifo);
    let fifo = fifo.to_str().unwrap().to_owned();
    let evaluation = guarded(move || {
        let registry = Registry::embedded().unwrap();
        let snapshot = Snapshot::from_pairs(
            [
                (registry.environment_flag().to_owned(), "dev".to_owned()),
                ("OPENCTI_TOKEN_FILE".to_owned(), fifo),
            ],
            true,
        );
        let input = Input::new(Service::SentinelCti, &snapshot, &OsFileOpener);
        evaluate(registry, &input)
            .findings()
            .iter()
            .map(|f| {
                let (l, c, n, _) = f.as_tuple();
                format!("{l} {c} {n}")
            })
            .collect::<Vec<_>>()
    });
    assert!(
        evaluation.contains(&"error secret_file_unsafe OPENCTI_TOKEN".to_owned()),
        "{evaluation:?}"
    );
}

/// The real opener, with the link swapped after `resolve` and before `open`: what is resolved and
/// checked is `checked`, what is opened is `swapped_in`. The race the identity check closes.
#[derive(Debug, Clone)]
struct SwapBetweenCheckAndOpen {
    checked: PathBuf,
    swapped_in: PathBuf,
}

impl FileOpener for SwapBetweenCheckAndOpen {
    fn open(&self, _path: &Path) -> io::Result<Box<dyn OpenedFile + '_>> {
        OsFileOpener.open(&self.swapped_in)
    }

    fn resolve(&self, _path: &Path) -> Resolved {
        OsFileOpener.resolve(&self.checked)
    }
}

#[test]
fn a_link_swapped_between_check_and_open_is_refused() {
    let dir = scratch();
    let checked = dir.join("innocent");
    write(&checked, b"placeholder\n", 0o400);
    // Swapped to another regular, private file: every other check would pass.
    let restricted = dir.join("restricted_ground_truth");
    fs::create_dir_all(&restricted).unwrap();
    let swapped_in = restricted.join("labels");
    write(&swapped_in, b"label-material\n", 0o400);
    let opener = SwapBetweenCheckAndOpen {
        checked: checked.clone(),
        swapped_in,
    };
    for env in [Environment::Dev, Environment::Prod] {
        let p = checked.clone();
        let opener = opener.clone();
        let got = guarded(move || read_secret_file(&opener, &p, env).map(|_| ()));
        assert!(matches!(got, Err(SecretFileError::Swapped)), "{env:?}");
    }
    // Unswapped, the same file reads.
    let p = checked.clone();
    assert!(guarded(move || read_secret_file(&OsFileOpener, &p, Environment::Prod)).is_ok());
}

#[test]
fn a_swap_is_secret_file_unsafe_in_an_evaluation() {
    let dir = scratch();
    let checked = dir.join("token");
    write(&checked, b"placeholder\n", 0o400);
    let swapped_in = dir.join("other");
    write(&swapped_in, b"other\n", 0o400);
    let path = checked.to_str().unwrap().to_owned();
    let found = guarded(move || {
        let registry = Registry::embedded().unwrap();
        let opener = SwapBetweenCheckAndOpen {
            checked,
            swapped_in,
        };
        let snapshot = Snapshot::from_pairs(
            [
                (registry.environment_flag().to_owned(), "dev".to_owned()),
                ("OPENCTI_TOKEN_FILE".to_owned(), path),
            ],
            true,
        );
        evaluate(
            registry,
            &Input::new(Service::SentinelCti, &snapshot, &opener),
        )
        .findings()
        .iter()
        .map(|f| f.as_tuple().1.to_owned() + " " + f.as_tuple().2)
        .collect::<Vec<_>>()
    });
    assert!(
        found.contains(&"secret_file_unsafe OPENCTI_TOKEN".to_owned()),
        "{found:?}"
    );
}
