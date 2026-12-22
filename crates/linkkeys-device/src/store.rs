//! The enrollment store: one directory per OS user.
//!
//! Each enrollment is one subdirectory, `<domain>_<account id>`, with these
//! files:
//!
//! | File | Contents |
//! | --- | --- |
//! | `enrollment.cbor` | The signed enrollment record, CBOR, as the home domain returned it. |
//! | `device.key` | The private key (see `key.rs`), encrypted or not. |
//! | `device.txt` | The public data as text, for people to read. The store does not read it. |
//! | `label.txt` | Optional. A private label. It never goes to the home domain. |
//!
//! On Unix, directories have mode 0700 and files 0600. They get these modes
//! when they are made, so there is no time when other users can read them.
//! The store refuses a directory or file that other users can read or change.
//! On other platforms the store does not check permissions; the default
//! location is in the profile of the user.
//!
//! An enrollment is written in a staging directory (each file is synced),
//! then the staging directory is renamed to its final name. So an enrollment
//! is on disk completely or not at all. A removal renames the directory away
//! first, then deletes it.

use crate::client::UnlockedDevice;
use crate::key;
use crate::Error;
use liblinkkeys::generated::types::{
    DeviceEnrollment, DeviceKeyProtection, KeyAlgorithm, SignedDeviceEnrollment,
};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use time::OffsetDateTime;

/// Environment variable that sets the store directory.
pub const DEVICE_DIR_ENV: &str = "LINKKEYS_DEVICE_DIR";

const RECORD_FILE: &str = "enrollment.cbor";
const KEY_FILE: &str = "device.key";
const PUBLIC_FILE: &str = "device.txt";
const LABEL_FILE: &str = "label.txt";

const STAGING_PREFIX: &str = ".staging-";
const REMOVING_PREFIX: &str = ".removing-";

/// A staging or removal directory older than this is from a process that
/// stopped. The store deletes it when it opens.
const STALE_SECONDS: u64 = 3600;

/// The longest account id that the store accepts.
const MAX_ACCOUNT_ID_LEN: usize = 128;

/// Normalize a domain name: lower case, no trailing dot. Refuses a name that
/// is not a DNS host name. The result is safe as part of a file name.
pub fn normalize_domain(domain: &str) -> Result<String, Error> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if d.is_empty() || d.len() > 253 || !d.split('.').all(label_ok) {
        return Err(Error::InvalidDomain(domain.to_string()));
    }
    Ok(d)
}

/// An account id is safe as part of a file name.
fn account_id_ok(account_id: &str) -> bool {
    !account_id.is_empty()
        && account_id.len() <= MAX_ACCOUNT_ID_LEN
        && account_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn entry_name(domain: &str, account_id: &str) -> String {
    format!("{domain}_{account_id}")
}

fn io_error(what: &str, path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        what: what.to_string(),
        path: path.to_path_buf(),
        source,
    }
}

fn corrupt(path: &Path, reason: impl Into<String>) -> Error {
    Error::CorruptStore {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// A name that no other staging or removal directory has.
fn unique_name(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}{}-{nanos}-{n}", std::process::id())
}

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

/// Refuse a directory or file that other users can read or change.
#[cfg(unix)]
fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Error::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path, _meta: &fs::Metadata) -> Result<(), Error> {
    Ok(())
}

/// Make one directory with mode 0700. It must not exist.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Write a new file with mode 0600 and sync it. The file must not exist.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| io_error("create", path, e))?;
    file.write_all(bytes)
        .map_err(|e| io_error("write", path, e))?;
    file.sync_all().map_err(|e| io_error("sync", path, e))
}

/// Sync a directory, so that a rename in it is on disk. Only on Unix; other
/// platforms cannot open a directory as a file.
fn sync_dir(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        fs::File::open(path)
            .and_then(|d| d.sync_all())
            .map_err(|e| io_error("sync", path, e))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Read a file of an enrollment. It must be a regular file (not a link) that
/// only the owner can read.
fn read_private_file(path: &Path) -> Result<Vec<u8>, Error> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_error("read", path, e))?;
    if !meta.file_type().is_file() {
        return Err(corrupt(path, "not a regular file"));
    }
    check_private(path, &meta)?;
    fs::read(path).map_err(|e| io_error("read", path, e))
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// The enrollment store of one OS user.
#[derive(Debug, Clone)]
pub struct DeviceStore {
    root: PathBuf,
}

/// The files of a new enrollment, ready to save.
pub(crate) struct NewEnrollmentFiles<'a> {
    pub domain: &'a str,
    pub account_id: &'a str,
    pub record: &'a [u8],
    pub key_file: &'a [u8],
    pub public_text: String,
    pub label: Option<&'a str>,
}

pub(crate) enum SaveOutcome {
    Saved(Box<Enrollment>),
    /// The store already has an enrollment for this domain and account.
    Exists,
}

impl DeviceStore {
    /// The default store location of this platform:
    ///
    /// - Linux and other Unix: `$XDG_CONFIG_HOME/linkkeys/devices`, or
    ///   `$HOME/.config/linkkeys/devices`.
    /// - macOS: `$HOME/Library/Application Support/linkkeys/devices`.
    /// - Windows: `%APPDATA%\linkkeys\devices`.
    pub fn default_path() -> Result<PathBuf, Error> {
        let non_empty = |name: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        #[cfg(windows)]
        let base = non_empty("APPDATA");
        #[cfg(target_os = "macos")]
        let base = non_empty("HOME").map(|h| h.join("Library").join("Application Support"));
        #[cfg(all(not(windows), not(target_os = "macos")))]
        let base = non_empty("XDG_CONFIG_HOME")
            .filter(|p| p.is_absolute())
            .or_else(|| non_empty("HOME").map(|h| h.join(".config")));
        base.map(|b| b.join("linkkeys").join("devices"))
            .ok_or(Error::NoStoreLocation)
    }

    /// Open the store at `$LINKKEYS_DEVICE_DIR` when it is set, else at
    /// [`Self::default_path`].
    pub fn open_default() -> Result<Self, Error> {
        match std::env::var_os(DEVICE_DIR_ENV).filter(|v| !v.is_empty()) {
            Some(dir) => Self::open(dir),
            None => Self::open(Self::default_path()?),
        }
    }

    /// Open the store at `root`. Makes the directory (mode 0700) when it does
    /// not exist. Refuses a directory that other users can read or change.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, Error> {
        let root = root.into();
        match fs::metadata(&root) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(corrupt(&root, "not a directory"));
                }
                check_private(&root, &meta)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)
                        .map_err(|e| io_error("create directory", parent, e))?;
                }
                match create_private_dir(&root) {
                    Ok(()) => {}
                    // Another process made it at the same time.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = fs::metadata(&root).map_err(|e| io_error("read", &root, e))?;
                        check_private(&root, &meta)?;
                    }
                    Err(e) => return Err(io_error("create directory", &root, e)),
                }
            }
            Err(e) => return Err(io_error("read", &root, e)),
        }
        let store = Self { root };
        store.remove_stale_work_dirs();
        Ok(store)
    }

    /// The store directory.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Each enrollment in the store, sorted by domain, then account id.
    /// Refuses the whole store when one enrollment is not valid, so that a
    /// problem is not hidden.
    pub fn list(&self) -> Result<Vec<Enrollment>, Error> {
        let mut out = Vec::new();
        let entries = fs::read_dir(&self.root).map_err(|e| io_error("read", &self.root, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| io_error("read", &self.root, e))?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            out.push(self.load(&entry.path())?);
        }
        out.sort_by(|a, b| (a.domain(), a.account_id()).cmp(&(b.domain(), b.account_id())));
        Ok(out)
    }

    /// The enrollments for one domain.
    pub fn list_for_domain(&self, domain: &str) -> Result<Vec<Enrollment>, Error> {
        let domain = normalize_domain(domain)?;
        Ok(self
            .list()?
            .into_iter()
            .filter(|e| e.domain == domain)
            .collect())
    }

    /// The enrollment for `domain` and `account_id`.
    pub fn get(&self, domain: &str, account_id: &str) -> Result<Enrollment, Error> {
        let domain = normalize_domain(domain)?;
        let not_found = || Error::NotFound {
            domain: domain.clone(),
            account_id: account_id.to_string(),
        };
        if !account_id_ok(account_id) {
            return Err(not_found());
        }
        let dir = self.root.join(entry_name(&domain, account_id));
        match fs::symlink_metadata(&dir) {
            Ok(_) => self.load(&dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(not_found()),
            Err(e) => Err(io_error("read", &dir, e)),
        }
    }

    /// Delete the local files of an enrollment. This does not end the
    /// enrollment at the home domain.
    pub fn remove(&self, domain: &str, account_id: &str) -> Result<(), Error> {
        let enrollment = self.get(domain, account_id)?;
        self.remove_dir(&enrollment.dir)
    }

    pub(crate) fn remove_dir(&self, dir: &Path) -> Result<(), Error> {
        let away = self.root.join(unique_name(REMOVING_PREFIX));
        fs::rename(dir, &away).map_err(|e| io_error("remove", dir, e))?;
        sync_dir(&self.root)?;
        fs::remove_dir_all(&away).map_err(|e| io_error("remove", &away, e))
    }

    /// Save a new enrollment: all files or none.
    pub(crate) fn save(&self, files: NewEnrollmentFiles<'_>) -> Result<SaveOutcome, Error> {
        let final_dir = self.root.join(entry_name(files.domain, files.account_id));
        if fs::symlink_metadata(&final_dir).is_ok() {
            return Ok(SaveOutcome::Exists);
        }
        let staging = self.root.join(unique_name(STAGING_PREFIX));
        create_private_dir(&staging).map_err(|e| io_error("create directory", &staging, e))?;
        let written = (|| {
            write_new_file(&staging.join(RECORD_FILE), files.record)?;
            write_new_file(&staging.join(KEY_FILE), files.key_file)?;
            write_new_file(&staging.join(PUBLIC_FILE), files.public_text.as_bytes())?;
            if let Some(label) = files.label {
                write_new_file(&staging.join(LABEL_FILE), label.as_bytes())?;
            }
            sync_dir(&staging)
        })();
        if let Err(e) = written {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        // `rename` does not replace a directory that has files. A final
        // directory that another process made since the check above makes it
        // fail.
        if let Err(e) = fs::rename(&staging, &final_dir) {
            let _ = fs::remove_dir_all(&staging);
            if fs::symlink_metadata(&final_dir).is_ok() {
                return Ok(SaveOutcome::Exists);
            }
            return Err(io_error("save", &final_dir, e));
        }
        // On a failure here the caller ends the enrollment at the home
        // domain, so the files must go too.
        match sync_dir(&self.root).and_then(|()| self.load(&final_dir)) {
            Ok(enrollment) => Ok(SaveOutcome::Saved(Box::new(enrollment))),
            Err(e) => {
                let _ = self.remove_dir(&final_dir);
                Err(e)
            }
        }
    }

    /// Replace the files of `old` with the files of a new enrollment of the
    /// same domain and account (a re-key). The old directory is moved away
    /// first and moved back when the new one cannot take its place.
    pub(crate) fn replace(
        &self,
        old: &Enrollment,
        files: NewEnrollmentFiles<'_>,
    ) -> Result<Enrollment, Error> {
        let final_dir = self.root.join(entry_name(files.domain, files.account_id));
        if final_dir != old.dir {
            return Err(corrupt(
                &old.dir,
                "a re-key must keep the domain and account",
            ));
        }
        let staging = self.root.join(unique_name(STAGING_PREFIX));
        create_private_dir(&staging).map_err(|e| io_error("create directory", &staging, e))?;
        let written = (|| {
            write_new_file(&staging.join(RECORD_FILE), files.record)?;
            write_new_file(&staging.join(KEY_FILE), files.key_file)?;
            write_new_file(&staging.join(PUBLIC_FILE), files.public_text.as_bytes())?;
            if let Some(label) = files.label {
                write_new_file(&staging.join(LABEL_FILE), label.as_bytes())?;
            }
            sync_dir(&staging)
        })();
        if let Err(e) = written {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        let away = self.root.join(unique_name(REMOVING_PREFIX));
        if let Err(e) = fs::rename(&final_dir, &away) {
            let _ = fs::remove_dir_all(&staging);
            return Err(io_error("replace", &final_dir, e));
        }
        if let Err(e) = fs::rename(&staging, &final_dir) {
            let _ = fs::rename(&away, &final_dir);
            let _ = fs::remove_dir_all(&staging);
            return Err(io_error("replace", &final_dir, e));
        }
        sync_dir(&self.root)?;
        let _ = fs::remove_dir_all(&away);
        self.load(&final_dir)
    }

    /// Delete staging and removal directories of processes that stopped.
    /// A failure is not an error: the directories are hidden from `list`.
    fn remove_stale_work_dirs(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !(name.starts_with(STAGING_PREFIX) || name.starts_with(REMOVING_PREFIX)) {
                continue;
            }
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() > STALE_SECONDS);
            if stale {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    fn load(&self, dir: &Path) -> Result<Enrollment, Error> {
        let meta = fs::symlink_metadata(dir).map_err(|e| io_error("read", dir, e))?;
        if !meta.is_dir() {
            return Err(corrupt(dir, "not a directory"));
        }
        check_private(dir, &meta)?;
        for entry in fs::read_dir(dir).map_err(|e| io_error("read", dir, e))? {
            let entry = entry.map_err(|e| io_error("read", dir, e))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| io_error("read", &path, e))?;
            check_private(&path, &meta)?;
        }

        let record_path = dir.join(RECORD_FILE);
        let record_bytes = read_private_file(&record_path)?;
        let record = liblinkkeys::generated::decode_signed_device_enrollment(&record_bytes)
            .map_err(|e| corrupt(&record_path, e.to_string()))?;
        let inner = liblinkkeys::generated::decode_device_enrollment(&record.enrollment)
            .map_err(|e| corrupt(&record_path, e.to_string()))?;
        let domain = normalize_domain(&inner.subject_domain)
            .ok()
            .filter(|_| account_id_ok(&inner.subject_user_id))
            .filter(|d| {
                dir.file_name().and_then(|n| n.to_str())
                    == Some(entry_name(d, &inner.subject_user_id).as_str())
            })
            .ok_or_else(|| {
                corrupt(
                    &record_path,
                    "the record is for another domain or account than the directory name",
                )
            })?;

        let key_path = dir.join(KEY_FILE);
        let key_encrypted = key::is_encrypted(&read_private_file(&key_path)?)
            .ok_or_else(|| corrupt(&key_path, "not a device key file"))?;

        let label_path = dir.join(LABEL_FILE);
        let label = match fs::symlink_metadata(&label_path) {
            Ok(_) => Some(
                String::from_utf8(read_private_file(&label_path)?)
                    .map_err(|_| corrupt(&label_path, "not UTF-8 text"))?,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io_error("read", &label_path, e)),
        };

        Ok(Enrollment {
            domain,
            record: inner,
            signed: record,
            label,
            key_encrypted,
            dir: dir.to_path_buf(),
        })
    }
}

// ---------------------------------------------------------------------------
// Enrollment
// ---------------------------------------------------------------------------

/// One enrollment in the store. The fields come from the signed enrollment
/// record that the home domain returned, except `label` and `key_encrypted`.
#[derive(Debug, Clone)]
pub struct Enrollment {
    domain: String,
    pub(crate) record: DeviceEnrollment,
    pub(crate) signed: SignedDeviceEnrollment,
    label: Option<String>,
    key_encrypted: bool,
    pub(crate) dir: PathBuf,
}

impl Enrollment {
    /// The home domain of the account.
    pub fn domain(&self) -> &str {
        &self.domain
    }
    /// The account id (`subject_user_id` of the record).
    pub fn account_id(&self) -> &str {
        &self.record.subject_user_id
    }
    pub fn device_key_id(&self) -> &str {
        &self.record.device_key_id
    }
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.record.algorithm
    }
    pub fn public_key(&self) -> &[u8] {
        &self.record.public_key
    }
    pub fn protection(&self) -> DeviceKeyProtection {
        self.record.protection
    }
    pub fn enrolled_at(&self) -> OffsetDateTime {
        self.record.enrolled_at
    }
    /// The private label. It never goes to the home domain.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
    /// True when the key file is encrypted with a passphrase.
    pub fn key_encrypted(&self) -> bool {
        self.key_encrypted
    }
    /// The signed enrollment record, as the home domain returned it.
    pub fn signed_record(&self) -> &SignedDeviceEnrollment {
        &self.signed
    }
    /// The directory of this enrollment.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Read and decrypt the private key. `passphrase` is needed when
    /// [`Self::key_encrypted`] is true. The key is checked against the public
    /// key of the record.
    pub fn unlock(&self, passphrase: Option<&[u8]>) -> Result<UnlockedDevice, Error> {
        let key_path = self.dir.join(KEY_FILE);
        let bytes = zeroize::Zeroizing::new(read_private_file(&key_path)?);
        let seed = match key::decode(&bytes, passphrase) {
            Ok(seed) => seed,
            Err(key::DecodeError::Format) => {
                return Err(corrupt(&key_path, "not a device key file"))
            }
            Err(key::DecodeError::Key(e)) => return Err(e),
        };
        if key::public_key_of(self.record.algorithm, &seed).as_deref()
            != Some(self.record.public_key.as_slice())
        {
            return Err(Error::KeyMismatch);
        }
        Ok(UnlockedDevice::new(self.clone(), seed))
    }
}

/// The text of `device.txt`.
pub(crate) fn public_text(record: &DeviceEnrollment, key_encrypted: bool) -> String {
    use liblinkkeys::timestamp::Rfc3339 as _;
    let hex: String = record
        .public_key
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "# LinkKeys device enrollment. Public data, for people to read.\n\
         # The signed record is enrollment.cbor.\n\
         domain={}\n\
         account_id={}\n\
         device_key_id={}\n\
         algorithm={}\n\
         protection={}\n\
         key_encrypted={}\n\
         enrolled_at={}\n\
         public_key={}\n",
        record.subject_domain,
        record.subject_user_id,
        record.device_key_id,
        record.algorithm.as_str(),
        record.protection.as_str(),
        key_encrypted,
        record.enrolled_at.to_rfc3339(),
        hex
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A temporary directory that is deleted when dropped, with the key files
    /// in it.
    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let path = std::env::temp_dir().join(unique_name("linkkeys-device-test-"));
            create_private_dir(&path).unwrap();
            Self(path)
        }
        /// A path in this directory that does not exist yet.
        pub(crate) fn child(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn normalize_domain_accepts_host_names_only() {
        assert_eq!(normalize_domain(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(normalize_domain("localhost").unwrap(), "localhost");
        for bad in [
            "", ".", "a..b", "-a.com", "a-.com", "a_b.com", "../x", "a/b", "a b", "ä.com",
        ] {
            assert!(normalize_domain(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn account_ids_are_file_name_safe() {
        assert!(account_id_ok("018f0000-0000-7000-8000-000000000001"));
        for bad in ["", "../x", "a/b", "a_b", "a.b", &"a".repeat(129)] {
            assert!(!account_id_ok(bad), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_new_store_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let root = tmp.child("a").join("devices");
        let store = DeviceStore::open(&root).unwrap();
        let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        // A second open of the same directory works.
        DeviceStore::open(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_store_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let root = tmp.child("devices");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let err = DeviceStore::open(&root).unwrap_err();
        assert!(
            matches!(err, Error::InsecurePermissions { mode: 0o755, .. }),
            "{err}"
        );
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        DeviceStore::open(&root).unwrap();
    }

    #[test]
    fn a_file_is_not_a_store() {
        let tmp = TempDir::new();
        let root = tmp.child("file");
        fs::write(&root, b"x").unwrap();
        assert!(matches!(
            DeviceStore::open(&root),
            Err(Error::CorruptStore { .. })
        ));
    }

    #[test]
    fn stale_work_dirs_are_removed_and_new_ones_stay() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        let fresh = store.path().join(unique_name(STAGING_PREFIX));
        create_private_dir(&fresh).unwrap();
        // A work directory is never listed.
        assert!(store.list().unwrap().is_empty());
        DeviceStore::open(store.path()).unwrap();
        assert!(fresh.exists(), "a work directory of a live process stays");
    }

    #[test]
    fn get_refuses_unsafe_account_ids_as_not_found() {
        let tmp = TempDir::new();
        let store = DeviceStore::open(tmp.child("devices")).unwrap();
        assert!(matches!(
            store.get("example.com", "../../etc"),
            Err(Error::NotFound { .. })
        ));
        assert!(matches!(
            store.get("../x", "a"),
            Err(Error::InvalidDomain(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn write_new_file_makes_a_private_file_and_never_replaces() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let path = tmp.child("f");
        write_new_file(&path, b"one").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_new_file(&path, b"two").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"one");
    }
}
