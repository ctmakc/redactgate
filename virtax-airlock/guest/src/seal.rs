//! Files under seal: each has its bytes moved, encrypted, to `NAME.sealed` beside it, and is
//! itself overwritten and left empty. It stays the same file, so that a program that has it
//! open finds its bytes again once they are put back.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const ENDING: &str = ".sealed";
const MAGIC: &[u8] = b"AIRLOCK1";

/// Written in the clear before the ciphertext, and authenticated with it.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Header {
    pub machine: String,
    pub seal: String,
    mode: u32,
    uid: u32,
    gid: u32,
    /// Seconds and nanoseconds.
    mtime: (i64, i64),
    nonce: String,
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The name a file has once it is sealed.
pub fn sealed_name(path: &Path) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(ENDING);
    PathBuf::from(name)
}

/// The regular files under `roots`, without following links: those to seal, and those sealed.
pub fn files(roots: &[PathBuf]) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let (mut open, mut sealed) = (Vec::new(), Vec::new());
    let mut left: Vec<PathBuf> = roots.to_vec();
    while let Some(path) = left.pop() {
        let kind = match fs::symlink_metadata(&path) {
            Ok(found) => found.file_type(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| path.display().to_string()),
        };
        if kind.is_dir() {
            for entry in fs::read_dir(&path)? {
                left.push(entry?.path());
            }
        } else if kind.is_file() {
            let ends = path
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(ENDING.as_bytes());
            if ends && header_of(&path).is_ok() {
                sealed.push(path)
            } else {
                open.push(path)
            }
        }
    }
    open.retain(|path| !sealed.iter().any(|s| original(s) == *path));
    open.sort();
    sealed.sort();
    Ok((open, sealed))
}

/// Seals one file and destroys its plaintext. The sealed copy is on disk before the
/// plaintext is touched, so a machine that dies in between loses nothing.
pub fn seal(path: &Path, plain: &[u8], key: &[u8; 32], machine: &str, seal: &str) -> Result<()> {
    let found = fs::metadata(path)?;
    let nonce: [u8; 12] = random()?;
    let header = serde_json::to_vec(&Header {
        machine: machine.to_owned(),
        seal: seal.to_owned(),
        mode: found.permissions().mode() & 0o7777,
        uid: found.uid(),
        gid: found.gid(),
        mtime: (found.mtime(), found.mtime_nsec()),
        nonce: hex::encode(nonce),
    })?;
    let cipher = Aes256Gcm::new(key.into());
    let hidden = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &header,
            },
        )
        .map_err(|_| anyhow!("{} could not be encrypted", path.display()))?;
    let to = sealed_name(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&to)?;
    file.write_all(MAGIC)?;
    file.write_all(&u32::try_from(header.len())?.to_le_bytes())?;
    file.write_all(&header)?;
    file.write_all(&hidden)?;
    file.sync_all()?;
    shred(path)
}

/// Overwrites a file where it stands, then empties it.
fn shred(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    let mut left = file.metadata()?.len();
    let zeros = [0_u8; 65536];
    while left > 0 {
        let now = zeros.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        file.write_all(&zeros[..now])?;
        left -= now as u64;
    }
    file.sync_all()?;
    file.set_len(0)?;
    file.sync_all()?;
    Ok(())
}

/// The name of the file a sealed copy is of.
pub fn original(sealed: &Path) -> PathBuf {
    let name = sealed.as_os_str().as_bytes();
    PathBuf::from(std::ffi::OsStr::from_bytes(
        name.strip_suffix(ENDING.as_bytes()).unwrap_or(name),
    ))
}

fn parts(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let rest = bytes.strip_prefix(MAGIC).context("not a sealed file")?;
    ensure!(rest.len() > 4, "a sealed file is cut short");
    let (len, rest) = rest.split_at(4);
    let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    ensure!(
        len <= 4096 && rest.len() >= len,
        "a sealed file is cut short"
    );
    Ok(rest.split_at(len))
}

pub fn header_of(path: &Path) -> Result<Header> {
    let mut start = Vec::new();
    File::open(path)?.take(8192).read_to_end(&mut start)?;
    Ok(serde_json::from_slice(parts(&start)?.0)?)
}

/// Puts a file's bytes back from its sealed copy. A file that has been written meanwhile is
/// left as it is, beside the sealed copy, and is answered with false.
pub fn unseal(path: &Path, key: &[u8; 32]) -> Result<bool> {
    let bytes = fs::read(path)?;
    let (aad, hidden) = parts(&bytes)?;
    let header: Header = serde_json::from_slice(aad)?;
    let mut nonce = [0_u8; 12];
    hex::decode_to_slice(&header.nonce, &mut nonce)?;
    let plain = Zeroizing::new(
        Aes256Gcm::new(key.into())
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: hidden, aad })
            .map_err(|_| anyhow!("{} does not open with its key", path.display()))?,
    );
    let to = original(path);
    if fs::metadata(&to).is_ok_and(|found| found.len() > 0) {
        return Ok(false);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&to)?;
    file.write_all(&plain)?;
    chown(&to, Some(header.uid), Some(header.gid))?;
    file.set_permissions(fs::Permissions::from_mode(header.mode))?;
    let seconds = u64::try_from(header.mtime.0).unwrap_or(0);
    let nanoseconds = u32::try_from(header.mtime.1).unwrap_or(0);
    file.set_modified(UNIX_EPOCH + Duration::new(seconds, nanoseconds))?;
    file.sync_all()?;
    fs::remove_file(path)?;
    Ok(true)
}

/// Removes a sealed copy that is another machine's, and the empty file it was made from.
pub fn discard(sealed: &Path) -> Result<()> {
    let from = original(sealed);
    if fs::metadata(&from).is_ok_and(|found| found.len() == 0) {
        fs::remove_file(&from)?;
    }
    fs::remove_file(sealed)?;
    Ok(())
}

pub fn read_whole(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)?;
    // The right size from the start: a buffer that grows leaves copies of itself behind.
    let len = usize::try_from(file.metadata()?.len())?;
    let mut bytes = Zeroizing::new(vec![0_u8; len]);
    if let Err(error) = file.read_exact(&mut bytes) {
        bytes.zeroize();
        return Err(error).with_context(|| format!("{} changed while it was read", path.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_comes_back_as_it_was_and_only_with_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("client.txt");
        fs::write(&file, "SIN 046 454 286").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let written = fs::metadata(&file).unwrap().modified().unwrap();
        seal(&file, &read_whole(&file).unwrap(), &[7; 32], "mch_1", "aa").unwrap();

        let (open, sealed) = files(&[dir.path().to_path_buf()]).unwrap();
        assert!(open.is_empty() && fs::read(&file).unwrap().is_empty());
        assert!(
            !fs::read(&sealed[0])
                .unwrap()
                .windows(11)
                .any(|w| w == b"046 454 286")
        );
        let header = header_of(&sealed[0]).unwrap();
        assert_eq!(
            (header.machine.as_str(), header.seal.as_str()),
            ("mch_1", "aa")
        );

        assert!(unseal(&sealed[0], &[8; 32]).is_err());
        assert!(sealed[0].exists());
        let mut held = File::open(&file).unwrap(); // a program that had it open all along
        assert!(unseal(&sealed[0], &[7; 32]).unwrap());
        let mut read = String::new();
        held.read_to_string(&mut read).unwrap();
        assert_eq!(read, "SIN 046 454 286");
        assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), written);
        assert_eq!(fs::read_to_string(&file).unwrap(), "SIN 046 454 286");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        assert!(!sealed[0].exists());
    }

    #[test]
    fn a_header_that_was_changed_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a");
        fs::write(&file, "text").unwrap();
        seal(&file, b"text", &[7; 32], "mch_1", "aa").unwrap();
        let sealed = dir.path().join("a.sealed");
        let bytes = fs::read(&sealed).unwrap();
        let at = bytes.windows(5).position(|w| w == b"mch_1").unwrap();
        let mut changed = bytes;
        changed[at + 4] = b'2';
        fs::write(&sealed, changed).unwrap();
        assert!(unseal(&sealed, &[7; 32]).is_err());
    }

    #[test]
    fn links_are_not_followed_and_a_new_file_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        assert!(files(&[dir.path().to_path_buf()]).unwrap().0.is_empty());

        let file = dir.path().join("a");
        fs::write(&file, "old").unwrap();
        seal(&file, b"old", &[7; 32], "m", "aa").unwrap();
        fs::write(&file, "new").unwrap();
        assert!(!unseal(&dir.path().join("a.sealed"), &[7; 32]).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        assert!(dir.path().join("a.sealed").exists());

        fs::write(&file, "").unwrap();
        discard(&dir.path().join("a.sealed")).unwrap();
        assert!(
            fs::read_dir(dir.path())
                .unwrap()
                .all(|e| e.unwrap().file_name() == "link")
        );
    }
}
