//! The machine's other processes: held still while the machine is captured, and the values
//! in their memory replaced with asterisks for that long.
//!
//! Held still, a process of the machine that was captured never sees the asterisks: its
//! memory is put back before it goes on. A process of a fork wakes up with them.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow};
use zeroize::{Zeroize, Zeroizing};

use crate::thread::Traced;
use crate::watch::{LONGEST, Watch};

const PIECE: usize = 1 << 20;
const MASK: u8 = b'*';

/// A process, and when it was started: a pid alone may come to mean another one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: i32,
    born: u64,
    pub name: String,
}

/// (state, start time) from /proc/PID/stat, read past the name, which may hold anything.
fn stat(pid: i32) -> Option<(char, u64)> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest: Vec<&str> = text.get(text.rfind(')')? + 2..)?.split(' ').collect();
    Some((rest.first()?.chars().next()?, rest.get(19)?.parse().ok()?))
}

fn signal(pid: i32, signal: i32) -> bool {
    // SAFETY: kill takes two numbers.
    unsafe { libc::kill(pid, signal) == 0 }
}

/// Init can not be held still, and has values in the buffers it carried commands' input and
/// output in. Their masks are only lifted where nothing else has been written since.
fn init() -> Option<Process> {
    stat(1).map(|(_, born)| Process {
        pid: 1,
        born,
        name: "init".to_owned(),
    })
}

/// Every process this service may hold still: not itself, not init, not another guest
/// service, which has hooks of its own to answer, and not one that is stopped already.
fn others() -> Result<Vec<Process>> {
    let own = i32::try_from(std::process::id())?;
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc")?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        if pid == 1 || pid == own {
            continue;
        }
        // A kernel thread has no program.
        let Ok(program) = fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        if program.starts_with("/virtax/") {
            continue;
        }
        if let Some((state, born)) = stat(pid)
            && !matches!(state, 'T' | 't' | 'Z' | 'X')
        {
            let name = fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim()
                .to_owned();
            found.push(Process { pid, born, name });
        }
    }
    Ok(found)
}

/// The processes held still. They go on when this is told to let them, or is dropped.
#[derive(Default)]
pub struct Held(Vec<Process>);

impl Held {
    /// Stops all others, and looks again until no new one has turned up in between.
    pub fn all() -> Result<Self> {
        let mut held = Self::default();
        loop {
            let new: Vec<Process> = others()?
                .into_iter()
                .filter(|p| !held.0.contains(p))
                .collect();
            let before = held.0.len();
            held.0
                .extend(new.into_iter().filter(|p| signal(p.pid, libc::SIGSTOP)));
            if held.0.len() == before {
                break;
            }
        }
        for process in &held.0 {
            while stat(process.pid).is_some_and(|(state, born)| {
                born == process.born && !matches!(state, 'T' | 't' | 'Z' | 'X')
            }) {
                std::thread::yield_now();
            }
        }
        Ok(held)
    }

    pub fn count(&self) -> usize {
        self.0.len()
    }

    pub fn each(&self) -> impl Iterator<Item = &Process> {
        self.0.iter()
    }

    #[cfg(test)]
    pub fn one(pid: i32) -> Self {
        let (_, born) = stat(pid).unwrap();
        signal(pid, libc::SIGSTOP);
        while stat(pid).unwrap().0 != 'T' {
            std::thread::yield_now();
        }
        Self(vec![Process {
            pid,
            born,
            name: "test".into(),
        }])
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        for process in &self.0 {
            if stat(process.pid).is_some_and(|(_, born)| born == process.born) {
                signal(process.pid, libc::SIGCONT);
            }
        }
    }
}

/// A value that stood in a process's memory, under the seal's key.
struct Masked {
    process: Process,
    at: u64,
    nonce: [u8; 12],
    hidden: Vec<u8>,
}

/// The vector registers of a thread that had a value in them, under the seal's key.
struct Vectors {
    process: Process,
    thread: i32,
    nonce: [u8; 12],
    hidden: Vec<u8>,
}

#[derive(Default)]
pub struct Masks(Vec<Masked>, Vec<Vectors>);

pub fn threads(pid: i32) -> Vec<i32> {
    let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    threads
        .flatten()
        .filter_map(|t| t.file_name().to_str()?.parse().ok())
        .collect()
}

fn written(pid: i32) -> Vec<(u64, u64)> {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    maps.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (from, to) = parts.next()?.split_once('-')?;
            let writable = parts.next()?.starts_with("rw");
            let device = parts.nth(3).is_some_and(|path| path.starts_with("/dev/"));
            (writable && !device).then_some((
                u64::from_str_radix(from, 16).ok()?,
                u64::from_str_radix(to, 16).ok()?,
            ))
        })
        .collect()
}

impl Masks {
    pub fn count(&self) -> usize {
        self.0.len() + self.1.len()
    }

    /// The names of the processes that held a value.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.0.iter().map(|m| m.process.name.clone()).collect();
        names.sort();
        names.dedup();
        names
    }

    /// Finds the values in the memory of the processes held, and puts asterisks in their place.
    pub fn put(&mut self, held: &Held, watch: &Watch, key: &[u8; 32]) -> Result<()> {
        if watch.is_empty() {
            return Ok(());
        }
        let cipher = Aes256Gcm::new(key.into());
        let mut piece = Zeroizing::new(vec![0_u8; PIECE + LONGEST]);
        for process in held.0.iter().chain(&init()) {
            let Ok(memory) = OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/proc/{}/mem", process.pid))
            else {
                continue; // it ended
            };
            for (from, to) in written(process.pid) {
                let mut at = from;
                while at < to {
                    let want = piece.len().min(usize::try_from(to - at)?);
                    let got = memory.read_at(&mut piece[..want], at).unwrap_or(0);
                    if got == 0 {
                        break; // a guard page, or one that is gone
                    }
                    let mut past = 0;
                    for (hit, len) in watch.find(&piece[..got], got.min(PIECE)) {
                        if hit < past {
                            continue; // inside the value before it, which is masked whole
                        }
                        past = hit + len;
                        self.mask(
                            &cipher,
                            &memory,
                            process,
                            at + hit as u64,
                            &piece[hit..hit + len],
                        )?;
                    }
                    // A value that began before the edge and reached over it is masked already.
                    at += got.min(PIECE).max(past) as u64;
                }
            }
        }
        piece.zeroize();
        for process in &held.0 {
            for thread in threads(process.pid) {
                // Where this can not be done, the search finds what there is.
                if let Err(error) = self.put_in_vectors(&cipher, process, thread, watch) {
                    eprintln!("airlock: thread {thread} of {}: {error:#}", process.name);
                }
            }
        }
        Ok(())
    }

    fn put_in_vectors(
        &mut self,
        cipher: &Aes256Gcm,
        process: &Process,
        thread: i32,
        watch: &Watch,
    ) -> Result<()> {
        let traced = Traced::new(process.pid, thread)?;
        let mut state = traced.vectors()?;
        let hits = watch.find(&state, state.len());
        if hits.is_empty() {
            return Ok(());
        }
        let nonce = crate::seal::random()?;
        let hidden = cipher
            .encrypt(Nonce::from_slice(&nonce), state.as_slice())
            .map_err(|_| anyhow!("registers could not be encrypted"))?;
        for (hit, len) in hits {
            state[hit..hit + len].fill(MASK);
        }
        traced.set_vectors(&state)?;
        self.1.push(Vectors {
            process: process.clone(),
            thread,
            nonce,
            hidden,
        });
        Ok(())
    }

    fn mask(
        &mut self,
        cipher: &Aes256Gcm,
        memory: &File,
        process: &Process,
        at: u64,
        value: &[u8],
    ) -> Result<()> {
        let nonce = crate::seal::random()?;
        let hidden = cipher
            .encrypt(Nonce::from_slice(&nonce), value)
            .map_err(|_| anyhow!("a value could not be encrypted"))?;
        self.0.push(Masked {
            process: process.clone(),
            at,
            nonce,
            hidden,
        });
        memory
            .write_all_at(&vec![MASK; value.len()], at)
            .with_context(|| format!("the memory of {}", process.name))
    }

    /// Puts the values back. The processes must still be held.
    pub fn lift(self, key: &[u8; 32]) -> Result<()> {
        let cipher = Aes256Gcm::new(key.into());
        for masked in &self.0 {
            let process = &masked.process;
            if stat(process.pid).is_none_or(|(_, born)| born != process.born) {
                continue;
            }
            let value = Zeroizing::new(
                cipher
                    .decrypt(Nonce::from_slice(&masked.nonce), masked.hidden.as_slice())
                    .map_err(|_| anyhow!("a masked value does not open with its key"))?,
            );
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/proc/{}/mem", process.pid))
                .and_then(|memory| {
                    let mut now = vec![0; value.len()];
                    let there = memory.read_exact_at(&mut now, masked.at).is_ok();
                    if there && now.iter().all(|b| *b == MASK) {
                        memory.write_all_at(&value, masked.at)
                    } else {
                        Ok(())
                    }
                })
                .with_context(|| format!("the memory of {}", process.name))?;
        }
        for masked in &self.1 {
            let process = &masked.process;
            if stat(process.pid).is_none_or(|(_, born)| born != process.born) {
                continue;
            }
            let state = Zeroizing::new(
                cipher
                    .decrypt(Nonce::from_slice(&masked.nonce), masked.hidden.as_slice())
                    .map_err(|_| anyhow!("masked registers do not open with their key"))?,
            );
            Traced::new(process.pid, masked.thread)
                .and_then(|traced| traced.set_vectors(&state))
                .with_context(|| format!("the registers of {}", process.name))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    use super::*;
    use crate::watch::print_of;

    const SALT: &[u8] = b"0123456789abcdef";

    /// A process that keeps a line in its memory and says it when asked.
    #[test]
    fn a_value_in_another_process_is_masked_and_put_back() {
        let mut child = Command::new("sh")
            .args([
                "-c",
                "read kept; echo ready; while read x; do echo \"$kept\"; done",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut to = child.stdin.take().unwrap();
        let mut from = BufReader::new(child.stdout.take().unwrap()).lines();
        writeln!(to, "sin 046 454 286 end").unwrap();
        assert_eq!(from.next().unwrap().unwrap(), "ready");

        let pid = child.id() as i32;
        let hold = || Held::one(pid);
        let watch = Watch::new(SALT, &[print_of(b"046 454 286", SALT)]).unwrap();

        let (held, mut masks) = (hold(), Masks::default());
        masks.put(&held, &watch, &[7; 32]).unwrap();
        assert!(masks.count() > 0);
        assert!(masks.names().contains(&"test".to_owned()));
        assert!(!format!("{:?}", masks.0[0].hidden).contains("046"));
        drop(held); // as in a fork: it goes on with what it has
        writeln!(to, "say").unwrap();
        assert_eq!(from.next().unwrap().unwrap(), "sin *********** end");

        let held = hold();
        masks.lift(&[7; 32]).unwrap();
        drop(held);
        writeln!(to, "say").unwrap();
        assert_eq!(from.next().unwrap().unwrap(), "sin 046 454 286 end");
        drop(to);
        child.wait().unwrap();
    }
}
