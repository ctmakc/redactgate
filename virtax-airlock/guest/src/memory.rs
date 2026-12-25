//! The machine's whole memory: searching it, and wiping what the kernel no longer uses.
//!
//! A point holds all of RAM, freed pages included, and Linux does not clear a page when it is
//! freed. A file that was shredded, a request that was sent and forgotten and the buffers both
//! went through are all still there. `/proc/kcore` shows every page of RAM, so what is left
//! can be counted; and the pages can be had back from the allocator, which hands out zeroed ones.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, PipeReader, PipeWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use zeroize::{Zeroize, Zeroizing};

use crate::buffers::{MESSAGE, UnderWay};
use crate::heap::clear_stack;
use crate::watch::{LONGEST, Watch};

const PIECE: usize = 1 << 20;
const STEP: usize = 16 << 20;
const PIPE: usize = 1 << 20;
/// Pipes filled at each step.
const PIPES: usize = 2;
/// Messages sent at each step.
const MESSAGES: usize = 48;
const KEEP_FREE: usize = 32 << 20;
/// Steps in a row that wiped nothing we look for, after which it is taken not to be in free memory.
const PATIENCE: usize = 3;

/// A stretch of RAM as `/proc/kcore` has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stretch {
    at: u64,
    physical: u64,
    len: u64,
}

pub struct Memory {
    core: File,
    flags: File,
    stretches: Vec<Stretch>,
}

fn word(bytes: &[u8], at: usize) -> u64 {
    let mut eight = [0_u8; 8];
    eight.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(eight)
}

/// The stretches of kcore's program headers that map RAM: the ones whose physical address
/// lies in a `System RAM` line of /proc/iomem. Where the kernel maps a page twice, the first
/// mapping counts.
fn stretches_of(headers: &[u8], iomem: &str) -> Vec<Stretch> {
    let ram: Vec<(u64, u64)> = iomem
        .lines()
        .filter(|line| !line.starts_with(' ') && line.ends_with(": System RAM"))
        .filter_map(|line| {
            let (from, to) = line.split_once(" : ")?.0.split_once('-')?;
            Some((
                u64::from_str_radix(from, 16).ok()?,
                u64::from_str_radix(to, 16).ok()?,
            ))
        })
        .collect();
    let mut taken: Vec<(u64, u64)> = Vec::new();
    let mut found = Vec::new();
    // By size, so that the direct map, which has all of RAM, comes before the kernel's own text.
    let mut loads: Vec<&[u8; 56]> = headers
        .as_chunks::<56>()
        .0
        .iter()
        .filter(|h| h[..4] == [1, 0, 0, 0])
        .collect();
    loads.sort_by_key(|h| std::cmp::Reverse(word(*h, 32)));
    for header in loads {
        let (at, physical, len) = (word(header, 8), word(header, 24), word(header, 32));
        if physical == u64::MAX {
            continue;
        }
        for (from, to) in &ram {
            let (start, end) = (
                physical.max(*from),
                physical.saturating_add(len).min(to + 1),
            );
            if start < end && !taken.iter().any(|(a, b)| start < *b && *a < end) {
                taken.push((start, end));
                found.push(Stretch {
                    at: at + (start - physical),
                    physical: start,
                    len: end - start,
                });
            }
        }
    }
    found.sort_by_key(|s| s.at);
    found
}

impl Memory {
    pub fn open() -> Result<Self> {
        let mut core = File::open("/proc/kcore").context("/proc/kcore can not be read")?;
        let mut head = [0_u8; 64];
        core.read_exact(&mut head)?;
        ensure!(
            head[..5] == *b"\x7fELF\x02",
            "/proc/kcore is not a 64-bit ELF file"
        );
        let count = usize::from(u16::from_le_bytes([head[56], head[57]]));
        let mut headers = vec![0_u8; 56 * count];
        core.read_exact_at(&mut headers, word(&head, 32))?;
        let stretches = stretches_of(&headers, &fs::read_to_string("/proc/iomem")?);
        let covered: u64 = stretches.iter().map(|s| s.len).sum();
        let total = meminfo("MemTotal")? as u64;
        ensure!(
            covered >= total,
            "/proc/kcore shows {covered} bytes of RAM and the machine has {total}"
        );
        let flags = File::open("/proc/kpageflags").context("/proc/kpageflags can not be read")?;
        Ok(Self {
            core,
            flags,
            stretches,
        })
    }

    pub fn megabytes(&self) -> u64 {
        self.stretches.iter().map(|s| s.len).sum::<u64>() >> 20
    }

    /// Where in RAM a needle starts, as offsets into kcore.
    pub fn search(&self, watch: &Watch, until: Instant) -> Result<Vec<u64>> {
        let mut found = Vec::new();
        if watch.is_empty() {
            return Ok(found);
        }
        // Each piece is read over the one before; what the last leaves is cleared at the end.
        let mut piece = Zeroizing::new(vec![0_u8; PIECE + LONGEST]);
        for stretch in &self.stretches {
            let mut done = 0;
            while done < stretch.len {
                if Instant::now() > until {
                    bail!("the search of memory ran out of time");
                }
                let want = piece.len().min((stretch.len - done) as usize);
                let from = stretch.at + done;
                match self.core.read_exact_at(&mut piece[..want], from) {
                    Ok(()) => {
                        let hits = watch.find(&piece[..want], PIECE);
                        found.extend(hits.iter().map(|(at, _)| from + *at as u64));
                    }
                    // A page the kernel will not show (poisoned, or a balloon's) holds nothing of ours.
                    Err(error)
                        if matches!(error.raw_os_error(), Some(libc::EFAULT | libc::EIO)) =>
                    {
                        found.extend(self.by_page(watch, from, want));
                    }
                    Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
                        found.extend(self.by_page(watch, from, want));
                    }
                    Err(error) => return Err(error).context("/proc/kcore"),
                }
                done += PIECE as u64;
            }
        }
        // What was found in this very buffer, as the search came by it, is gone with it.
        drop(piece);
        Ok(self.still(watch, &found))
    }

    fn by_page(&self, watch: &Watch, from: u64, len: usize) -> Vec<u64> {
        let mut page = [0_u8; 4096];
        let mut found = Vec::new();
        for at in (0..len.min(PIECE)).step_by(4096) {
            if self.core.read_exact_at(&mut page, from + at as u64).is_ok() {
                found.extend(
                    watch
                        .find(&page, 4096)
                        .iter()
                        .map(|(hit, _)| from + (at + hit) as u64),
                );
            }
        }
        page.zeroize();
        found
    }

    /// Which of the places still hold a needle.
    pub fn still(&self, watch: &Watch, places: &[u64]) -> Vec<u64> {
        let mut left: Vec<u64> = places
            .iter()
            .copied()
            .filter(|at| self.look(watch, *at))
            .collect();
        left.sort_unstable();
        left.dedup();
        left
    }

    /// Whether there is a needle at a place. Looking makes copies: in our buffer, on our stack
    /// where the hash is made, and in the page the kernel reads /proc/kcore through. They are
    /// gone when this returns, or the next look would find them.
    fn look(&self, watch: &Watch, at: u64) -> bool {
        let mut here = [0_u8; LONGEST];
        // Near the end of a stretch fewer bytes than the longest needle can be read.
        let is_there = (1..=LONGEST / 8).rev().any(|n| {
            self.core.read_exact_at(&mut here[..n * 8], at).is_ok()
                && watch.at(&here[..n * 8], 0).is_some()
        });
        here.zeroize();
        clear_stack();
        if let Some(first) = self.stretches.first() {
            let mut page = [0_u8; 4096]; // the machine's first page, which no process ever has
            let _ = self.core.read_exact_at(&mut page, first.at);
        }
        is_there
    }

    /// What the kernel uses the places' pages for, and how many places each use has.
    pub fn uses(&self, places: &[u64]) -> BTreeMap<String, usize> {
        let mut uses = BTreeMap::new();
        for at in places {
            let used = match self.use_of(*at) {
                "process" => self
                    .physical(*at)
                    .and_then(owner)
                    .unwrap_or_else(|| "process".to_owned()),
                other => other.to_owned(),
            };
            *uses.entry(used).or_insert(0) += 1;
        }
        uses
    }

    fn physical(&self, at: u64) -> Option<u64> {
        let stretch = self
            .stretches
            .iter()
            .find(|s| (s.at..s.at + s.len).contains(&at))?;
        Some((at - stretch.at + stretch.physical) >> 12)
    }

    fn use_of(&self, at: u64) -> &'static str {
        let Some(page) = self.physical(at) else {
            return "unknown";
        };
        let flags = |page: u64| {
            let mut eight = [0_u8; 8];
            self.flags
                .read_exact_at(&mut eight, page * 8)
                .map(|()| u64::from_le_bytes(eight))
        };
        let Ok(mut flag) = flags(page) else {
            return "unknown";
        };
        // The bits of include/uapi/linux/kernel-page-flags.h.
        const PART_OF_A_BLOCK: u64 = 1 << 16;
        let mut first = page;
        while flag & PART_OF_A_BLOCK != 0 && page - first < 512 {
            first -= 1; // only a block's first page says what it is
            let Ok(found) = flags(first) else {
                return "unknown";
            };
            flag = found;
        }
        let named = [
            (10, "free"),
            (7, "slab"),
            (26, "page table"),
            (12, "process"),
            (14, "file"),
            (5, "file"),
        ];
        named
            .iter()
            .find(|(bit, _)| flag & (1 << bit) != 0)
            .map_or("kernel", |(_, name)| *name)
    }

    /// Takes free pages from the kernel, zeroed, a step at a time, until none of the places
    /// holds a needle, or taking more has not helped for a while. Answers the bytes taken.
    /// While they are taken, `use_up` is told to use up the buffers that are in use, whose
    /// places are then given to clean ones.
    pub fn wipe_free(
        &self,
        watch: &Watch,
        places: &[u64],
        until: Instant,
        use_up: impl Fn() -> Result<()>,
    ) -> Result<usize> {
        let (mut held, mut pipes, mut messages) = (Vec::new(), Vec::new(), UnderWay::default());
        let mut left = self.still(watch, places);
        let mut in_vain = 0;
        while !left.is_empty() && in_vain < PATIENCE && Instant::now() < until {
            let free = meminfo("MemAvailable")?.min(meminfo("MemFree")?);
            if free < KEEP_FREE + STEP {
                break;
            }
            held.push(Taken::new(STEP)?);
            // Linux keeps the pages of processes apart from its own, and neither is given out
            // for the other while there is choice. A pipe's pages are of the second kind.
            pipes.extend(full_pipes(PIPES)?);
            messages.in_blocks(MESSAGES)?;
            use_up()?;
            let now = self.still(watch, &left);
            let helps = now.len() < left.len() || now.iter().any(|at| self.use_of(*at) == "free");
            in_vain = if helps { 0 } else { in_vain + 1 };
            left = now;
        }
        Ok(held.len() * (STEP + PIPES * PIPE + MESSAGES * MESSAGE))
    }
}

/// The process that has a page, by its pagemap: "process NAME".
fn owner(page: u64) -> Option<String> {
    const PRESENT: u64 = 1 << 63;
    const NUMBER: u64 = (1 << 55) - 1;
    const MOST: usize = 2 << 20; // the entries of 1 GB
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(pagemap) = File::open(format!("/proc/{pid}/pagemap")) else {
            continue;
        };
        for line in fs::read_to_string(format!("/proc/{pid}/maps"))
            .unwrap_or_default()
            .lines()
        {
            let range = line.split(' ').next().and_then(|r| r.split_once('-'));
            let Some((Ok(from), Ok(to))) =
                range.map(|(a, b)| (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)))
            else {
                continue;
            };
            let mut entries = vec![0_u8; MOST.min(((to - from) >> 9) as usize)];
            let got = pagemap.read_at(&mut entries, from >> 9).unwrap_or(0);
            let is_it = |e: &[u8; 8]| {
                let entry = u64::from_le_bytes(*e);
                entry & PRESENT != 0 && entry & NUMBER == page
            };
            if entries[..got].as_chunks::<8>().0.iter().any(is_it) {
                let name = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                return Some(format!("process {}", name.trim()));
            }
        }
    }
    None
}

/// Pipes with as many zeros in them as they take.
fn full_pipes(count: usize) -> Result<Vec<(PipeReader, PipeWriter)>> {
    let zeros = [0_u8; 1 << 16];
    (0..count)
        .map(|_| {
            let (from, mut to) = std::io::pipe()?;
            // SAFETY: two calls about a descriptor that is open.
            unsafe {
                libc::fcntl(to.as_raw_fd(), libc::F_SETPIPE_SZ, PIPE);
                libc::fcntl(to.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
            }
            while to.write(&zeros).is_ok() {}
            Ok((from, to))
        })
        .collect()
}

/// Memory taken from the kernel, every page of it written.
struct Taken {
    at: *mut libc::c_void,
    len: usize,
}

impl Taken {
    fn new(len: usize) -> Result<Self> {
        // SAFETY: a new private anonymous mapping, at an address the kernel picks.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("no memory to take");
        }
        let taken = Self { at, len };
        // Small pages come from the pieces other uses left; huge ones from memory never used,
        // which has nothing to wipe and which the worker would have to find room for.
        // SAFETY: both calls are about the mapping just made.
        let filled = unsafe {
            libc::madvise(at, len, libc::MADV_NOHUGEPAGE);
            libc::madvise(at, len, libc::MADV_POPULATE_WRITE)
        };
        if filled != 0 {
            return Err(std::io::Error::last_os_error()).context("no memory to take");
        }
        Ok(taken)
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, which nothing else has a pointer to.
        unsafe { libc::munmap(self.at, self.len) };
    }
}

pub fn meminfo(name: &str) -> Result<usize> {
    let text = fs::read_to_string("/proc/meminfo")?;
    let line = text
        .lines()
        .find(|l| l.split(':').next() == Some(name))
        .with_context(|| format!("no {name}"))?;
    let kilobytes: usize = line
        .split_whitespace()
        .nth(1)
        .context("no number")?
        .parse()?;
    Ok(kilobytes << 10)
}

/// Lets go of clean page cache and of the kernel's empty slabs, so that their pages are free
/// and can be wiped.
pub fn drop_caches() -> Result<()> {
    // SAFETY: sync takes nothing and touches none of our memory.
    unsafe { libc::sync() };
    fs::write("/proc/sys/vm/drop_caches", "3").context("the page cache could not be dropped")?;
    if let Ok(slabs) = fs::read_dir("/sys/kernel/slab") {
        for slab in slabs.flatten() {
            let _ = fs::write(slab.path().join("shrink"), "1");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: u32, at: u64, physical: u64, len: u64) -> Vec<u8> {
        let mut h = vec![0_u8; 56];
        h[..4].copy_from_slice(&kind.to_le_bytes());
        h[8..16].copy_from_slice(&at.to_le_bytes());
        h[24..32].copy_from_slice(&physical.to_le_bytes());
        h[32..40].copy_from_slice(&len.to_le_bytes());
        h
    }

    #[test]
    fn ram_is_counted_once_and_nothing_else_is() {
        let iomem = "00001000-0009ffff : System RAM\n000a0000-000fffff : Reserved\n\
                     00100000-3fffffff : System RAM\n  01000000-01ffffff : Kernel code\n\
                     40000000-4fffffff : Persistent Memory\n";
        let headers = [
            header(4, 0, 0, 100),                             // a note
            header(1, 0x9000_0000, 0x100_0000, 0x100_0000), // the kernel's text, in RAM already mapped below
            header(1, 0x1000, 0, 0x4000_0000),              // the direct map
            header(1, 0xF000_0000, u64::MAX, 0x1000),       // vmalloc, no physical address
            header(1, 0x8000_0000, 0x4000_0000, 0x1000_0000), // not RAM
        ]
        .concat();
        assert_eq!(
            stretches_of(&headers, iomem),
            [
                Stretch {
                    at: 0x2000,
                    physical: 0x1000,
                    len: 0x9_f000
                },
                Stretch {
                    at: 0x10_1000,
                    physical: 0x10_0000,
                    len: 0x3ff0_0000
                },
            ]
        );
    }
}
