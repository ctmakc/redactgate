//! The network's buffers, which outlive what went through them.
//!
//! Linux copies what a thread sends over TCP into a block of 32 KiB that belongs to the
//! thread, and keeps the block until the thread has sent enough to fill it. The network card's
//! receive ring likewise keeps the blocks its last packets came in. Neither is free memory, so
//! neither can be taken from the kernel and wiped: they have to be used up.
//!
//! Smaller messages, and all that comes through the machine's channel to the host (`vx machine
//! exec`, `vx machine fs`), lie in the kernel's slabs, whose freed objects are not free memory
//! either. They are filled again by sending zeros of the same sizes to ourselves, more of them
//! than there are freed objects, and the channel's own receive ring by being refused by the host.
//!
//! The network card's ring is used up by receiving zeros from the airlock. A thread's block can only be used
//! up by that thread, so each one is made to send zeros to a socket of ours. It is held still
//! meanwhile, has the system calls put to it by ptrace as a debugger would, and gets its
//! registers back as they were.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixDatagram;
use std::sync::Barrier;

use anyhow::{Result, ensure};

use crate::processes::{Held, threads};
use crate::thread::Traced;

const BLOCK: u64 = 32 << 10;
/// A thread goes on in its block from the start once all that was sent from it has arrived, and
/// takes a new one if there is no room. So more than a block is sent first, which leaves the old
/// one behind, and when that has arrived, exactly a block, which fills the new one.
const SENDS: [u64; 2] = [BLOCK + 4096, BLOCK];

/// Has every thread that is held use up its block. Answers how many did.
pub fn use_up(held: &Held) -> Result<usize> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let mut done = 0;
    for process in held.each() {
        for thread in threads(process.pid) {
            match send_zeros(process.pid, thread, &listener) {
                Ok(()) => done += 1,
                // Its block is then found by the search, if there is anything in it.
                Err(error) => eprintln!("airlock: thread {thread} of {}: {error:#}", process.name),
            }
            forget_all(&listener);
        }
    }
    Ok(done)
}

/// The same for the thread that calls this.
pub fn use_up_own() -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    for len in SENDS {
        let mut stream = TcpStream::connect(listener.local_addr()?)?;
        stream.set_nonblocking(true)?;
        let sent = stream.write(&vec![0; usize::try_from(len)?])?;
        ensure!(sent as u64 == len, "less than a block was sent");
        drop(stream);
        forget_all(&listener);
    }
    Ok(())
}

/// Closes the connections that came, with all that was sent through them.
fn forget_all(listener: &TcpListener) {
    while listener.accept().is_ok() {}
}

/// What the kernel puts beside a message in its object.
const BESIDE: usize = 320;
/// The sizes of the objects messages lie in.
const OBJECTS: [usize; 6] = [512, 704, 1024, 2048, 4096, 8192];
const MOST_OBJECTS: usize = 2048;

/// One block of four pages less what the kernel puts beside a message, then 8 + 4 + 2 + 1 pages.
pub const MESSAGE: usize = (16 << 10) - BESIDE + (60 << 10);
const MOST_THREADS: usize = 120;

/// Freed objects of one slab, from /proc/slabinfo.
fn freed_of(slab: &str) -> usize {
    let text = fs::read_to_string("/proc/slabinfo").unwrap_or_default();
    let Some(line) = text
        .lines()
        .find(|l| l.split_whitespace().next() == Some(slab))
    else {
        return 0;
    };
    let mut counts = line
        .split_whitespace()
        .skip(1)
        .map(|n| n.parse::<usize>().unwrap_or(0));
    let (active, all) = (counts.next().unwrap_or(0), counts.next().unwrap_or(0));
    all.saturating_sub(active)
}

/// Freed objects of the slabs messages lie in, by the objects' size, from /proc/slabinfo.
fn freed(size: usize) -> usize {
    let text = fs::read_to_string("/proc/slabinfo").unwrap_or_default();
    let mut freed = 0;
    for line in text.lines().skip(2) {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(active), Some(all), Some(of)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let is_one = name.starts_with("kmalloc") || name.starts_with("skbuff_small_head");
        if is_one && of.parse() == Ok(size) {
            let (active, all): (usize, usize) =
                (active.parse().unwrap_or(0), all.parse().unwrap_or(0));
            freed += all.saturating_sub(active);
        }
    }
    freed
}

/// Messages of zeros under way, for as long as this is kept.
#[derive(Default)]
pub struct UnderWay {
    local: Vec<(UnixDatagram, UnixDatagram)>,
    over_ip: Vec<UdpSocket>,
}

impl UnderWay {
    /// Sends messages that lie each in an object of its own of the size given. Linux keeps the
    /// objects that count towards a container's memory apart from the others: local messages
    /// are among the first, those over IP among the others. As many of each are sent.
    fn in_objects(&mut self, size: usize, count: usize) -> Result<()> {
        /// The headers of UDP and IP, and room for those of the network below.
        const HEADERS: usize = 28 + 32;
        /// Fewer than a socket takes of the largest.
        const TO_ONE_SOCKET: usize = 16;
        let zeros = [0_u8; 8192];
        let mut to_go = count;
        while to_go > 0 {
            let (from, to) = UnixDatagram::pair()?;
            from.set_nonblocking(true)?;
            let before = to_go;
            while to_go > 0 && from.send(&zeros[..size - BESIDE]).is_ok() {
                to_go -= 1;
            }
            self.local.push((from, to));
            if to_go == before {
                break;
            }
        }
        for _ in 0..count.div_ceil(TO_ONE_SOCKET) {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            socket.set_nonblocking(true)?;
            socket.connect(socket.local_addr()?)?; // to itself
            for _ in 0..TO_ONE_SOCKET {
                let _ = socket.send(&zeros[..size - BESIDE - HEADERS]);
            }
            self.over_ip.push(socket);
        }
        Ok(())
    }

    /// Sends big messages. The kernel keeps freed blocks of one, two, four and eight pages at
    /// hand for itself, apart from free memory, and a message of this size takes one of each.
    pub fn in_blocks(&mut self, count: usize) -> Result<()> {
        let zeros = vec![0_u8; MESSAGE];
        let room = libc::c_int::try_from(4 * MESSAGE)?;
        for _ in 0..count {
            let (from, to) = UnixDatagram::pair()?;
            // SAFETY: the option is a live number of the size given.
            unsafe {
                libc::setsockopt(
                    from.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUFFORCE,
                    (&raw const room).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            from.set_nonblocking(true)?;
            let _ = from.send(&zeros);
            self.local.push((from, to));
        }
        Ok(())
    }
}

/// Fills the freed objects of the kernel's message slabs with zeros.
pub fn fill_slabs() -> Result<()> {
    for size in OBJECTS {
        // The objects a processor has set aside for itself count as active: hence some more.
        UnderWay::default().in_objects(size, (freed(size) + 128).min(MOST_OBJECTS))?;
    }
    Ok(())
}

/// Fills the places of threads that ended: the kernel keeps a thread's vector registers with it,
/// and a new thread starts with a copy of ours.
pub fn fill_threads() -> Result<()> {
    let count = freed_of("task_struct").min(MOST_THREADS) + 8;
    let all_there = Barrier::new(count);
    std::thread::scope(|scope| {
        for _ in 0..count {
            std::thread::Builder::new()
                .stack_size(16 << 10)
                .spawn_scoped(scope, || {
                    all_there.wait();
                })?;
        }
        Ok(())
    })
}

/// Changes the buffers in the receive ring of the machine's channel to the host. A connection to
/// a port where nothing listens is refused with a message, and each message uses up a buffer.
/// The kernel would put that same buffer into the ring again: what it gives back is taken from
/// it every few messages.
pub fn change_the_channel() -> Result<()> {
    const RING: usize = 128;
    const A_FEW: usize = 20;
    let mut taken = UnderWay::default();
    for _ in 0..2 * RING / A_FEW {
        if !be_refused(A_FEW) {
            break; // the host says nothing to this: there is no use in asking on
        }
        taken.in_objects(4096, 2 * A_FEW)?;
        taken.in_blocks(3)?;
    }
    Ok(())
}

/// Whether the host refused that many connections.
fn be_refused(times: usize) -> bool {
    const HOST: u32 = 2;
    const NOBODY: u32 = 0xA17_0C40;
    (0..times).all(|_| {
        // SAFETY: plain system calls; the address is a live sockaddr_vm of the size given, and
        // the descriptor is closed before the next one is made.
        unsafe {
            let socket = libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            );
            if socket < 0 {
                return false;
            }
            let mut address: libc::sockaddr_vm = std::mem::zeroed();
            address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
            address.svm_cid = HOST;
            address.svm_port = NOBODY;
            libc::connect(
                socket,
                (&raw const address).cast(),
                size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            );
            let mut answered = libc::pollfd {
                fd: socket,
                events: libc::POLLOUT,
                revents: 0,
            };
            let came = libc::poll(&raw mut answered, 1, 20);
            libc::close(socket);
            came != 0
        }
    })
}

fn send_zeros(process: i32, thread: i32, listener: &TcpListener) -> Result<()> {
    let port = listener.local_addr()?.port();
    let traced = Traced::new(process, thread)?;
    let (readable, private) = (
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
    );
    let len = SENDS[0] + 4096;
    let zeros = traced.call(
        libc::SYS_mmap,
        [0, len, readable as u64, private as u64, u64::MAX, 0],
    )?;
    let send = |len: u64| {
        let kind = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64;
        let socket = traced.call(libc::SYS_socket, [libc::AF_INET as u64, kind, 0, 0, 0, 0])?;
        let sent = traced
            .call(libc::SYS_connect, [socket, zeros, 16, 0, 0, 0])
            .and_then(|_| {
                let how = (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as u64;
                traced.call(libc::SYS_sendto, [socket, zeros + 4096, len, how, 0, 0])
            });
        traced.call(libc::SYS_close, [socket, 0, 0, 0, 0, 0])?;
        forget_all(listener);
        ensure!(sent? == len, "it sent less than a block");
        Ok(())
    };
    let sent = (|| {
        let mut to = [0_u8; 16]; // a sockaddr_in
        to[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        to[2..4].copy_from_slice(&port.to_be_bytes());
        to[4..8].copy_from_slice(&[127, 0, 0, 1]);
        OpenOptions::new()
            .write(true)
            .open(format!("/proc/{process}/mem"))?
            .write_all_at(&to, zeros)?;
        SENDS.into_iter().try_for_each(&send)
    })();
    traced.call(libc::SYS_munmap, [zeros, len, 0, 0, 0, 0])?;
    sent
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    use super::*;

    /// Threads stopped in calls the kernel has to start again, each in its own way.
    const WAITING: &str = r#"
import select, socket, sys, threading, time
a, b = socket.socketpair()
said = []
def sleeper():
    began = time.monotonic(); time.sleep(0.6); said.append(0.59 < time.monotonic() - began < 2)
def reader(): said.append(a.recv(4) == b"ping")
def poller():
    p = select.poll(); p.register(b, select.POLLIN); said.append(p.poll(700) == [])
def waiter(): said.append(event.wait(5))
event = threading.Event()
threads = [threading.Thread(target=t) for t in (sleeper, reader, poller, waiter)]
[t.start() for t in threads]
fds = len(__import__("os").listdir("/proc/self/fd"))
print("ready", flush=True)
assert sys.stdin.readline() == "go\n"
b.sendall(b"ping"); event.set()
[t.join() for t in threads]
assert fds == len(__import__("os").listdir("/proc/self/fd"))
print(said, flush=True)
"#;

    #[test]
    fn threads_that_were_made_to_send_go_on_as_if_nothing_had_been() {
        let mut child = Command::new("python3")
            .args(["-c", WAITING])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut to = child.stdin.take().unwrap();
        let mut from = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(from.next().unwrap().unwrap(), "ready");
        std::thread::sleep(std::time::Duration::from_millis(50));

        let held = Held::one(child.id() as i32);
        assert_eq!(use_up(&held).unwrap(), 5);
        assert_eq!(use_up(&held).unwrap(), 5);
        drop(held);

        writeln!(to, "go").unwrap();
        assert_eq!(from.next().unwrap().unwrap(), "[True, True, True, True]");
        assert!(child.wait().unwrap().success());
    }
}
