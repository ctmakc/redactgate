//! Another process's thread, held by ptrace as a debugger would hold it: it can be made to make
//! system calls, and its registers can be read and set. It goes on where it was afterwards.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

/// NT_X86_XSTATE: all of the vector registers.
const XSTATE: usize = 0x202;
const MOST_VECTORS: usize = 16 << 10;

/// A thread this one may put system calls to, until it is dropped.
pub struct Traced {
    thread: i32,
    before: libc::user_regs_struct,
    /// Where the thread's process has a `syscall` instruction.
    gate: u64,
}

fn ptrace(request: libc::c_int, thread: i32, address: usize, data: usize) -> io::Result<()> {
    // SAFETY: the callers pass what each request asks for; `data` points to a live struct
    // of the right kind where a request reads or writes one.
    let answer = unsafe { libc::ptrace(request, thread, address, data) };
    if answer == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn wait(thread: i32) -> Result<i32> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is written to and lives.
        let got = unsafe { libc::waitpid(thread, &raw mut status, libc::__WALL) };
        if got == thread {
            ensure!(libc::WIFSTOPPED(status), "it ended");
            return Ok(status);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error).context("waitpid");
        }
    }
}

/// A `syscall` instruction in the vDSO, which every process has.
fn gate(process: i32) -> Result<u64> {
    let maps = fs::read_to_string(format!("/proc/{process}/maps"))?;
    let line = maps
        .lines()
        .find(|l| l.ends_with("[vdso]"))
        .context("no vDSO")?;
    let (from, to) = line
        .split(' ')
        .next()
        .and_then(|r| r.split_once('-'))
        .context("maps")?;
    let (from, to) = (u64::from_str_radix(from, 16)?, u64::from_str_radix(to, 16)?);
    let mut code = vec![0; usize::try_from(to - from)?];
    OpenOptions::new()
        .read(true)
        .open(format!("/proc/{process}/mem"))?
        .read_exact_at(&mut code, from)?;
    let at = code
        .windows(2)
        .position(|w| w == [0x0F, 0x05])
        .context("no syscall instruction in the vDSO")?;
    Ok(from + at as u64)
}

impl Traced {
    pub fn new(process: i32, thread: i32) -> Result<Self> {
        let gate = gate(process)?;
        ptrace(
            libc::PTRACE_SEIZE,
            thread,
            0,
            libc::PTRACE_O_TRACESYSGOOD as usize,
        )
        .context("seize")?;
        // SAFETY: the struct is numbers, for which zero is a value.
        let mut traced = Self {
            thread,
            before: unsafe { std::mem::zeroed() },
            gate,
        };
        ptrace(libc::PTRACE_INTERRUPT, thread, 0, 0).context("interrupt")?;
        wait(thread)?;
        let to = &raw mut traced.before as usize;
        ptrace(libc::PTRACE_GETREGS, thread, 0, to).context("registers")?;
        ensure!(traced.before.cs == 0x33, "not a 64-bit thread");
        Ok(traced)
    }

    /// Has the thread make one system call.
    pub fn call(&self, number: libc::c_long, given: [u64; 6]) -> Result<u64> {
        let mut set = self.before;
        set.rip = self.gate;
        set.rax = u64::try_from(number)?;
        set.orig_rax = u64::MAX; // it is in no call that would have to be started again
        [set.rdi, set.rsi, set.rdx, set.r10, set.r8, set.r9] = given;
        ptrace(
            libc::PTRACE_SETREGS,
            self.thread,
            0,
            &raw const set as usize,
        )?;
        let mut stops = 0;
        // One stop at the call's entry and one at its exit; others are let pass.
        while stops < 2 {
            ptrace(libc::PTRACE_SYSCALL, self.thread, 0, 0)?;
            let status = wait(self.thread)?;
            if libc::WSTOPSIG(status) == libc::SIGTRAP | 0x80 {
                stops += 1;
            } else if status >> 16 != libc::PTRACE_EVENT_STOP {
                bail!("stopped by signal {} in between", libc::WSTOPSIG(status));
            }
        }
        let mut now = self.before;
        ptrace(libc::PTRACE_GETREGS, self.thread, 0, &raw mut now as usize)?;
        let answer = now.rax.cast_signed();
        if (-4095..0).contains(&answer) {
            return Err(io::Error::from_raw_os_error(i32::try_from(-answer)?))
                .context(format!("call {number}"));
        }
        Ok(now.rax)
    }
}

impl Traced {
    /// The thread's vector registers, in the form the kernel keeps them in. A copy goes through
    /// them, so they may hold what was copied last.
    pub fn vectors(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut state = Zeroizing::new(vec![0_u8; MOST_VECTORS]);
        let mut part = libc::iovec {
            iov_base: state.as_mut_ptr().cast(),
            iov_len: state.len(),
        };
        ptrace(
            libc::PTRACE_GETREGSET,
            self.thread,
            XSTATE,
            &raw mut part as usize,
        )
        .context("vector registers")?;
        state.truncate(part.iov_len);
        Ok(state)
    }

    pub fn set_vectors(&self, state: &[u8]) -> Result<()> {
        let part = libc::iovec {
            iov_base: state.as_ptr().cast_mut().cast(),
            iov_len: state.len(),
        };
        ptrace(
            libc::PTRACE_SETREGSET,
            self.thread,
            XSTATE,
            &raw const part as usize,
        )
        .context("vector registers")
    }
}

impl Drop for Traced {
    fn drop(&mut self) {
        // With its registers it is back where it was: held, in the call it was stopped in,
        // which the kernel starts again once it goes on.
        let _ = ptrace(
            libc::PTRACE_SETREGS,
            self.thread,
            0,
            &raw const self.before as usize,
        );
        let _ = ptrace(libc::PTRACE_DETACH, self.thread, 0, 0);
    }
}
