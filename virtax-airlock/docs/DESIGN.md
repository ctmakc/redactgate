# How the airlock works, and what it does not do

## What is protected

**Values**: what RedactGate's packs and [`credentials.py`](../host/airlock_host/credentials.py) find in a machine's
model calls and in the files of its sealed directories. SINs, SSNs, IBANs, cards, e-mails, phones, names next to
a label such as "Client:", API keys, PEM keys, passwords in URLs, `NAME_TOKEN=...`.

**From whom**: whoever gets a fork, a point or a point's disk, and the model's provider. The machine's own programs are
trusted with its data: the airlock guards the ways out, it does not hide a value from the agent that works with it.

## A call

1. The worker says which machine an address belongs to (`WhoIs`). A machine never names itself.
2. The gate looks at the machine's record: is its egress closed, does it have the guest service.
3. The gate asks the guest service what the machine started from. A machine whose kernel has been up longer than the
   machine has existed is a fork, whatever it says. A fork needs a receipt: signed by the airlock, for its parent, with zero left.
4. Every field of the request is walked. A field the airlock does not know, or content that is not text, is refused.
5. Values become placeholders from a vault of that machine's own; the answer's placeholders become values. A fork has
   another vault, so a placeholder it was left with opens nothing.

## A capture

`before-capture` has five seconds. In them, in this order:

1. **Begin.** The host makes the seal's key from its master key, the machine and a new seal number, and sends it with
   a salt and *fingerprints* of the values: length, a rolling hash, a salted SHA-256. The guest service is never told the values.
2. **Hold.** Every other process is stopped, and found again until no new one turns up.
3. **Files** under the sealed directories go to `NAME.sealed` (AES-256-GCM); the original is overwritten and cut to nothing.
   It stays the same inode, so a program that has it open is not disturbed.
4. **Processes.** Each writable mapping is searched through `/proc/PID/mem`. A value is replaced with asterisks of its
   length; what stood there is kept encrypted under the seal's key. Vector registers are read with ptrace and treated the
   same, since a copy goes through them.
5. **Buffers in use**, below.
6. The key is wiped, page cache and dentries are dropped.
7. **Search** of all RAM through `/proc/kcore`. If anything is found, free memory is wiped in steps until it is gone or
   wiping stops helping, and all of it is searched again.
8. **Finish.** What is left is reported, with what kind of page holds it, and the airlock signs the receipt.

If any step fails or the time runs out, all is put back at once and there is no receipt.

The machine captured then asks for the key every so often. The host asks the control API whether a point of the machine
is still being taken, and until then says no: otherwise the values could be back in memory before the picture is taken.
A fork asks too and is refused, since the seal is another machine's: it deletes the sealed files and goes on.

## Where a value hides in a kernel

Found one by one, by searching and looking whose page it was:

| Where | What is done |
|---|---|
| Page cache of files read | `drop_caches`, after the files are sealed |
| A thread's 32 KB send block, kept until the thread fills it | Each held thread is made, by ptrace, to send zeros to a socket of ours, and gets its registers back |
| The network card's receive ring | 2 MB of zeros are fetched from the airlock |
| The receive ring of the channel to the host, which `vx machine exec` input comes through | Connections to a port where nothing listens: each refusal uses up one buffer. The kernel would reuse the same page at once, so what it frees is taken from it in between |
| Freed slab objects | Filled by messages of the same sizes, local ones for the slabs that count towards a container and UDP for the others |
| Per-CPU lists of freed blocks of 1, 2, 4 and 8 pages, which are not "free memory" | Messages of a size that takes one of each |
| Free pages of processes and free pages of the kernel, which Linux keeps apart | Anonymous memory for the first, pipes for the second |
| The vector registers of threads that ended | New threads, which start with a copy of ours |
| Our own search: its buffer, the hash's stack, and the page `/proc/kcore` is read through | Cleared after every look, the last by reading a harmless page |

None of this is a promise that no other place exists. That is what the search is for: it reads every byte of RAM the
kernel shows, and what it finds counts against the point.

## What it does not protect from

- **What the detector does not find.** It is made of patterns and checksums. A name in the middle of a sentence passes.
- **Values the airlock has never seen.** A secret outside the sealed directories that was never in a model call is not on the
  list, and nobody looks for it.
- **Other forms of a value.** Base64, gzip, UTF-16, or a number the agent wrote without its spaces is another string. Values under 8
  bytes are not searched for, and are counted in the receipt as `too_short`.
- **Other disks and directories.** Outside the sealed directories, values are not looked for on disk, only in memory.
- **A hostile root in the machine.** It can write a value to a disk or say nothing to anyone. The receipt is about accidents and
  about agents that were tricked, not about an attacker who owns the kernel. Programs of a container image do not see the
  guest service at all: it runs outside their PID namespace.
- **Relays.** A machine with closed egress can still talk to its neighbours on a virtax network. Give untrusted machines a
  network of their own.
- **Other guest services.** They have hooks of their own to answer, so they are not held. Their memory is searched.
- **Mapped files.** A sealed file that a program has mapped and reads without holding its own copy will fault for that program if it
  runs in a fork.
- **Live migration.** A machine's vault is in the memory of its worker's airlock. After a move the watch list is rebuilt from the sealed
  directories and from calls made since.
- **The airlock's API key** reads points. virtax has no narrower key yet, so it is as strong as the key it was given.
- **arm64.** It builds, but registers and send blocks are done on x86-64 only.
