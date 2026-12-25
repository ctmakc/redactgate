//! What happens at each moment: before a capture, after it, in a fork, after a wake.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use crate::airlock::{Airlock, Report, Unseal};
use crate::buffers;
use crate::heap::clear_stack;
use crate::memory::{self, Memory};
use crate::processes::{Held, Masks};
use crate::seal;
use crate::watch::{Print, Watch};

/// Init gives a service five seconds to answer a hook, and then captures without it.
const BUDGET: Duration = Duration::from_millis(4500);
const LARGEST: usize = 64 << 20;
const PIECE: usize = 1 << 20;
/// How far two pieces of a file overlap, so that a value cut by an edge is whole in one.
const OVERLAP: usize = 4 << 10;

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The host service's address: `at` in cluster.toml.
    pub host: String,
    /// Files and directories whose files are sealed.
    #[serde(default)]
    pub seal: Vec<PathBuf>,
}

/// A machine under seal. What is dropped of it is let go: the processes go on.
struct Sealed {
    machine: String,
    seal: String,
    files: Vec<PathBuf>,
    masks: Masks,
    receipt: Option<String>,
    // Last: the processes may only go on once all else is done.
    held: Held,
}

#[derive(Default)]
struct State {
    machine: String,
    config: Option<Config>,
    sealed: Option<Sealed>,
    /// The machine this one's memory is from, and the receipt of the seal it was under.
    descent: Option<(String, Option<String>)>,
    last: Option<Report>,
    failure: Option<String>,
}

#[derive(Default)]
pub struct Service(Mutex<State>);

pub struct Attested {
    pub machine: String,
    pub parent: String,
    pub receipt: String,
}

impl Service {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn configure(&self, machine: String, config: &str) -> Result<()> {
        let config: Config = serde_json::from_str(config).context(
            "the config must be like {\"host\": \"10.64.255.201\", \"seal\": [\"/work\"]}",
        )?;
        let mut state = self.state();
        if state.machine.is_empty() {
            state.machine = machine;
        }
        state.config = Some(config);
        Ok(())
    }

    pub fn attest(&self) -> Attested {
        let state = self.state();
        let (parent, receipt) = state.descent.clone().unwrap_or_default();
        Attested {
            machine: state.machine.clone(),
            parent,
            receipt: receipt.unwrap_or_default(),
        }
    }

    pub fn describe(&self) -> String {
        let state = self.state();
        json!({
            "machine": state.machine,
            "sealed_now": state.sealed.is_some(),
            "parent": state.descent.as_ref().map(|d| &d.0),
            "last_seal": state.last,
            "last_failure": state.failure,
        })
        .to_string()
    }

    pub fn note(&self, failure: &anyhow::Error) {
        eprintln!("airlock: {failure:#}");
        self.state().failure = Some(format!("{failure:#}"));
    }

    /// Seals the machine. Whatever goes wrong, everything is put back at once and there is no
    /// receipt: the capture goes on, and what is started from it is not let through.
    pub fn before_capture(&self) -> Result<()> {
        let until = Instant::now() + BUDGET;
        let mut state = self.state();
        ensure!(state.sealed.is_none(), "the machine is sealed already");
        state.failure = None;
        state.last = None;
        let config = state.config.clone().context("not configured yet")?;
        let (sealed, report) = seal_all(&config, until)?;
        println!(
            "airlock: sealed: {report:?}, held {} processes, masked in {:?}",
            sealed.held.count(),
            sealed.masks.names()
        );
        state.last = Some(report);
        state.sealed = Some(sealed);
        Ok(())
    }

    /// Asks for the seal's key until the capture is over, then puts everything back.
    pub fn wait_for_the_end(&self) {
        loop {
            // Asked without the lock: in a fork this very question may have been cut off
            // halfway, and its hook must not wait for it to time out.
            let (host, machine, seal) = {
                let state = self.state();
                let (Some(sealed), Some(config)) = (&state.sealed, &state.config) else {
                    return;
                };
                (
                    config.host.clone(),
                    sealed.machine.clone(),
                    sealed.seal.clone(),
                )
            };
            let answer = Airlock::at(&host).unseal(&machine, &seal);
            let mut state = self.state();
            if state
                .sealed
                .as_ref()
                .is_none_or(|sealed| sealed.seal != seal)
            {
                return;
            }
            match answer {
                Unseal::Key(key) => {
                    let key = Zeroizing::new(key);
                    if let Some(sealed) = state.sealed.take()
                        && let Err(error) = put_back(sealed, &key)
                    {
                        state.failure = Some(format!("{error:#}"));
                        eprintln!("airlock: {error:#}");
                    }
                    clear_stack();
                    return;
                }
                Unseal::NotOurs => {
                    become_fork(&mut state);
                    return;
                }
                Unseal::NotYet => {}
            }
            drop(state);
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// In a machine started from another's point: what was sealed is that one's, and goes.
    pub fn after_start_from_point(&self) -> Result<()> {
        let mut state = self.state();
        become_fork(&mut state);
        let host = state
            .config
            .as_ref()
            .context("not configured yet")?
            .host
            .clone();
        drop(state);
        // Init tells a service that lived through the start nothing of its new machine.
        let until = Instant::now() + BUDGET;
        loop {
            match Airlock::at(&host).who() {
                Ok(machine) => {
                    self.state().machine = machine;
                    return Ok(());
                }
                Err(error) if Instant::now() > until => return Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    /// Sealed files found when the service starts: the machine was off while it was sealed,
    /// or the service was started again. Its own are opened, another machine's removed.
    pub fn clean_up(&self) -> Result<()> {
        let (machine, config) = {
            let state = self.state();
            (
                state.machine.clone(),
                state.config.clone().context("not configured yet")?,
            )
        };
        let airlock = Airlock::at(&config.host);
        for path in seal::files(&config.seal)?.1 {
            let header = seal::header_of(&path)?;
            loop {
                match airlock.unseal(&header.machine, &header.seal) {
                    Unseal::Key(key) => {
                        let key = key_of(&Zeroizing::new(key))?;
                        seal::unseal(&path, &key)?;
                        break;
                    }
                    Unseal::NotOurs => {
                        ensure!(
                            machine != header.machine,
                            "the airlock takes this machine for another"
                        );
                        seal::discard(&path)?;
                        break;
                    }
                    Unseal::NotYet => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        }
        Ok(())
    }
}

fn become_fork(state: &mut State) {
    let parent = std::mem::take(&mut state.machine);
    if parent.is_empty() {
        return; // done already
    }
    let mut receipt = None;
    if let Some(sealed) = state.sealed.take() {
        receipt.clone_from(&sealed.receipt);
        for path in &sealed.files {
            if let Err(error) = seal::discard(path) {
                eprintln!("airlock: {}: {error:#}", path.display());
            }
        }
    }
    state.descent = Some((parent, receipt));
}

fn key_of(text: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(text, &mut *key).context("the airlock's key is not a key")?;
    Ok(key)
}

fn put_back(sealed: Sealed, key: &str) -> Result<()> {
    let key = key_of(key)?;
    let Sealed {
        files, masks, held, ..
    } = sealed;
    let mut failed = masks.lift(&key).err();
    for path in &files {
        match seal::unseal(path, &key) {
            Ok(true) => {}
            Ok(false) => eprintln!(
                "airlock: {} was written while sealed; both are kept",
                path.display()
            ),
            Err(error) => failed = Some(error),
        }
    }
    drop(held);
    failed.map_or(Ok(()), Err)
}

fn seal_all(config: &Config, until: Instant) -> Result<(Sealed, Report)> {
    let began = Instant::now();
    let airlock = Airlock::at(&config.host);
    let mut begun = airlock.begin()?;
    let mut key = key_of(&begun.key)?;
    begun.key.zeroize();
    let mut sealed = Sealed {
        machine: begun.machine.clone(),
        seal: begun.seal.clone(),
        files: Vec::new(),
        masks: Masks::default(),
        receipt: None,
        held: Held::all()?,
    };
    let mut report = Report {
        too_short: begun.too_short,
        ..Report::default()
    };
    match fill(
        config,
        &airlock,
        &begun,
        &mut key,
        &mut sealed,
        &mut report,
        began,
        until,
    ) {
        Ok(()) => Ok((sealed, report)),
        Err(error) => {
            let error = error.context(format!("not sealed; done until then: {:?}", report.steps));
            // The key may be gone from here by now; the airlock has it, but gives it only once
            // the capture is over. Until then the machine waits.
            if key.iter().any(|b| *b != 0) {
                put_back(sealed, &hex::encode(*key))
                    .context("putting everything back failed too")?;
            } else {
                loop {
                    if let Unseal::Key(key) = airlock.unseal(&sealed.machine, &sealed.seal) {
                        put_back(sealed, &Zeroizing::new(key))?;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fill(
    config: &Config,
    airlock: &Airlock,
    begun: &crate::airlock::Begun,
    key: &mut [u8; 32],
    sealed: &mut Sealed,
    report: &mut Report,
    began: Instant,
    until: Instant,
) -> Result<()> {
    let mut prints: Vec<Print> = begun.watch.clone();
    let (open, _) = seal::files(&config.seal)?;
    for path in open {
        ensure!(Instant::now() < until, "sealing ran out of time");
        let plain = seal::read_whole(&path)?;
        report.bytes += plain.len();
        ensure!(
            report.bytes <= LARGEST,
            "more than {} MiB to seal",
            LARGEST >> 20
        );
        if plain.is_empty() {
            continue;
        }
        let mut at = 0;
        loop {
            let to = plain.len().min(at + PIECE);
            let found = airlock.inspect(&begun.seal, &plain[at..to])?;
            report.too_short += found.too_short;
            prints.extend(found.watch);
            if to == plain.len() {
                break;
            }
            at = to - OVERLAP;
        }
        // Named before it is made: if sealing fails halfway, it is looked at.
        seal::seal(&path, &plain, key, &begun.machine, &begun.seal)?;
        sealed.files.push(seal::sealed_name(&path));
        report.files += 1;
    }
    let step = |report: &mut Report, name| {
        report.steps.push((
            name,
            u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
        ));
    };
    step(report, "files");
    let salt = hex::decode(&begun.salt).context("the airlock's salt is not hex")?;
    let watch = Watch::new(&salt, &prints)?;
    sealed.masks.put(&sealed.held, &watch, key)?;
    report.masked = sealed.masks.count();
    step(report, "processes");
    report.threads = buffers::use_up(&sealed.held)?;
    airlock.zeros()?;
    step(report, "network");
    key.zeroize();
    clear_stack();
    buffers::fill_slabs()?;
    buffers::fill_threads()?;
    buffers::change_the_channel()?;
    buffers::fill_slabs()?;
    step(report, "slabs");

    memory::drop_caches()?;
    step(report, "caches");
    let memory = Memory::open()?;
    let mut places = memory.search(&watch, until)?;
    step(report, "search");
    if !places.is_empty() {
        report.wiped_mb = memory.wipe_free(&watch, &places, began + BUDGET / 2, || {
            airlock.zeros()?;
            buffers::use_up_own()?;
            buffers::fill_threads()?;
            buffers::change_the_channel()
        })? >> 20;
        step(report, "wipe");
        places = memory.search(&watch, until)?;
        step(report, "search again");
    }
    report.left = places.len();
    report.left_in = memory.uses(&places);
    report.searched_mb = memory.megabytes();
    report.ms = u64::try_from(began.elapsed().as_millis())?;
    ensure!(Instant::now() < until, "sealing ran out of time");
    sealed.receipt = Some(airlock.finish(&begun.seal, report)?);
    Ok(())
}
