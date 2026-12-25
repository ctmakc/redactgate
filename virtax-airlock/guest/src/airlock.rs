//! The host service, over plain HTTP on the way between a machine and its own worker.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::watch::Print;

pub struct Airlock {
    base: String,
    agent: ureq::Agent,
}

#[derive(Deserialize)]
pub struct Begun {
    pub machine: String,
    pub seal: String,
    pub key: String,
    pub salt: String,
    pub watch: Vec<Print>,
    pub too_short: u64,
}

#[derive(Deserialize)]
pub struct Inspected {
    pub watch: Vec<Print>,
    pub too_short: u64,
}

#[derive(serde::Serialize, Default, Clone, Debug)]
pub struct Report {
    pub files: usize,
    pub bytes: usize,
    pub masked: usize,
    /// Threads that were made to use up their send buffers.
    pub threads: usize,
    /// Values of fewer than eight bytes: too common a sight in memory to be looked for.
    pub too_short: u64,
    pub left: usize,
    /// What the kernel uses the pages of those left for.
    pub left_in: BTreeMap<String, usize>,
    pub searched_mb: u64,
    pub wiped_mb: usize,
    pub ms: u64,
    /// When each step was done, in milliseconds since the start.
    pub steps: Vec<(&'static str, u64)>,
}

pub enum Unseal {
    Key(String),
    /// The seal is another machine's: this one was started from its memory.
    NotOurs,
    NotYet,
}

impl Airlock {
    pub fn at(host: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(500))
            .timeout(Duration::from_secs(4))
            .max_idle_connections(0)
            .build();
        Self {
            base: format!("http://{host}/airlock"),
            agent,
        }
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: &[u8]) -> Result<T> {
        match self
            .agent
            .post(&format!("{}/{path}", self.base))
            .send_bytes(body)
        {
            Ok(answer) => answer
                .into_json()
                .with_context(|| format!("the airlock's answer to {path}")),
            Err(ureq::Error::Status(code, _)) => bail!("the airlock answered {code} to {path}"),
            Err(error) => Err(error).context("the airlock can not be reached"),
        }
    }

    /// The id of the machine this is, by the address it calls from.
    pub fn who(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Id {
            machine: String,
        }
        let answer = self
            .agent
            .get(&format!("{}/id", self.base))
            .call()
            .context("the airlock can not be reached")?;
        Ok(answer.into_json::<Id>()?.machine)
    }

    pub fn begin(&self) -> Result<Begun> {
        self.post("seal", b"")
    }

    pub fn inspect(&self, seal: &str, piece: &[u8]) -> Result<Inspected> {
        self.post(&format!("seal/{seal}/inspect"), piece)
    }

    /// Receives zeros, to use up the network card's receive ring.
    pub fn zeros(&self) -> Result<()> {
        let answer = self
            .agent
            .get(&format!("{}/zeros", self.base))
            .call()
            .context("the airlock can not be reached")?;
        std::io::copy(&mut answer.into_reader(), &mut std::io::sink())?;
        Ok(())
    }

    pub fn finish(&self, seal: &str, report: &Report) -> Result<String> {
        let answer: Value =
            self.post(&format!("seal/{seal}/finish"), &serde_json::to_vec(report)?)?;
        Ok(answer["receipt"]
            .as_str()
            .context("the airlock gave no receipt")?
            .to_owned())
    }

    pub fn unseal(&self, machine: &str, seal: &str) -> Unseal {
        let asked = json!({"machine": machine, "seal": seal}).to_string();
        match self
            .agent
            .post(&format!("{}/unseal", self.base))
            .timeout(Duration::from_secs(1))
            .send_bytes(asked.as_bytes())
        {
            Ok(answer) => match answer.into_json::<Value>() {
                Ok(value) => value["key"]
                    .as_str()
                    .map_or(Unseal::NotYet, |key| Unseal::Key(key.to_owned())),
                Err(_) => Unseal::NotYet,
            },
            Err(ureq::Error::Status(403, answer)) => match answer.into_json::<Value>() {
                Ok(value) if value["error"]["code"] == "not_yours" => Unseal::NotOurs,
                _ => Unseal::NotYet,
            },
            Err(_) => Unseal::NotYet,
        }
    }
}
