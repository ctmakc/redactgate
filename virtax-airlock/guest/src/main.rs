//! RedactGate Airlock inside a virtax machine: a guest service.

mod airlock;
mod buffers;
mod heap;
mod memory;
mod processes;
mod seal;
mod service;
mod thread;
mod watch;

use std::sync::Arc;

use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

use crate::service::Service;

#[global_allocator]
static HEAP: heap::Clearing = heap::Clearing;

#[allow(clippy::all, dead_code)]
mod proto {
    pub mod virtax {
        pub mod init {
            tonic::include_proto!("virtax.init");
        }
    }
    pub mod airlock {
        tonic::include_proto!("airlock.v1");
    }
}

use proto::airlock::airlock_server::{Airlock, AirlockServer};
use proto::airlock::{AttestRequest, Attestation, StateAnswer, StateRequest};
use proto::virtax::init::guest_server::{Guest, GuestServer};
use proto::virtax::init::{ConfigureAnswer, ConfigureRequest, Hook, HookAnswer, HookRequest};

#[derive(Clone, Default)]
struct Served(Arc<Service>);

fn failed(error: impl std::fmt::Display) -> Status {
    Status::internal(error.to_string())
}

/// How long this kernel has been up. It goes on counting in a fork.
fn uptime() -> f64 {
    let text = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    text.split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(f64::MAX)
}

#[tonic::async_trait]
impl Guest for Served {
    async fn configure(
        &self,
        request: Request<ConfigureRequest>,
    ) -> Result<Response<ConfigureAnswer>, Status> {
        let request = request.into_inner();
        let service = Arc::clone(&self.0);
        let first = service.attest().machine.is_empty();
        if let Err(error) = service.configure(request.machine, &request.config) {
            service.note(&error);
            return Err(Status::invalid_argument(format!("{error:#}")));
        }
        if first {
            std::thread::spawn(move || {
                if let Err(error) = service.clean_up() {
                    service.note(&error);
                }
            });
        }
        Ok(Response::new(ConfigureAnswer { configured: true }))
    }

    async fn hook(&self, request: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
        let service = Arc::clone(&self.0);
        let moment = request.into_inner().moment();
        tokio::task::spawn_blocking(move || {
            let done = match moment {
                Hook::BeforeCapture => service.before_capture(),
                Hook::AfterStartFromPoint => service.after_start_from_point(),
                Hook::AfterWake => {
                    service.wait_for_the_end();
                    Ok(())
                }
            };
            if let Err(error) = done {
                service.note(&error);
                return Err(failed(format!("{error:#}")));
            }
            if moment == Hook::BeforeCapture {
                std::thread::spawn(move || service.wait_for_the_end());
            }
            Ok(Response::new(HookAnswer { done: true }))
        })
        .await
        .map_err(failed)?
    }
}

#[tonic::async_trait]
impl Airlock for Served {
    async fn attest(&self, _: Request<AttestRequest>) -> Result<Response<Attestation>, Status> {
        let service = Arc::clone(&self.0);
        let says = tokio::task::spawn_blocking(move || service.attest())
            .await
            .map_err(failed)?;
        Ok(Response::new(Attestation {
            machine: says.machine,
            uptime: uptime(),
            parent: says.parent,
            receipt: says.receipt,
        }))
    }

    async fn state(&self, _: Request<StateRequest>) -> Result<Response<StateAnswer>, Status> {
        let service = Arc::clone(&self.0);
        let json = tokio::task::spawn_blocking(move || service.describe())
            .await
            .map_err(failed)?;
        Ok(Response::new(StateAnswer { json }))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let socket = std::env::args().next_back().unwrap_or_default();
    anyhow::ensure!(
        socket.starts_with('/'),
        "init names the socket as the last argument"
    );
    match std::fs::remove_file(&socket) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let listener = UnixListener::bind(&socket)?;
    let served = Served::default();
    tonic::transport::Server::builder()
        .add_service(GuestServer::new(served.clone()))
        .add_service(AirlockServer::new(served))
        .serve_with_incoming(UnixListenerStream::new(listener))
        .await?;
    Ok(())
}
