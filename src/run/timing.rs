//! Where a request's time went: DNS and connection timing recorded inside the HTTP client.
//!
//! The client pools connections and may open one that ends up serving a later request, so a recorded
//! connection counts only when its socket addresses match those of the response being timed.

use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper_util::client::legacy::connect::dns::GaiResolver;
use hyper_util::client::legacy::connect::{Connection, HttpInfo};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tower_layer::Layer;
use tower_service::Service;

use super::results::RequestTiming;

tokio::task_local! {
    /// Lookup time of the connection being opened by the current task.
    static DNS: Arc<OnceLock<Duration>>;
}

struct Opened {
    started: Instant,
    addresses: (SocketAddr, SocketAddr),
    dns: Option<Duration>,
    /// TCP connect, any proxy tunnel, and TLS handshake, without the DNS lookup.
    connect: Duration,
}

type OpenedLog = Arc<Mutex<Vec<Opened>>>;

/// An HTTP client that knows how long its connections took to open. Used by one request at a time.
pub(super) struct HttpClient {
    client: reqwest::blocking::Client,
    opened: OpenedLog,
}

impl HttpClient {
    pub(super) fn build(builder: reqwest::blocking::ClientBuilder) -> reqwest::Result<Self> {
        let opened = OpenedLog::default();
        let client = builder
            .dns_resolver(Arc::new(TimedResolver))
            .connector_layer(TimedLayer(Arc::clone(&opened)))
            .build()?;
        Ok(Self { client, opened })
    }

    /// Start timing a send.
    pub(super) fn start(&self) -> Instant {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        Instant::now()
    }

    /// Timing of a send that began at `started` and whose response headers came at `received`.
    pub(super) fn timing(
        &self,
        started: Instant,
        received: Instant,
        response: &reqwest::blocking::Response,
    ) -> RequestTiming {
        let used = response.extensions().get::<HttpInfo>().map(addresses);
        let opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        let connection = opened
            .iter()
            .find(|opened| Some(opened.addresses) == used && opened.started >= started);
        RequestTiming {
            dns_ms: connection.and_then(|opened| opened.dns).map(millis),
            connect_ms: connection.map(|opened| millis(opened.connect)),
            headers_ms: millis(received - started),
            download_ms: None,
        }
    }
}

impl Deref for HttpClient {
    type Target = reqwest::blocking::Client;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

pub(super) fn millis(duration: Duration) -> u64 {
    duration.as_millis() as u64
}

fn addresses(info: &HttpInfo) -> (SocketAddr, SocketAddr) {
    (info.local_addr(), info.remote_addr())
}

/// The system resolver reqwest uses by default, timed.
struct TimedResolver;

impl Resolve for TimedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = DNS.try_with(Arc::clone).ok();
        Box::pin(async move {
            let name = name.as_str().parse()?;
            let started = Instant::now();
            let found = GaiResolver::new().call(name).await?;
            if let Some(lookup) = lookup {
                let _ = lookup.set(started.elapsed());
            }
            Ok(Box::new(found) as Addrs)
        })
    }
}

#[derive(Clone)]
struct TimedLayer(OpenedLog);

impl<S> Layer<S> for TimedLayer {
    type Service = TimedConnector<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TimedConnector {
            inner,
            opened: Arc::clone(&self.0),
        }
    }
}

#[derive(Clone)]
struct TimedConnector<S> {
    inner: S,
    opened: OpenedLog,
}

impl<S, R> Service<R> for TimedConnector<S>
where
    S: Service<R>,
    S::Response: Connection,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, target: R) -> Self::Future {
        let log = Arc::clone(&self.opened);
        let lookup = Arc::new(OnceLock::new());
        let started = Instant::now();
        let connecting = DNS.scope(Arc::clone(&lookup), self.inner.call(target));
        Box::pin(async move {
            let connection = connecting.await?;
            let total = started.elapsed();
            let mut info = http::Extensions::new();
            connection.connected().get_extras(&mut info);
            if let Some(info) = info.get::<HttpInfo>() {
                let dns = lookup.get().copied();
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Opened {
                        started,
                        addresses: addresses(info),
                        dns,
                        connect: total.saturating_sub(dns.unwrap_or_default()),
                    });
            }
            Ok(connection)
        })
    }
}
