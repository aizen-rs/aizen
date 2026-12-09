use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::Arc,
};

use crate::{ProbeError, Target};
use tokio::sync::Semaphore;

/// Holds the permit inside each blocking lookup, even if its caller times out.
#[derive(Debug)]
pub(crate) struct Resolver {
    permits: Arc<Semaphore>,
}

impl Resolver {
    pub(crate) fn new(concurrency: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(concurrency)),
        }
    }

    pub(crate) async fn resolve(
        &self,
        target: &Target,
    ) -> Result<impl ExactSizeIterator<Item = SocketAddr>, ProbeError> {
        if let Ok(ip) = target.host().parse::<IpAddr>() {
            return Ok(Addresses::Literal(std::iter::once(SocketAddr::new(
                ip,
                target.port(),
            ))));
        }
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .expect("the resolver never closes its semaphore");
        let host = target.host().to_owned();
        let port = target.port();
        let addresses = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            (host.as_str(), port).to_socket_addrs()
        })
        .await
        .map_err(|error| ProbeError::DnsResolution(error.to_string()))?
        .map_err(|error| ProbeError::DnsResolution(error.to_string()))?;
        Ok(Addresses::Resolved(addresses))
    }
}

enum Addresses {
    Literal(std::iter::Once<SocketAddr>),
    Resolved(std::vec::IntoIter<SocketAddr>),
}

impl Iterator for Addresses {
    type Item = SocketAddr;

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.len();
        (len, Some(len))
    }

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Literal(address) => address.next(),
            Self::Resolved(addresses) => addresses.next(),
        }
    }
}

impl ExactSizeIterator for Addresses {
    fn len(&self) -> usize {
        match self {
            Self::Literal(address) => address.len(),
            Self::Resolved(addresses) => addresses.len(),
        }
    }
}
