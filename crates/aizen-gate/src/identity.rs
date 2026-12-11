use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use aizen_core::{
    crypto::{HybridServer, IngressPolicy, IngressTls},
    error::ConfigError,
};
use arc_swap::ArcSwap;
use thiserror::Error;

use crate::{routing::normalized_name, TlsIdentity};

type Identities = HashMap<Arc<str>, Arc<IngressTls>>;

#[derive(Debug)]
pub(crate) struct IdentityPolicy {
    pub(crate) negotiation: IngressPolicy,
    pub(crate) client_ca: Option<Arc<rustls::RootCertStore>>,
}

#[derive(Debug)]
pub(crate) struct IdentityStore {
    policies: HashMap<Arc<str>, IdentityPolicy>,
    snapshot: ArcSwap<Identities>,
    reload: Mutex<()>,
}

impl IdentityStore {
    pub(crate) fn new(policies: HashMap<Arc<str>, IdentityPolicy>, identities: Identities) -> Self {
        Self {
            policies,
            snapshot: ArcSwap::from_pointee(identities),
            reload: Mutex::new(()),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<Arc<IngressTls>> {
        self.snapshot.load().get(name).cloned()
    }
}

#[derive(Debug, Error)]
pub enum ReloadError {
    #[error("identity reload is already running or unavailable")]
    Busy,
    #[error("identity reload must supply all configured domains")]
    Incomplete,
    #[error("unexpected identity domain {0:?}")]
    UnknownDomain(String),
    #[error("duplicate identity domain {0:?}")]
    DuplicateDomain(String),
    #[error("invalid identity for {domain}: {source}")]
    Identity {
        domain: String,
        #[source]
        source: ConfigError,
    },
}

/// Publishes complete TLS identity snapshots without touching routes or upstream pools.
#[derive(Clone, Debug)]
pub struct ReloadHandle(Arc<IdentityStore>, Option<Arc<crate::metrics::Metrics>>);

impl ReloadHandle {
    pub(crate) fn new(store: Arc<IdentityStore>) -> Self {
        Self(store, None)
    }

    pub(crate) fn with_metrics(mut self, metrics: Option<Arc<crate::metrics::Metrics>>) -> Self {
        self.1 = metrics;
        self
    }

    /// Validate the full replacement and publish it atomically on success.
    /// File reads and certificate parsing should run on a blocking worker.
    pub fn reload_identities(
        &self,
        identities: Vec<(String, TlsIdentity)>,
    ) -> Result<(), ReloadError> {
        let _reload = self.0.reload.try_lock().map_err(|_| ReloadError::Busy)?;
        if identities.len() != self.0.policies.len() {
            return Err(ReloadError::Incomplete);
        }
        let mut replacement = HashMap::with_capacity(identities.len());
        for (domain, identity) in identities {
            let name = normalized_name(&domain);
            let (name, policy) = self
                .0
                .policies
                .get_key_value(name.as_ref())
                .ok_or_else(|| ReloadError::UnknownDomain(domain.clone()))?;
            let std::collections::hash_map::Entry::Vacant(entry) =
                replacement.entry(Arc::clone(name))
            else {
                return Err(ReloadError::DuplicateDomain(domain));
            };
            let ingress = HybridServer::for_named_ingress_with_client_ca(
                policy.negotiation,
                name,
                identity.chain,
                identity.key,
                policy.client_ca.clone(),
            )
            .map_err(|source| ReloadError::Identity { domain, source })?
            .with_alpn(crate::http_alpn());
            entry.insert(Arc::new(ingress));
        }
        self.0.snapshot.store(Arc::new(replacement));
        if let Some(metrics) = &self.1 {
            metrics
                .reloads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
}
