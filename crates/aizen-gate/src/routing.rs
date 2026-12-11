use std::{
    borrow::Cow,
    collections::{hash_map::Entry, HashMap},
    sync::Arc,
};

use aizen_core::{
    crypto::{HybridServer, IngressConnection, IngressPolicy, IngressTls},
    error::ProbeError,
};
use http::uri::Authority;
use hyper::{body::Incoming, header, Request, Uri, Version};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, DnsName, PrivateKeyDer};
use tokio::{net::TcpStream, sync::Semaphore};

use crate::{
    identity::{IdentityPolicy, IdentityStore, ReloadHandle},
    upstream::Upstream,
    GateError, GateLimits, HttpLimits,
};

/// Server identity material consumed when constructing a virtual host.
pub struct TlsIdentity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// An exact SNI route with its own TLS policy and upstream trust roots.
pub struct VirtualHostConfig {
    pub domain: String,
    pub identity: TlsIdentity,
    pub policy: IngressPolicy,
    /// Trust roots for required downstream client authentication, if enabled.
    pub client_ca: Option<Arc<RootCertStore>>,
    pub upstream: Uri,
    pub upstream_roots: RootCertStore,
}

#[derive(Debug)]
pub(crate) struct Route {
    pub(crate) ingress: IngressTls,
    pub(crate) upstream: Arc<Upstream>,
}

#[derive(Debug)]
pub(crate) enum Routing {
    Single(Box<Route>),
    Sni {
        upstreams: HashMap<Arc<str>, Arc<Upstream>>,
        identities: Arc<IdentityStore>,
    },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum IngressError {
    #[error("no configured route matches the client SNI")]
    UnknownName,
    #[error(transparent)]
    Tls(#[from] ProbeError),
}

impl Routing {
    pub(crate) async fn build(
        configs: Vec<VirtualHostConfig>,
        limits: GateLimits,
        http: HttpLimits,
        global_connections: Arc<Semaphore>,
    ) -> Result<Self, GateError> {
        if configs.is_empty() {
            return Err(GateError::NoRoutes);
        }
        const MAX_VIRTUAL_HOSTS: usize = 256;
        if configs.len() > MAX_VIRTUAL_HOSTS {
            return Err(GateError::TooManyRoutes(MAX_VIRTUAL_HOSTS));
        }
        let mut upstreams = HashMap::with_capacity(configs.len());
        let mut policies = HashMap::with_capacity(configs.len());
        let mut identities = HashMap::with_capacity(configs.len());
        for config in configs {
            let name = normalized_name(&config.domain);
            if name.parse::<std::net::IpAddr>().is_ok()
                || name.contains('_')
                || DnsName::try_from(name.as_ref()).is_err()
            {
                return Err(GateError::InvalidDomain(config.domain));
            }
            let Entry::Vacant(entry) = upstreams.entry(Arc::from(name.as_ref())) else {
                return Err(GateError::DuplicateDomain(config.domain));
            };
            let ingress = HybridServer::for_named_ingress_with_client_ca(
                config.policy,
                name.as_ref(),
                config.identity.chain,
                config.identity.key,
                config.client_ca.clone(),
            )?
            .with_alpn(crate::http_alpn());
            let upstream = Upstream::new(
                config.upstream,
                config.upstream_roots,
                limits,
                http,
                Arc::clone(&global_connections),
            )
            .await?;
            policies.insert(
                Arc::clone(entry.key()),
                IdentityPolicy {
                    negotiation: config.policy,
                    client_ca: config.client_ca,
                },
            );
            identities.insert(Arc::clone(entry.key()), Arc::new(ingress));
            entry.insert(Arc::new(upstream));
        }
        Ok(Self::Sni {
            upstreams,
            identities: Arc::new(IdentityStore::new(policies, identities)),
        })
    }

    pub(crate) fn reload_handle(&self) -> Option<ReloadHandle> {
        match self {
            Self::Single(_) => None,
            Self::Sni { identities, .. } => Some(ReloadHandle::new(Arc::clone(identities))),
        }
    }

    pub(crate) async fn accept(
        &self,
        socket: TcpStream,
    ) -> Result<
        (
            IngressConnection<TcpStream>,
            Option<Arc<str>>,
            Arc<Upstream>,
        ),
        IngressError,
    > {
        match self {
            Self::Single(route) => Ok((
                route.ingress.accept(socket).await?,
                None,
                Arc::clone(&route.upstream),
            )),
            Self::Sni {
                upstreams,
                identities,
            } => {
                let hello = IngressTls::begin(socket).await?;
                let client_hello = hello.client_hello();
                let name = normalized_name(
                    client_hello
                        .server_name()
                        .ok_or(IngressError::UnknownName)?,
                );
                let (name, upstream) = upstreams
                    .get_key_value(name.as_ref())
                    .ok_or(IngressError::UnknownName)?;
                let ingress = identities.get(name).ok_or(IngressError::UnknownName)?;
                let tls = hello.accept(&ingress).await?;
                Ok((tls, Some(Arc::clone(name)), Arc::clone(upstream)))
            }
        }
    }
}

/// Compare the request authority with its connection's assigned host.
pub(crate) fn matches_domain(request: &Request<Incoming>, domain: &str) -> bool {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let header_host = hosts.next();
    if hosts.next().is_some() {
        return false;
    }
    let header_matches = header_host.is_none_or(|value| {
        value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<Authority>().ok())
            .is_some_and(|authority| matches_authority(&authority, domain))
    });
    if !header_matches {
        return false;
    }
    match request.uri().authority() {
        Some(authority) => matches_authority(authority, domain),
        None => request.version() != Version::HTTP_2 && header_host.is_some(),
    }
}

fn matches_authority(authority: &Authority, domain: &str) -> bool {
    let host = authority.host();
    !authority.as_str().contains('@')
        && (authority.as_str() == host || authority.port_u16().is_some())
        && host
            .strip_suffix('.')
            .unwrap_or(host)
            .eq_ignore_ascii_case(domain)
}

pub(crate) fn normalized_name(name: &str) -> Cow<'_, str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}
