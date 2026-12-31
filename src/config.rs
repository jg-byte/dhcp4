// SPDX-License-Identifier: GPL-3.0-only

//! Standalone DHCPv4 service settings. Parsing and validation require no network access.

use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer};

use crate::lease::{Ipv4Cidr, UnicastIpv4};
use crate::netlink::{DEFAULT_ROUTE_METRIC, IfaceName};
use crate::server::{LocalRateLimiter, Pool, PoolConfig, PoolError, PoolSpec, RateLimiter};
use crate::wire::{ClientId, DomainName, Hostname, Mtu, UnicastMac, VendorClass};

fn deserialize_text<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: Display,
{
    String::deserialize(deserializer)?
        .parse()
        .map_err(serde::de::Error::custom)
}

// Generate only the trait implementations. Each type owns its FromStr rules.
macro_rules! impl_deserialize_from_str {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: Deserializer<'de>>(
                    deserializer: D,
                ) -> Result<Self, D::Error> {
                    deserialize_text(deserializer)
                }
            }
        )+
    };
}

impl_deserialize_from_str!(
    IfaceName,
    Ipv4Cidr,
    UnicastIpv4,
    UnicastMac,
    ClientId,
    DomainName,
    Hostname,
    VendorClass,
);

// The JSON representation is a number, while the CLI takes text.
impl<'de> Deserialize<'de> for Mtu {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        u16::deserialize(de)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// Serde also accepts positional arrays for structs. Require named fields
/// for policy documents, including an explicit reservations field to clear.
pub(crate) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Named<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Named<T> {
            type Value = T;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        de.deserialize_map(Named(PhantomData)).map(Self)
    }
}

fn optional_object<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Object<T>>::deserialize(de)?.map(|Object(value)| value))
}

/// Configuration errors occur before the service accesses any network interfaces.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The JSON is malformed or has an unknown or invalid field.
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    /// The named setting is not a usable path.
    #[error("invalid {0} path")]
    Path(&'static str),
    /// Persistent identity options require an explicit opt-out of RFC 7844.
    #[error("hostname, vendorClass and clientId require the standard client profile")]
    ClientIdentity,
    /// A backend was selected without a storage directory.
    #[error("leaseBackend requires leaseDir")]
    MissingLeaseDir,
    /// No pool is configured.
    #[error("at least one pool is required")]
    Empty,
    /// Two pools on this interface serve directly attached clients.
    #[error("a second pool for interface {0} must serve relayed clients: list its relays")]
    Duplicate(IfaceName),
    /// Pools on this interface have overlapping subnets.
    #[error("overlapping subnets on interface {0}")]
    Overlap(IfaceName),
    /// Another pool on the same interface could offer the server address.
    #[error("pool on {0} can allocate server address {1}")]
    ServerAddress(IfaceName, UnicastIpv4),
    /// A pool's settings are invalid.
    #[error("pool {index}: {reason}")]
    Spec {
        /// Position of the pool in the list.
        index: usize,
        /// What is wrong with it.
        reason: String,
    },
    /// A pool cannot be created.
    #[error("pool for {iface}: {source}")]
    Pool {
        /// The pool's interface.
        iface: IfaceName,
        /// Why it cannot.
        source: PoolError,
    },
    /// `dhcp4c` and `dhcp4net` are configured with the same user.
    #[error(
        "netHelper.clientUid and netHelper.helperUid must differ: dhcp4net runs as its own user"
    )]
    NetHelperSameUser,
    /// The users of the named helper are the same or include root.
    #[error("{0} requires distinct, non-root service UIDs")]
    HelperUsers(&'static str),
    /// `arpHelper` is set without `arpProbe`.
    #[error("arpHelper requires arpProbe to be enabled")]
    ArpHelperDisabled,
    /// Changing reservations requires the management socket.
    #[error("allowReservationReload requires control")]
    ReloadNeedsControl,
    /// `inventoryUid` is root or another service's user, or `control` is off.
    #[error("inventoryUid requires control and a dedicated non-root UID")]
    InventoryUid,
}

fn check_path(path: Option<&Path>, field: &'static str) -> Result<(), ConfigError> {
    if path
        .is_some_and(|p| p.as_os_str().is_empty() || p.as_os_str().as_encoded_bytes().contains(&0))
    {
        return Err(ConfigError::Path(field));
    }
    Ok(())
}

fn check_helper(
    socket: &Path,
    path_field: &'static str,
    service: u32,
    helper: u32,
    name: &'static str,
) -> Result<(), ConfigError> {
    // Check configs against Linux sockaddr_un.sun_path even on other hosts.
    const SUN_PATH_LEN: usize = 108;
    check_path(Some(socket), path_field)?;
    if !socket.is_absolute()
        || socket.as_os_str().len() >= SUN_PATH_LEN
        || socket.file_name().is_none()
    {
        return Err(ConfigError::Path(path_field));
    }
    if service == helper
        || [service, helper]
            .iter()
            .any(|uid| matches!(*uid, 0 | u32::MAX))
    {
        return Err(ConfigError::HelperUsers(name));
    }
    Ok(())
}

pub(crate) fn check_state_paths(state: &Path, lease: &Path) -> Result<(), ConfigError> {
    let temporary = |path: &Path| {
        let mut name = path.as_os_str().to_owned();
        name.push(".tmp");
        PathBuf::from(name)
    };
    if state == lease || temporary(state) == lease {
        return Err(ConfigError::Path(
            "leaseFile and stateFile must have distinct paths and temporary files",
        ));
    }
    Ok(())
}

const fn default_route_metric() -> NonZeroU32 {
    DEFAULT_ROUTE_METRIC
}

/// Policy for outbound DHCPv4 messages and saved address reuse.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ClientProfile {
    /// RFC 7844. Start discovery without disclosing a previous address.
    #[default]
    Anonymous,
    /// Allow configured identity options and INIT-REBOOT on trusted networks.
    Standard,
}

/// Settings for one DHCPv4 client. Identity options are omitted by default.
///
/// Use [`ClientOptions::from_json`] for a configuration document. It requires
/// named fields and validates the combination of settings after deserialization.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Each flag maps to an independent JSON setting"
)]
#[non_exhaustive]
pub struct ClientOptions {
    /// Interface to lease an address for.
    pub iface: IfaceName,
    /// Use the DHCPv4 anonymity profile unless explicitly overridden.
    #[serde(default)]
    pub profile: ClientProfile,
    /// Set the interface MAC before DHCP. Omit to keep its current address.
    pub mac: Option<UnicastMac>,
    /// Host name to send. Omitted by default.
    pub hostname: Option<Hostname>,
    /// Vendor class to send. Omitted by default.
    pub vendor_class: Option<VendorClass>,
    /// Client identifier to send. Omitted by default.
    pub client_id: Option<ClientId>,
    /// Check that no other host uses the address, before and while using it.
    #[serde(default)]
    pub acd: bool,
    /// Apply the MTU the server suggests, if it is safe for a WAN.
    #[serde(default)]
    pub accept_mtu: bool,
    /// Require a default gateway in the effective lease.
    #[serde(default)]
    pub require_gateway: bool,
    /// Keep the advertised gateway in lease metadata without installing a default route.
    #[serde(default)]
    pub no_default_route: bool,
    /// Networks a lease must not overlap.
    #[serde(default)]
    pub deny_cidrs: Vec<Ipv4Cidr>,
    /// Metric of the default route: lower is preferred, so an administrator's
    /// lower-metric default route wins over the lease's.
    #[serde(default = "default_route_metric")]
    pub route_metric: NonZeroU32,
    /// Restore interface settings after a crash. Only the standard profile
    /// also uses this file to request the previous address.
    pub state_file: Option<PathBuf>,
    /// File the current lease is published to, as JSON.
    pub lease_file: Option<PathBuf>,
    /// Accept replies that carry options in the `file` and `sname` fields
    /// (Option 52).
    #[serde(default)]
    pub accept_overload: bool,
    /// Make every netlink change through `dhcp4net`, so `dhcp4c` needs no
    /// `CAP_NET_ADMIN`.
    #[serde(default, deserialize_with = "optional_object")]
    pub net_helper: Option<NetHelper>,
}

/// Where `dhcp4c` reaches `dhcp4net`, and who each must be.
///
/// The two run as different users: `dhcp4net` accepts only `client_uid`, and
/// `dhcp4c` only a helper running as `helper_uid`, as the kernel records each
/// end of the connection.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetHelper {
    /// The listener `dhcp4net` inherits as `netcfg`.
    pub socket: PathBuf,
    /// The user `dhcp4c` runs as.
    pub client_uid: u32,
    /// The user `dhcp4net` runs as.
    pub helper_uid: u32,
}

impl NetHelper {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.client_uid == self.helper_uid {
            return Err(ConfigError::NetHelperSameUser);
        }
        check_helper(
            &self.socket,
            "netHelper.socket",
            self.client_uid,
            self.helper_uid,
            "netHelper",
        )
    }
}

impl ClientOptions {
    /// Use the interface MAC and keep all lease state in memory.
    #[must_use]
    pub fn new(iface: IfaceName) -> Self {
        Self {
            iface,
            profile: ClientProfile::default(),
            mac: None,
            hostname: None,
            vendor_class: None,
            client_id: None,
            acd: false,
            accept_mtu: false,
            require_gateway: false,
            no_default_route: false,
            deny_cidrs: Vec::new(),
            route_metric: DEFAULT_ROUTE_METRIC,
            state_file: None,
            lease_file: None,
            accept_overload: false,
            net_helper: None,
        }
    }

    /// Parse a JSON document and check all options offline.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let Object(options): Object<Self> = serde_json::from_slice(bytes)?;
        options.validate()?;
        Ok(options)
    }

    /// Check that the options are usable together.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.profile == ClientProfile::Anonymous
            && (self.hostname.is_some() || self.vendor_class.is_some() || self.client_id.is_some())
        {
            return Err(ConfigError::ClientIdentity);
        }
        check_path(self.state_file.as_deref(), "stateFile")?;
        check_path(self.lease_file.as_deref(), "leaseFile")?;
        if let (Some(state), Some(lease)) = (&self.state_file, &self.lease_file) {
            check_state_paths(state, lease)?;
        }
        if let Some(helper) = &self.net_helper {
            helper.validate()?;
        }
        Ok(())
    }
}

/// A restartable ARP helper connects to the server's activated Unix listener.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArpHelper {
    /// Path of the Unix socket `dhcp4d` listens on.
    pub socket: PathBuf,
    /// User ID of `dhcp4d`.
    pub server_uid: u32,
    /// User ID of `dhcp4arp`.
    pub helper_uid: u32,
}

/// Persistent storage used by the daemon when a lease directory is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum LeaseBackend {
    /// A single SQLite database with one row per interface and address.
    #[default]
    Sqlite,
    /// One atomically replaced text file per interface.
    File,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerFile {
    pools: Vec<Object<PoolSpec>>,
    lease_dir: Option<PathBuf>,
    lease_backend: Option<LeaseBackend>,
    #[serde(default)]
    arp_probe: bool,
    #[serde(default, deserialize_with = "optional_object")]
    arp_helper: Option<ArpHelper>,
    #[serde(default)]
    control: bool,
    #[serde(default)]
    allow_reservation_reload: bool,
    inventory_uid: Option<u32>,
}

/// A validated set of per-interface lease pools, ready to serve.
pub struct ServerOptions<L = LocalRateLimiter> {
    pub(crate) pools: Vec<(IfaceName, Pool<L>)>,
    pub(crate) storage: Option<(PathBuf, LeaseBackend)>,
    pub(crate) arp_probe: bool,
    pub(crate) arp_helper: Option<ArpHelper>,
    pub(crate) control: bool,
    allow_reservation_reload: bool,
    inventory_uid: Option<u32>,
}

#[cfg(target_os = "linux")]
/// What a server does besides answering DHCP, and so which inherited
/// sockets it needs.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Features {
    pub arp_probe: bool,
    pub control: bool,
    pub allow_reservation_reload: bool,
    pub inventory_uid: Option<u32>,
}

impl ServerOptions {
    /// Build up to one direct pool per interface, with optional additional relay
    /// subnets, each pacing requests in this process. Each configuration
    /// controls its own relay policy.
    pub fn try_new(
        pools: impl IntoIterator<Item = (IfaceName, PoolConfig)>,
        lease_dir: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        Self::try_with_rate_limiters(pools, lease_dir, |_, _| LocalRateLimiter::default())
    }

    /// Parse a JSON document and check all pools offline.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let Object(file): Object<ServerFile> = serde_json::from_slice(bytes)?;
        let pools = file
            .pools
            .into_iter()
            .enumerate()
            .map(|(i, Object(spec))| {
                spec.resolve().map_err(|reason| ConfigError::Spec {
                    index: i + 1,
                    reason,
                })
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        if let Some(uid) = file.inventory_uid
            && (!file.control || uid == 0 || uid == u32::MAX)
        {
            return Err(ConfigError::InventoryUid);
        }
        let mut config = Self::try_new(pools, file.lease_dir)?
            .with_arp_probe(file.arp_probe)
            .with_control(file.control)
            .with_reservation_reload(file.allow_reservation_reload)?;
        if let Some(backend) = file.lease_backend {
            config = config.with_lease_backend(backend)?;
        }
        config.inventory_uid = file.inventory_uid;
        config.with_arp_channel(file.arp_helper)
    }
}

impl<L: RateLimiter> ServerOptions<L> {
    /// [`ServerOptions::try_new`] with each pool admitting requests through the
    /// limiter `limiter` returns for its interface and configuration.
    pub fn try_with_rate_limiters(
        pools: impl IntoIterator<Item = (IfaceName, PoolConfig)>,
        lease_dir: Option<PathBuf>,
        mut limiter: impl FnMut(&IfaceName, &PoolConfig) -> L,
    ) -> Result<Self, ConfigError> {
        check_path(lease_dir.as_deref(), "leaseDir")?;
        let mut checked: Vec<(IfaceName, Pool<L>)> = Vec::new();
        for (iface, cfg) in pools {
            // Only the first pool may serve directly attached clients.
            // Other networks require a relay for acquisition.
            // Disjoint subnets also identify a unicast renewal's pool.
            let interface_pools = checked.iter().filter(|(existing, _)| *existing == iface);
            for (_, pool) in interface_pools {
                if cfg.relays.is_empty() {
                    return Err(ConfigError::Duplicate(iface));
                }
                let other = pool.config();
                if cfg.subnet.cidr().overlaps(other.subnet.cidr()) {
                    return Err(ConfigError::Overlap(iface));
                }
                for (clients, peer) in [(&cfg, other), (other, &cfg)] {
                    let server = peer.server_id.address();
                    if clients.may_assign(server) {
                        return Err(ConfigError::ServerAddress(iface, server));
                    }
                    clients
                        .check_relay_sources(&peer.relays)
                        .map_err(|source| ConfigError::Pool { iface, source })?;
                }
            }
            let limiter = limiter(&iface, &cfg);
            let pool = Pool::try_with_rate_limiter(cfg, limiter)
                .map_err(|source| ConfigError::Pool { iface, source })?;
            checked.push((iface, pool));
        }
        if checked.is_empty() {
            return Err(ConfigError::Empty);
        }
        Ok(Self {
            pools: checked,
            storage: lease_dir.map(|dir| (dir, LeaseBackend::default())),
            arp_probe: false,
            arp_helper: None,
            control: false,
            allow_reservation_reload: false,
            inventory_uid: None,
        })
    }
}

impl<L> ServerOptions<L> {
    /// Probe each fresh address for conflicts through the ARP helper,
    /// `dhcp4arp`, before offering it to a directly attached client. The
    /// server inherits the `arp-ipc` channel or listener. See
    /// [`crate::server::Pool::handle_probed`].
    #[must_use]
    pub fn with_arp_probe(mut self, arp_probe: bool) -> Self {
        self.arp_probe = arp_probe;
        if !arp_probe {
            self.arp_helper = None;
        }
        self
    }

    /// Select the named listener for supervised helpers, or an inherited
    /// socket pair when no endpoint is configured.
    pub fn with_arp_channel(mut self, helper: Option<ArpHelper>) -> Result<Self, ConfigError> {
        if let Some(endpoint) = &helper {
            if !self.arp_probe {
                return Err(ConfigError::ArpHelperDisabled);
            }
            if self
                .inventory_uid
                .is_some_and(|uid| uid == endpoint.server_uid || uid == endpoint.helper_uid)
            {
                return Err(ConfigError::InventoryUid);
            }
            check_helper(
                &endpoint.socket,
                "arpHelper.socket",
                endpoint.server_uid,
                endpoint.helper_uid,
                "arpHelper",
            )?;
        }
        self.arp_helper = helper;
        Ok(self)
    }

    /// The separate ARP helper's settings, if it has its own socket.
    #[must_use]
    pub fn arp_helper(&self) -> Option<&ArpHelper> {
        self.arp_helper.as_ref()
    }

    /// Whether new addresses are probed before they are offered.
    #[must_use]
    pub fn arp_probe(&self) -> bool {
        self.arp_probe
    }

    /// Enable the management listener. Disabling it also revokes reload access.
    #[must_use]
    pub fn with_control(mut self, control: bool) -> Self {
        self.control = control;
        if !control {
            self.inventory_uid = None;
            self.allow_reservation_reload = false;
        }
        self
    }

    /// Permit root and the server UID to replace reservations at runtime.
    /// Requires control to be enabled first.
    pub fn with_reservation_reload(mut self, allow: bool) -> Result<Self, ConfigError> {
        if allow && !self.control {
            return Err(ConfigError::ReloadNeedsControl);
        }
        self.allow_reservation_reload = allow;
        Ok(self)
    }

    /// Whether the server answers `dhcp4ctl`.
    #[must_use]
    pub fn control(&self) -> bool {
        self.control
    }

    /// Whether in-range reservations can be changed without restarting the helpers.
    #[must_use]
    pub fn reservation_reload(&self) -> bool {
        self.allow_reservation_reload
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn features(&self) -> Features {
        Features {
            arp_probe: self.arp_probe,
            control: self.control,
            allow_reservation_reload: self.allow_reservation_reload,
            inventory_uid: self.inventory_uid,
        }
    }

    /// Inspect resolved defaults without opening sockets.
    pub fn pools(&self) -> impl Iterator<Item = (&IfaceName, &PoolConfig)> {
        self.pools
            .iter()
            .map(|(iface, pool)| (iface, pool.config()))
    }

    /// Directory leases are saved in, if any.
    #[must_use]
    pub fn lease_dir(&self) -> Option<&Path> {
        self.storage.as_ref().map(|(dir, _)| dir.as_path())
    }

    /// Select the persistent backend. Requires a configured directory.
    pub fn with_lease_backend(mut self, backend: LeaseBackend) -> Result<Self, ConfigError> {
        let (_, choice) = self.storage.as_mut().ok_or(ConfigError::MissingLeaseDir)?;
        *choice = backend;
        Ok(self)
    }

    /// Resolved daemon storage, or none for an in-memory server.
    #[must_use]
    pub fn lease_backend(&self) -> Option<LeaseBackend> {
        self.storage.as_ref().map(|(_, choice)| *choice)
    }
}

#[cfg(test)]
mod tests;
