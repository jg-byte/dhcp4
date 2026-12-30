// SPDX-License-Identifier: GPL-3.0-only

//! Command-line adapters. Use [`crate::config`] to configure a service directly.

use std::error::Error;
use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::{
    ClientOptions, ClientProfile, ConfigError, LeaseBackend, NetHelper, ServerOptions,
};
use crate::control::{Filter, Query, Request, States};
use crate::lease::Ipv4Cidr;
use crate::netlink::IfaceName;
use crate::server::{AddressState, PoolConfig, parse_pool_spec};
use crate::wire::{ClientId, Hostname, UnicastMac, VendorClass};

/// The user a daemon serves as.
#[derive(Args, Clone, Copy)]
#[group(skip)]
#[cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "only Linux runs the daemons")
)]
pub(crate) struct Identity {
    /// When started as root, switch to the account with this user ID.
    #[arg(long, value_name = "UID")]
    run_as: Option<NonZeroU32>,
    /// Stay root if no account is set. Unneeded capabilities are still dropped.
    #[arg(long, conflicts_with = "run_as")]
    allow_root: bool,
}

#[cfg(target_os = "linux")]
impl Identity {
    /// The account to switch to, if started as root. `configured` is the user
    /// ID the settings give this daemon.
    pub(crate) fn account(
        self,
        configured: Option<u32>,
    ) -> Result<Option<crate::privileges::Account>, String> {
        let asked = self.run_as.map(NonZeroU32::get);
        if let (Some(asked), Some(configured)) = (asked, configured)
            && asked != configured
        {
            return Err(format!(
                "--run-as {asked} differs from user ID {configured} in the settings"
            ));
        }
        let current = rustix::process::geteuid().as_raw();
        if current != 0 {
            return match asked {
                Some(asked) if asked != current => {
                    Err(format!("only root can switch to user ID {asked}"))
                }
                _ => Ok(None),
            };
        }
        match asked.or(configured) {
            Some(uid) => crate::privileges::Account::find(uid).map(Some),
            None if self.allow_root => Ok(None),
            None => Err(
                "refusing to run as root: choose a service account with --run-as UID, \
                 or pass --allow-root"
                    .into(),
            ),
        }
    }
}

#[derive(Args)]
struct Files {
    #[command(flatten)]
    identity: Identity,
    /// Run with settings from a JSON file instead of inline options.
    #[arg(short, long, conflicts_with = "check_config", value_name = "FILE")]
    config: Option<PathBuf>,
    /// Validate JSON settings offline and exit without opening sockets.
    #[arg(short = 't', long, value_name = "FILE")]
    check_config: Option<PathBuf>,
}

// Keep the settings until the selected binary has also checked its requirements.
struct Invocation<T> {
    settings: T,
    check_only: bool,
    #[cfg(target_os = "linux")]
    identity: Identity,
}

impl<T> Invocation<T> {
    fn into_run(self) -> Option<T> {
        (!self.check_only).then_some(self.settings)
    }

    /// As [`Invocation::into_run`], with the user to serve as.
    #[cfg(target_os = "linux")]
    fn into_service(self) -> Option<(T, Identity)> {
        let identity = self.identity;
        self.into_run().map(|settings| (settings, identity))
    }
}

impl Files {
    fn resolve<T>(
        self,
        parse: fn(&[u8]) -> Result<T, ConfigError>,
        inline: impl FnOnce() -> Result<T, Box<dyn Error>>,
    ) -> Result<Invocation<T>, Box<dyn Error>> {
        let check_only = self.check_config.is_some();
        let settings = if let Some(path) = self.config.or(self.check_config) {
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?
        } else {
            inline()?
        };
        Ok(Invocation {
            settings,
            check_only,
            #[cfg(target_os = "linux")]
            identity: self.identity,
        })
    }
}

/// Run a foreground DHCPv4 client on one Linux interface.
#[derive(Parser)]
#[command(
    name = "dhcp4c",
    version,
    override_usage = "dhcp4c <INTERFACE> [OPTIONS]\n       dhcp4c --config <FILE>\n       dhcp4c --check-config <FILE>"
)]
struct ClientArgs {
    #[command(flatten)]
    settings: ClientSettings,
}

/// Make dhcp4c's netlink changes on its behalf, for the one interface and
/// route metric its settings name, so that dhcp4c needs no CAP_NET_ADMIN.
#[derive(Parser)]
#[command(
    name = "dhcp4net",
    version,
    override_usage = "dhcp4net --config <FILE>\n       dhcp4net --check-config <FILE>\n       dhcp4net <INTERFACE> --net-helper <SOCKET> --net-client-uid <UID> --net-helper-uid <UID> [OPTIONS]",
    after_help = "Give it dhcp4c's own settings, with netHelper set. Listens at the netHelper socket, or inherits the netcfg listener (LISTEN_FDS). Accepts only dhcp4c's user."
)]
struct NetHelperArgs {
    #[command(flatten)]
    settings: ClientSettings,
}

/// dhcp4c's settings, which dhcp4net takes too.
#[derive(Args)]
struct ClientSettings {
    #[command(flatten)]
    files: Files,
    #[command(flatten)]
    inline: ClientInline,
}

/// Settings given as options, never alongside a file.
#[derive(Args)]
#[group(id = "inline", conflicts_with_all = ["config", "check_config"])]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Each switch is an independent command-line option"
)]
struct ClientInline {
    /// Interface to configure.
    #[arg(value_name="INTERFACE", required_unless_present_any=["config","check_config"])]
    iface: Option<IfaceName>,
    /// Select DHCPv4 privacy and saved address reuse policy.
    #[arg(long, value_enum, default_value_t = ClientProfile::default())]
    profile: ClientProfile,
    /// Set the interface MAC before DHCP (e.g. 02:11:22:33:44:55).
    #[arg(long)]
    mac: Option<UnicastMac>,
    /// Send a hostname (option 12, standard profile only).
    #[arg(long)]
    hostname: Option<Hostname>,
    /// Send a vendor class (option 60, standard profile only).
    #[arg(long)]
    vendor_class: Option<VendorClass>,
    /// Send a hex-encoded client identifier (option 61, standard profile only).
    #[arg(long, value_name = "HEX")]
    client_id: Option<ClientId>,
    /// Probe before binding and watch for conflicting ARP claims while bound.
    #[arg(long)]
    acd: bool,
    /// Apply the offered MTU within the supported range.
    #[arg(long)]
    accept_mtu: bool,
    /// Require a default gateway in the effective lease.
    #[arg(long)]
    require_gateway: bool,
    /// Keep the advertised gateway in the lease file and skip the default route.
    #[arg(long)]
    no_default_route: bool,
    /// Reject leases conflicting with this IPv4 network. May be repeated.
    #[arg(long = "deny-cidr", value_name = "CIDR")]
    deny_cidrs: Vec<Ipv4Cidr>,
    /// Metric of the default route (1 or more); a route with a lower one is preferred.
    #[arg(long, value_name = "N", default_value_t = crate::netlink::DEFAULT_ROUTE_METRIC)]
    route_metric: NonZeroU32,
    /// Keep recovery state in a private file on this boot.
    #[arg(long, value_name = "PATH")]
    state_file: Option<PathBuf>,
    /// Publish the active lease and DNS settings as a read-only JSON file.
    #[arg(long, value_name = "PATH")]
    lease_file: Option<PathBuf>,
    /// Allow bounded Option 52 decoding in DHCP replies.
    #[arg(long)]
    accept_overload: bool,
    /// Make netlink changes through dhcp4net, listening at SOCKET.
    #[arg(long, value_name = "SOCKET", requires_all = ["net_client_uid", "net_helper_uid"])]
    net_helper: Option<PathBuf>,
    /// The user dhcp4c runs as, the only one dhcp4net accepts.
    #[arg(long, value_name = "UID", requires = "net_helper")]
    net_client_uid: Option<u32>,
    /// The user dhcp4net runs as, the only one dhcp4c accepts.
    #[arg(long, value_name = "UID", requires = "net_helper")]
    net_helper_uid: Option<u32>,
}

impl ClientSettings {
    fn resolve(self) -> Result<Invocation<ClientOptions>, Box<dyn Error>> {
        let inline = self.inline;
        self.files.resolve(ClientOptions::from_json, || {
            let net_helper = match (
                inline.net_helper,
                inline.net_client_uid,
                inline.net_helper_uid,
            ) {
                (Some(socket), Some(client_uid), Some(helper_uid)) => Some(NetHelper {
                    socket,
                    client_uid,
                    helper_uid,
                }),
                _ => None,
            };
            let options = ClientOptions {
                iface: inline.iface.ok_or("missing interface")?,
                profile: inline.profile,
                mac: inline.mac,
                hostname: inline.hostname,
                vendor_class: inline.vendor_class,
                client_id: inline.client_id,
                acd: inline.acd,
                accept_mtu: inline.accept_mtu,
                require_gateway: inline.require_gateway,
                no_default_route: inline.no_default_route,
                deny_cidrs: inline.deny_cidrs,
                route_metric: inline.route_metric,
                state_file: inline.state_file,
                lease_file: inline.lease_file,
                accept_overload: inline.accept_overload,
                net_helper,
            };
            options.validate()?;
            Ok(options)
        })
    }
}

/// Run a foreground DHCPv4 server on one or more Linux interfaces.
#[derive(Parser)]
#[command(
    name = "dhcp4d",
    version,
    override_usage = "dhcp4d --config <FILE>\n       dhcp4d --check-config <FILE>\n       dhcp4d --pool <SPEC>... [OPTIONS]",
    after_help = "Example: dhcp4d --pool iface=eth0,server=192.0.2.1,cidr=192.0.2.0/24,lease=12h"
)]
struct ServerArgs {
    #[command(flatten)]
    settings: ServerSettings,
}

/// dhcp4d's settings, which dhcp4arp takes too.
#[derive(Args)]
struct ServerSettings {
    #[command(flatten)]
    files: Files,
    #[command(flatten)]
    inline: ServerInline,
}

/// Settings given as options, never alongside a file.
#[derive(Args)]
#[group(id = "inline", conflicts_with_all = ["config", "check_config"])]
struct ServerInline {
    /// Interface pool (iface,server,cidr,lease and optional settings). Repeat per interface.
    #[arg(long="pool", value_name="SPEC", value_parser=parse_pool_spec, required_unless_present_any=["config","check_config"])]
    pools: Vec<(IfaceName, PoolConfig)>,
    /// Persist leases in this directory.
    #[arg(long, value_name = "DIR")]
    lease_dir: Option<PathBuf>,
    /// Storage backend for the lease directory (default sqlite).
    #[arg(long, value_enum, requires = "lease_dir")]
    lease_backend: Option<LeaseBackend>,
    /// Probe fresh addresses for conflicts through dhcp4arp before offering them.
    #[arg(long)]
    arp_probe: bool,
    /// Enable the dhcp4ctl listener, inherited or created at /run/dhcp4d/control.
    #[arg(long)]
    control: bool,
    /// Let root and the server user change reservations in the dynamic range.
    #[arg(long, requires = "control")]
    allow_reservation_reload: bool,
}

/// Check fresh offers for dhcp4d over ARP.
#[derive(Parser)]
#[command(
    name = "dhcp4arp",
    version,
    override_usage = "dhcp4arp --config <FILE>\n       dhcp4arp --check-config <FILE>\n       dhcp4arp --pool <SPEC>... --arp-probe [OPTIONS]",
    after_help = "Give it dhcp4d's own settings: it probes on each interface exactly the addresses dhcp4d's pool for directly attached clients allocates there.\n\nWith arpHelper, connects to its socket and opens its own ARP sockets unless it inherits arp.<IFACE> for each interface (LISTEN_FDS). Without it, inherits both those and arp-ipc."
)]
struct ArpHelperArgs {
    #[command(flatten)]
    settings: ServerSettings,
}

#[derive(Parser)]
#[command(
    name = "dhcp4ctl",
    version,
    about = "Inspect dhcp4d or reload reservations. Print the result as JSON"
)]
struct CtlArgs {
    /// dhcp4d's management socket.
    #[arg(long, value_name = "PATH", default_value = crate::control::DEFAULT_SOCKET)]
    socket: PathBuf,
    #[command(subcommand)]
    command: CtlCommand,
}

#[derive(Subcommand)]
enum CtlCommand {
    /// Version, uptime, and whether probing and saving work.
    Status,
    /// Counts since dhcp4d started.
    Statistics {
        /// Show dynamic capacity, exhaustions and allocation failures per pool.
        #[arg(long)]
        pools: bool,
    },
    /// Bound addresses and quarantines, without client IDs or reservation owners.
    Inventory {
        /// Include client-advertised names on opted-in pools.
        #[arg(long)]
        names: bool,
    },
    /// Replace reservation lists atomically. Keep out-of-range assignments unchanged.
    ReloadReservations {
        /// Reservation document, read locally by dhcp4ctl.
        file: PathBuf,
    },
    /// Each pool, with how many addresses are in each state.
    Pools,
    /// The lease of one address, or those a client holds.
    Lease(Box<LeaseArgs>),
    /// Every managed address, optionally only some.
    Leases(LeasesArgs),
}

#[derive(Args)]
struct LeaseArgs {
    /// The interface the address is served on.
    #[arg(long, value_name = "IFACE", requires = "address")]
    iface: Option<IfaceName>,
    /// The address to look up.
    #[arg(long, requires = "iface", required_unless_present_any = ["mac", "client_id"])]
    address: Option<Ipv4Addr>,
    /// Look up a client's leases by hardware address (root or dhcp4d's user only).
    #[arg(long, value_parser = crate::wire::parse_mac, conflicts_with_all = ["address", "client_id"])]
    mac: Option<[u8; 6]>,
    /// Look up a client's leases by client identifier in hex (root or dhcp4d's user only).
    #[arg(long, value_name = "HEX", conflicts_with = "address")]
    client_id: Option<ClientId>,
}

#[derive(Args)]
struct LeasesArgs {
    /// Only addresses on this interface.
    #[arg(long, value_name = "IFACE")]
    iface: Option<IfaceName>,
    /// Only addresses in this state. Repeat for several.
    #[arg(long = "state", value_name = "STATE")]
    states: Vec<StateArg>,
    /// Only reserved addresses.
    #[arg(long)]
    reserved: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum StateArg {
    Free,
    Probing,
    Offered,
    Bound,
    Quarantined,
}

impl From<StateArg> for AddressState {
    fn from(state: StateArg) -> Self {
        match state {
            StateArg::Free => Self::Free,
            StateArg::Probing => Self::Probing,
            StateArg::Offered => Self::Offered,
            StateArg::Bound => Self::Bound,
            StateArg::Quarantined => Self::Quarantined,
        }
    }
}

/// Parse the socket and first request for a version 1 `dhcp4ctl` query.
/// See [`ctl_action`] for all operations.
///
/// # Errors
///
/// Bad arguments (including `--help` and `--version`, for [`report`]).
pub fn ctl(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<(PathBuf, Request), Box<dyn Error>> {
    match ctl_action(args)? {
        (socket, CtlAction::Query(request)) => Ok((socket, *request)),
        _ => Err("extended command requires ctl_action".into()),
    }
}

/// A management operation selected by `dhcp4ctl`.
pub enum CtlAction {
    /// A version 1 query.
    Query(Box<Request>),
    /// Replace reservations using the local file.
    Reload(PathBuf),
}

/// Parse all `dhcp4ctl` operations including the version 2 extensions.
pub fn ctl_action(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<(PathBuf, CtlAction), Box<dyn Error>> {
    let a = CtlArgs::try_parse_from(args)?;
    let request = match a.command {
        CtlCommand::ReloadReservations { file } => return Ok((a.socket, CtlAction::Reload(file))),
        CtlCommand::Inventory { names: false } => Request::Inventory { cursor: 0 },
        CtlCommand::Inventory { names: true } => Request::NamedInventory { cursor: 0 },
        CtlCommand::Status => Request::Status,
        CtlCommand::Statistics { pools: false } => Request::Statistics,
        CtlCommand::Statistics { pools: true } => Request::PoolStatistics { cursor: 0 },
        CtlCommand::Pools => Request::Pools { cursor: 0 },
        CtlCommand::Lease(l) => {
            Request::Lease(match (l.iface.zip(l.address), l.mac, l.client_id) {
                (Some((iface, address)), None, None) => Query::Address(iface, address),
                (None, Some(mac), None) => Query::Hardware(mac),
                (None, None, Some(id)) => Query::Client(id),
                _ => return Err("name one of: --iface with --address, --mac, --client-id".into()),
            })
        }
        CtlCommand::Leases(l) => Request::Leases {
            filter: Filter {
                states: if l.states.is_empty() {
                    States::ALL
                } else {
                    l.states
                        .into_iter()
                        .fold(States::NONE, |states, s| states.with(s.into()))
                },
                reserved: l.reserved,
                iface: l.iface,
            },
            cursor: 0,
        },
    };
    Ok((a.socket, CtlAction::Query(Box::new(request))))
}

/// Parse ARP helper arguments, dhcp4d's own, including the program name. A
/// successful check returns None.
///
/// # Errors
///
/// Bad arguments (including `--help` and `--version`, for [`report`]), or
/// settings that do not enable ARP probing.
pub fn arp_helper(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Option<crate::arp::helper::Options>, Box<dyn Error>> {
    Ok(parse_arp_helper(args)?.into_run())
}

fn parse_arp_helper(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Invocation<crate::arp::helper::Options>, Box<dyn Error>> {
    let server = ArpHelperArgs::try_parse_from(args)?.settings.resolve()?;
    Ok(Invocation {
        settings: crate::arp::helper::Options::for_server(&server.settings)?,
        check_only: server.check_only,
        #[cfg(target_os = "linux")]
        identity: server.identity,
    })
}

/// ARP helper settings and identity from the process arguments.
#[cfg(target_os = "linux")]
pub(crate) fn arp_helper_service()
-> Result<Option<(crate::arp::helper::Options, Identity)>, Box<dyn Error>> {
    Ok(parse_arp_helper(std::env::args_os())?.into_service())
}

/// Parse client arguments including the program name. A successful check returns None.
pub fn client(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Option<ClientOptions>, Box<dyn Error>> {
    Ok(parse_client(args)?.into_run())
}

fn parse_client(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Invocation<ClientOptions>, Box<dyn Error>> {
    ClientArgs::try_parse_from(args)?.settings.resolve()
}

/// Client settings and identity from the process arguments.
#[cfg(target_os = "linux")]
pub(crate) fn client_service() -> Result<Option<(ClientOptions, Identity)>, Box<dyn Error>> {
    Ok(parse_client(std::env::args_os())?.into_service())
}

/// Parse `dhcp4net` arguments including the program name: dhcp4c's settings,
/// which must set `netHelper`. A successful check returns None.
///
/// # Errors
///
/// Bad arguments (including `--help` and `--version`, for [`report`]), or
/// settings without `netHelper`.
pub fn net_helper(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Option<ClientOptions>, Box<dyn Error>> {
    Ok(parse_net_helper(args)?.into_run())
}

fn parse_net_helper(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Invocation<ClientOptions>, Box<dyn Error>> {
    let options = NetHelperArgs::try_parse_from(args)?.settings.resolve()?;
    if options.settings.net_helper.is_none() {
        return Err("these settings do not use dhcp4net (netHelper, --net-helper)".into());
    }
    Ok(options)
}

/// `dhcp4net` settings and identity from the process arguments.
#[cfg(target_os = "linux")]
pub(crate) fn net_helper_service() -> Result<Option<(ClientOptions, Identity)>, Box<dyn Error>> {
    Ok(parse_net_helper(std::env::args_os())?.into_service())
}

/// Parse server arguments including the program name. A successful check returns None.
pub fn server(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Option<ServerOptions>, Box<dyn Error>> {
    Ok(parse_server(args)?.into_run())
}

fn parse_server(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> Result<Invocation<ServerOptions>, Box<dyn Error>> {
    ServerArgs::try_parse_from(args)?.settings.resolve()
}

/// Server settings and identity from the process arguments.
#[cfg(target_os = "linux")]
pub(crate) fn server_service() -> Result<Option<(ServerOptions, Identity)>, Box<dyn Error>> {
    Ok(parse_server(std::env::args_os())?.into_service())
}

impl ServerSettings {
    fn resolve(self) -> Result<Invocation<ServerOptions>, Box<dyn Error>> {
        self.files.resolve(ServerOptions::from_json, || {
            let mut options = ServerOptions::try_new(self.inline.pools, self.inline.lease_dir)?;
            if let Some(backend) = self.inline.lease_backend {
                options = options.with_lease_backend(backend)?;
            }
            Ok(options
                .with_arp_probe(self.inline.arp_probe)
                .with_control(self.inline.control)
                .with_reservation_reload(self.inline.allow_reservation_reload)?)
        })
    }
}

/// Report help, version, usage or runtime failures to the appropriate stream.
pub fn report(name: &str, result: Result<(), Box<dyn Error>>) -> ExitCode {
    if let Err(error) = result {
        if let Some(e) = error.downcast_ref::<clap::Error>() {
            let _ = e.print();
            return if e.use_stderr() {
                2.into()
            } else {
                ExitCode::SUCCESS
            };
        }
        eprintln!("{name}: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
