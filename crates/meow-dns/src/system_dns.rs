//! The resolvers the operating system itself is configured with — what a
//! `system` / `system://` nameserver stands for.
//!
//! A `system` entry names no address in the config, so it cannot be pinned
//! at load time: it is a *set* of plain UDP:53 upstreams read from the
//! platform, and that set changes when the host roams between networks.
//! mihomo models it the same way (`dns/system.go`, `dns/system_common.go`):
//! re-read the platform configuration every five minutes, keep a server that
//! briefly disappeared disabled rather than dropping it, and never send a
//! query back into a resolver that is itself answering — here meow's own DNS
//! listener and the fake-IP range.
//!
//! What the platform reads differs, and so does how honest the answer is:
//!
//! | Platform | Source |
//! | --- | --- |
//! | Linux / Android / BSD | `/etc/resolv.conf` `nameserver` lines |
//! | macOS | SystemConfiguration's `State:/Network/Global/DNS`, falling back to `/etc/resolv.conf` |
//! | Windows | not read yet — [`read_platform`] says so loudly rather than guessing |
//!
//! Unlike mihomo, which quietly falls back to a hard-coded pair of public
//! resolvers when the platform yields nothing, this module reports *no*
//! upstreams and logs why: the queries a config routes to `system` are the
//! ones it expects answered locally (internal and corporate names), so
//! sending them to a public resolver is exactly the leak ADR-0002 Class A
//! refuses to hide. Bootstrap callers that only need to resolve an upstream's
//! own hostname keep a public-resolver fallback — see
//! `resolver::system_nameservers`.
//!
//! One situation makes the live platform answer unusable by construction: with
//! TUN and `dns-hijack`, meow points the operating system at one of its own
//! addresses, so the platform's answer *is* meow. The DNS guard saved the real
//! configuration on its way in and hands it to [`set_system_dns_override`],
//! which becomes the source until the guard restores it. That is what a user
//! means by "the system's DNS" while a VPN is up — and it is never a
//! public-resolver guess.

use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How long a read set stays in use before the platform is asked again —
/// mihomo's `SystemDnsFlushTime`.
const REFRESH: Duration = Duration::from_secs(300);

/// Sweeps a server that left the platform configuration stays known (and
/// disabled) before it is dropped — mihomo's `SystemDnsDeleteTimes`, i.e. an
/// hour of absence at [`REFRESH`].
const DELETE_AFTER: u32 = 12;

/// resolv.conf names no port; the protocol's is UDP 53.
const DNS_PORT: u16 = 53;

/// An address a `system` query must never be sent to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Avoid {
    /// One address — normally meow's own `dns.listen`, whose answer to its
    /// own query would be a loop.
    Ip(IpAddr),
    /// A range — normally the fake-IP range, whose addresses are not
    /// resolvers at all.
    Range(IpNet),
}

impl Avoid {
    fn covers(&self, ip: IpAddr) -> bool {
        match self {
            Avoid::Ip(avoid) => avoid == &ip,
            Avoid::Range(net) => net.contains(&ip),
        }
    }
}

/// One server of the current set, with how many sweeps it has been missing
/// for. A server that comes back is re-enabled at once; one that stays gone
/// for [`DELETE_AFTER`] sweeps is forgotten.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Server {
    addr: SocketAddr,
    missing: u32,
}

/// The retained result of the platform reads, shared by every `system` entry
/// in every resolver generation. One state means one read per [`REFRESH`]
/// window rather than one per entry, and a server that disappeared is
/// disabled everywhere at once.
#[derive(Default)]
struct SystemDns {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The last read set, in the platform's own order (its first entry is
    /// its preferred resolver).
    servers: Vec<Server>,
    /// When that set was read; `None` until the first read, or after a read
    /// that produced nothing usable, which is retried on the next query
    /// rather than at the next full refresh window.
    read_at: Option<Instant>,
}

impl SystemDns {
    /// The upstreams a `system` query may use right now, re-reading the
    /// platform configuration once [`REFRESH`] has passed. Empty means the
    /// platform named nothing usable, and says why in the log.
    fn upstreams(&self) -> Vec<SocketAddr> {
        let mut state = self.state.lock();
        let stale = match state.read_at {
            None => true,
            Some(at) => at.elapsed() >= REFRESH,
        };
        if stale {
            self.read_into(&mut state);
        }
        state
            .servers
            .iter()
            .filter(|server| server.missing == 0)
            .map(|server| server.addr)
            .collect()
    }

    /// Where to read this sweep: the DNS guard's saved copy of the system
    /// resolvers while it holds the system configuration, otherwise the live
    /// platform read.
    fn source(&self) -> PlatformRead {
        source_for(OVERRIDE.get_or_init(RwLock::default).read().clone())
    }

    /// Read the platform and fold the result into the retained set.
    fn read_into(&self, state: &mut State) {
        let read = self.source();
        Self::apply_read(state, &read, &avoid_list());
    }

    /// Filter one platform read through `avoid` and fold it into the retained
    /// set. Split out from [`Self::read_into`], avoid list included, so the
    /// retention rules can be tested without depending on what the host
    /// happens to configure.
    fn apply_read(state: &mut State, read: &PlatformRead, avoid: &[Avoid]) {
        // Addresses meow must never query are dropped from what it already
        // knows as well: a VPN that points the system at meow's own
        // listener turns a retained server into a loop.
        state
            .servers
            .retain(|server| !avoid.iter().any(|a| a.covers(server.addr.ip())));
        let named_any = !read.servers.is_empty();
        let kept: Vec<SocketAddr> = read
            .servers
            .iter()
            .copied()
            .filter(|addr| !avoid.iter().any(|a| a.covers(addr.ip())))
            .collect();
        if kept.is_empty() {
            if !state.servers.is_empty() {
                // Keep what was known: an unreadable moment (the store is
                // busy, a link is down) must not silently strip the only
                // upstreams a `system` entry has.
                tracing::debug!(
                    "system nameservers: {} — keeping the set read earlier",
                    read.reason
                );
                if !read.ok {
                    state.read_at = None;
                }
                return;
            }
            let why = if !read.ok {
                read.reason
            } else if !named_any {
                "the platform named no resolvers"
            } else {
                "every system resolver is one of meow's own, which would loop"
            };
            tracing::warn!(
                "system nameservers: {why} — a `system` nameserver has no upstream to use; \
                 set its addresses explicitly instead"
            );
            state.read_at = None;
            return;
        }
        state.servers = fold(&state.servers, &kept);
        state.read_at = Some(Instant::now());
        // mihomo logs the same at debug (`[DNS] system dns update to …`):
        // which resolvers a `system` entry actually means is the first thing
        // to want when a local-domain query answers strangely.
        tracing::debug!(
            "system nameservers: {}",
            kept.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

/// Fold a freshly read platform list into what was already known: a server
/// the platform still names is enabled (and keeps its position in the
/// platform's order); one it stopped naming stays known but disabled, until
/// it has been absent for [`DELETE_AFTER`] sweeps.
fn fold(known: &[Server], kept: &[SocketAddr]) -> Vec<Server> {
    let mut next: Vec<Server> = Vec::with_capacity(kept.len());
    for addr in kept {
        next.push(Server {
            addr: *addr,
            missing: 0,
        });
    }
    for server in known {
        if kept.contains(&server.addr) {
            continue;
        }
        // mihomo's rule exactly (`disableTimes > SystemDnsDeleteTimes`): the
        // server survives being named-absent `DELETE_AFTER` times and is
        // forgotten on the next sweep.
        if server.missing >= DELETE_AFTER {
            tracing::debug!("system nameservers: dropping {}", server.addr.ip());
            continue;
        }
        next.push(Server {
            addr: server.addr,
            missing: server.missing + 1,
        });
    }
    next
}

fn shared() -> &'static SystemDns {
    static SYSTEM: OnceLock<SystemDns> = OnceLock::new();
    SYSTEM.get_or_init(SystemDns::default)
}

/// The addresses a `system` query must not use, as set for this process.
static AVOID: OnceLock<RwLock<Vec<Avoid>>> = OnceLock::new();

/// What the operating system's resolvers *were* before this process repointed
/// them — installed by the TUN DNS guard (`meow-listener/src/tun/dns.rs`),
/// which points the system at one of meow's own addresses. While that guard
/// holds, a live platform read can only answer with meow itself, so the saved
/// copy is the honest reading of a `system` nameserver.
static OVERRIDE: OnceLock<RwLock<Option<Vec<SocketAddr>>>> = OnceLock::new();

fn avoid_list() -> Vec<Avoid> {
    AVOID.get_or_init(RwLock::default).read().clone()
}

/// Declare what a `system` nameserver must never be pointed at: meow's own
/// DNS listener(s) (a query would answer itself) and the fake-IP range
/// (those addresses are not resolvers). mihomo's `IsSystemDnsBlacklisted`.
///
/// Call this once the DNS runtime is configured; the read applies it from
/// then on, including to a set it already retained.
pub fn set_system_dns_avoid(avoid: Vec<Avoid>) {
    *AVOID.get_or_init(RwLock::default).write() = avoid;
}

/// Install (or clear, with `None`) the resolvers the operating system was
/// configured with before this process repointed them — the TUN DNS guard's
/// saved copy. While it is installed the platform's live answer is one of
/// meow's own addresses, so this is what a `system` nameserver means.
///
/// A change takes effect on the next query rather than at the next refresh
/// window: the guard installs and restores inside a config reload.
pub fn set_system_dns_override(servers: Option<Vec<SocketAddr>>) {
    *OVERRIDE.get_or_init(RwLock::default).write() = servers;
    shared().state.lock().read_at = None;
}

/// The upstreams a `system` nameserver should use right now, in the
/// platform's own order. Also what the bootstrap paths ask when
/// `default-nameserver` is missing.
pub fn upstreams() -> Vec<SocketAddr> {
    shared().upstreams()
}

/// What one platform read produced: the servers, whether the read itself
/// worked, and a human reason when it did not.
pub struct PlatformRead {
    pub servers: Vec<SocketAddr>,
    /// `false` when the source could not be read at all (a missing file, a
    /// failed API call) as opposed to read successfully and empty.
    pub ok: bool,
    /// Why there is nothing to use. Only meaningful when `ok` is `false` or
    /// `servers` is empty.
    pub reason: &'static str,
}

/// Read the operating system's configured resolvers for this platform.
///
/// No caching and no blacklist here — that is [`upstreams`]' job. Callers
/// that want the process's current, filtered set should use it instead.
pub fn read_platform() -> PlatformRead {
    #[cfg(target_os = "macos")]
    {
        let servers = macos::system_config_servers();
        if !servers.is_empty() {
            return PlatformRead {
                servers,
                ok: true,
                reason: "SystemConfiguration named no resolvers",
            };
        }
        // A Mac with no SystemConfiguration answer still has resolv.conf if
        // its operator maintains one.
        let read = unix::read_resolv_conf();
        if read.ok && !read.servers.is_empty() {
            return read;
        }
        PlatformRead {
            servers: Vec::new(),
            ok: false,
            reason: "SystemConfiguration named no resolvers and /etc/resolv.conf is absent",
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    return unix::read_resolv_conf();
    #[cfg(windows)]
    return PlatformRead {
        servers: Vec::new(),
        ok: false,
        reason: "reading the system resolvers is not implemented on Windows",
    };
    #[cfg(not(any(unix, windows)))]
    return PlatformRead {
        servers: Vec::new(),
        ok: false,
        reason: "this platform has no system resolver configuration to read",
    };
}

/// Where one sweep reads: while the TUN DNS guard holds the system
/// configuration, the copy it saved *is* the system's resolvers — the live
/// platform answer is one of meow's own hijack addresses. `None` reads the
/// platform. Takes the override as data, and is split out from
/// [`SystemDns::source`], so the rule is testable without installing a
/// process-wide override.
fn source_for(override_servers: Option<Vec<SocketAddr>>) -> PlatformRead {
    match override_servers {
        Some(servers) => PlatformRead {
            servers,
            ok: true,
            reason: "the DNS guard holds the system configuration",
        },
        None => read_platform(),
    }
}

/// Parse `resolv.conf` content into resolver addresses on port 53 — the same
/// rule a `system` nameserver uses on Unix. The TUN DNS guard holds the text
/// it replaced, so it can hand back what the system was really pointed at.
#[cfg(unix)]
pub fn resolv_conf_servers(contents: &str) -> Vec<SocketAddr> {
    unix::parse_resolv_conf(contents)
}

/// `/etc/resolv.conf` on Unix: the `nameserver` lines, in file order.
#[cfg(unix)]
mod unix {
    use super::{parse_nameserver_token, PlatformRead, SocketAddr};
    use std::fs;

    pub(super) fn read_resolv_conf() -> PlatformRead {
        const PATH: &str = "/etc/resolv.conf";
        let contents = match fs::read_to_string(PATH) {
            Ok(contents) => contents,
            Err(e) => {
                return PlatformRead {
                    servers: Vec::new(),
                    ok: false,
                    reason: match e.kind() {
                        std::io::ErrorKind::NotFound => "/etc/resolv.conf does not exist",
                        _ => "/etc/resolv.conf could not be read",
                    },
                }
            }
        };
        PlatformRead {
            servers: parse_resolv_conf(&contents),
            ok: true,
            reason: "no `nameserver` line",
        }
    }

    /// The `nameserver` lines of a resolv.conf, in order, comments and
    /// options ignored, duplicates dropped.
    pub(super) fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
        let mut out: Vec<SocketAddr> = Vec::new();
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some(rest) = line.strip_prefix("nameserver") else {
                continue;
            };
            let token = rest.split_whitespace().next().unwrap_or("");
            if let Some(addr) = parse_nameserver_token(token) {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        out
    }
}

/// Parse a nameserver token into a `SocketAddr` on the DNS port, honouring an
/// optional IPv6 zone identifier (`fe80::1%en0`). Rust's `IpAddr::FromStr`
/// rejects the `%zone` suffix outright, so the zone is stripped and resolved
/// through `if_nametoindex(3)` into a numeric `scope_id`; without it a
/// link-local resolver is undialable.
#[cfg(unix)]
fn parse_nameserver_token(token: &str) -> Option<SocketAddr> {
    let (addr_str, zone) = match token.split_once('%') {
        Some((addr, z)) => (addr, Some(z)),
        None => (token, None),
    };
    match addr_str.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), DNS_PORT)),
        IpAddr::V6(v6) => {
            let scope = zone.map_or(0, zone_to_scope_id);
            Some(SocketAddr::V6(SocketAddrV6::new(v6, DNS_PORT, 0, scope)))
        }
    }
}

/// Resolve a textual zone identifier (interface name like `en0`, or a
/// numeric string like `4`) to a `scope_id`. Returns `0` on lookup failure,
/// which behaves the same as no scope from the kernel's perspective.
#[cfg(unix)]
fn zone_to_scope_id(zone: &str) -> u32 {
    if let Ok(n) = zone.parse::<u32>() {
        return n;
    }
    let Ok(c_name) = std::ffi::CString::new(zone) else {
        return 0;
    };
    // SAFETY: `if_nametoindex` reads the NUL-terminated string and returns
    // an index (or 0 on error); no aliasing or lifetime requirements.
    unsafe { libc::if_nametoindex(c_name.as_ptr()) }
}

/// macOS: the resolvers SystemConfiguration reports for the active setup.
///
/// `State:/Network/Global/DNS` is the merged view of the service that owns
/// the default route, so it is what the system's own stub would use. Its
/// `DNS` property is an array of address strings.
///
/// The bindings are untyped below the dictionary (`*const c_void` keys and
/// values, which is what their `ConcreteCFType` impls cover), so each step
/// down re-wraps a reference as a `CFType` and refuses anything that is not
/// the type the property is documented to be.
#[cfg(target_os = "macos")]
mod macos {
    use super::SocketAddr;
    use core::ffi::c_void;
    use system_configuration::core_foundation::array::CFArray;
    use system_configuration::core_foundation::base::{CFType, TCFType};
    use system_configuration::core_foundation::dictionary::CFDictionary;
    use system_configuration::core_foundation::propertylist::CFPropertyList;
    use system_configuration::core_foundation::string::CFString;
    use system_configuration::dynamic_store::SCDynamicStoreBuilder;

    const DNS_KEY: &str = "State:/Network/Global/DNS";
    const DNS_SERVERS: &str = "DNS";

    pub(super) fn system_config_servers() -> Vec<SocketAddr> {
        let Some(store) = SCDynamicStoreBuilder::new("meow").build() else {
            return Vec::new();
        };
        let Some(value) = store.get(DNS_KEY) else {
            return Vec::new();
        };
        let Some(dictionary) = CFPropertyList::downcast_into::<CFDictionary>(value) else {
            return Vec::new();
        };
        let key = CFString::new(DNS_SERVERS);
        let Some(servers) = dictionary.find(key.as_CFTypeRef()) else {
            return Vec::new();
        };
        // `servers` borrows the dictionary, so it is retained before the
        // dictionary is released at the end of this function.
        let servers = unsafe { CFType::wrap_under_get_rule(*servers) };
        let Some(list) = servers.downcast_into::<CFArray<*const c_void>>() else {
            return Vec::new();
        };
        let mut out: Vec<SocketAddr> = Vec::new();
        for element in list.iter() {
            let element = unsafe { CFType::wrap_under_get_rule(*element) };
            // A non-string element is a malformed store entry, not an address.
            let Some(text) = element.downcast_into::<CFString>() else {
                continue;
            };
            // A zone in the stored string is kept: `fe80::1%en0` is a real
            // answer from a router advertisement and the zone makes it dialable.
            for token in text.to_string().split_whitespace() {
                if let Some(addr) = super::parse_nameserver_token(token) {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[cfg(unix)]
    #[test]
    fn resolv_conf_nameservers_in_file_order() {
        let contents = "\
# generated by something
; a comment
nameserver 192.168.1.1
search example.com
  nameserver   10.0.0.2
nameserver fe80::1%4
nameserver not-an-ip
options ndots:2
nameserver 192.168.1.1
";
        assert_eq!(
            unix::parse_resolv_conf(contents),
            vec![
                SocketAddr::from_str("192.168.1.1:53").unwrap(),
                SocketAddr::from_str("10.0.0.2:53").unwrap(),
                SocketAddrV6::new(
                    std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    53,
                    0,
                    4
                )
                .into(),
            ],
            "in order, comments and options ignored, duplicates dropped, zone kept as scope id"
        );
    }

    #[cfg(unix)]
    #[test]
    fn nameserver_token_forms() {
        assert_eq!(
            parse_nameserver_token("8.8.8.8"),
            Some(SocketAddr::from_str("8.8.8.8:53").unwrap())
        );
        assert_eq!(
            parse_nameserver_token("2001:4860:4860::8888")
                .unwrap()
                .port(),
            53
        );
        // An interface name that does not exist resolves to scope 0, the same
        // answer the kernel gives for an unscoped link-local connect.
        assert_eq!(scope_of(parse_nameserver_token("fe80::1%eno1").unwrap()), 0);
        assert_eq!(scope_of(parse_nameserver_token("fe80::1%7").unwrap()), 7);
        assert!(parse_nameserver_token("not-an-ip").is_none());
        assert!(parse_nameserver_token("").is_none());
    }

    /// The v6 scope id of a parsed address; the tokens under test are always
    /// v6 when a zone is involved.
    #[cfg(unix)]
    fn scope_of(addr: SocketAddr) -> u32 {
        match addr {
            SocketAddr::V6(v6) => v6.scope_id(),
            SocketAddr::V4(_) => panic!("expected a v6 socket address"),
        }
    }

    #[test]
    fn an_avoided_address_never_reaches_the_upstreams() {
        let avoid = [
            Avoid::Ip("127.0.0.53".parse().unwrap()),
            Avoid::Range("198.18.0.0/15".parse().unwrap()),
        ];
        for ip in ["127.0.0.53", "198.18.0.7", "198.19.255.255"] {
            let ip = ip.parse::<IpAddr>().unwrap();
            assert!(avoid.iter().any(|a| a.covers(ip)), "{ip} is meow's own");
        }
        for ip in ["192.168.1.1", "1.1.1.1", "198.17.255.255"] {
            let ip = ip.parse::<IpAddr>().unwrap();
            assert!(
                !avoid.iter().any(|a| a.covers(ip)),
                "{ip} is somebody else's resolver"
            );
        }
    }

    /// A server the platform stopped naming is kept but disabled, then
    /// forgotten once it has been absent for [`DELETE_AFTER`] sweeps —
    /// mihomo's rule, and the reason a one-second DHCP blip cannot take the
    /// only `system` upstream down.
    #[test]
    fn an_absent_server_is_disabled_then_dropped() {
        let gone = SocketAddr::from(([192, 168, 1, 1], 53));
        let other = SocketAddr::from(([10, 0, 0, 1], 53));
        let mut known = vec![Server {
            addr: gone,
            missing: 0,
        }];
        for sweep in 1..=DELETE_AFTER {
            known = fold(&known, &[other]);
            let server = known.iter().find(|s| s.addr == gone).unwrap_or_else(|| {
                panic!("sweep {sweep}: the absent server should still be known")
            });
            assert_eq!(server.missing, sweep, "sweep {sweep} is counted");
            assert_ne!(server.missing, 0, "sweep {sweep}: it is not queried");
        }
        known = fold(&known, &[other]);
        assert!(
            !known.iter().any(|s| s.addr == gone),
            "the sweep after the {DELETE_AFTER}th absence forgets the server"
        );
    }

    /// A server that comes back within the window is usable again at once,
    /// and returns to the platform's own order.
    #[test]
    fn a_returning_server_is_enabled_at_its_new_position() {
        let back = SocketAddr::from(([10, 1, 1, 1], 53));
        let other = SocketAddr::from(([10, 2, 2, 2], 53));
        let known = vec![
            Server {
                addr: back,
                missing: 5,
            },
            Server {
                addr: other,
                missing: 0,
            },
        ];
        let folded = fold(&known, &[other, back]);
        assert_eq!(
            folded,
            vec![
                Server {
                    addr: other,
                    missing: 0
                },
                Server {
                    addr: back,
                    missing: 0
                },
            ],
            "the platform's order wins and the absence count resets"
        );
    }

    /// While the TUN DNS guard holds the system configuration, the copy it
    /// saved is what `system` means — not the live platform answer, which is
    /// one of meow's own hijack addresses, and not an invented public one.
    #[test]
    fn the_guard_s_saved_copy_is_the_source_while_it_holds() {
        let saved = vec![
            SocketAddr::from(([192, 168, 1, 1], 53)),
            SocketAddr::from(([192, 168, 1, 2], 53)),
        ];
        let read = source_for(Some(saved.clone()));
        assert_eq!(read.servers, saved);
        assert!(read.ok, "a saved copy is a successful read");
        // An empty save means the machine named no resolvers of its own before
        // the guard took over: that is the answer, not a reason to consult the
        // hijacked platform.
        let empty = source_for(Some(Vec::new()));
        assert!(empty.servers.is_empty() && empty.ok);
        // Still avoid-filtered: a user whose real system DNS already pointed
        // at meow's listener keeps that out of the set.
        let mut state = State::default();
        SystemDns::apply_read(
            &mut state,
            &source_for(Some(saved)),
            &[Avoid::Ip("192.168.1.1".parse().unwrap())],
        );
        assert_eq!(
            state.servers.iter().map(|s| s.addr).collect::<Vec<_>>(),
            vec![SocketAddr::from(([192, 168, 1, 2], 53))]
        );
    }

    /// A read that yields nothing must not strip a set that was known: a
    /// transient platform hiccup cannot be allowed to leave a `system` entry
    /// with no upstream at all.
    /// The installed override, end to end: while the DNS guard holds the
    /// system configuration, `upstreams()` answers from its saved copy and
    /// never from the hijacked platform. This mutates process-global state, so
    /// it is the only test that installs one, and it clears what it set.
    #[test]
    fn an_installed_override_replaces_the_platform_read() {
        let saved = SocketAddr::from(([192, 168, 137, 2], 53));
        set_system_dns_override(Some(vec![saved]));
        let got = upstreams();
        set_system_dns_override(None);
        assert_eq!(
            got,
            [saved],
            "the guard's snapshot is the system resolvers while it holds them"
        );
        assert!(
            !upstreams().contains(&saved),
            "clearing the override goes back to the platform"
        );
    }

    #[test]
    fn a_failed_read_keeps_the_last_good_set() {
        let addr = SocketAddr::from(([192, 168, 1, 1], 53));
        let mut state = State {
            servers: vec![Server { addr, missing: 0 }],
            read_at: Some(Instant::now() - REFRESH * 2),
        };
        SystemDns::apply_read(
            &mut state,
            &PlatformRead {
                servers: Vec::new(),
                ok: false,
                reason: "/etc/resolv.conf does not exist",
            },
            &[],
        );
        assert_eq!(
            state.servers.iter().map(|s| s.addr).collect::<Vec<_>>(),
            [addr],
            "the retained set survives a platform that names nothing"
        );
        assert_eq!(
            state.read_at, None,
            "a failed read is retried on the next query, not in five minutes"
        );
    }

    /// A read that names only addresses meow must not query — its own
    /// listener, or a fake-IP address — leaves nothing usable, and the log
    /// says why rather than falling back to a public resolver.
    #[test]
    fn a_read_of_meow_s_own_addresses_yields_nothing() {
        let mut state = State::default();
        SystemDns::apply_read(
            &mut state,
            &PlatformRead {
                servers: vec![SocketAddr::from(([127, 0, 0, 53], 53))],
                ok: true,
                reason: "no `nameserver` line",
            },
            &[Avoid::Ip("127.0.0.53".parse().unwrap())],
        );
        assert!(state.servers.is_empty());
        assert_eq!(state.read_at, None);
    }

    /// A VPN that repoints the system at meow's own listener must not leave
    /// that address usable just because it was read before the rule existed.
    #[test]
    fn a_retained_server_that_becomes_unusable_is_dropped_at_once() {
        let own = SocketAddr::from(([192, 168, 1, 1], 53));
        let mut state = State {
            servers: vec![Server {
                addr: own,
                missing: 0,
            }],
            read_at: Some(Instant::now()),
        };
        SystemDns::apply_read(
            &mut state,
            &PlatformRead {
                servers: vec![own, SocketAddr::from(([10, 0, 0, 1], 53))],
                ok: true,
                reason: "no `nameserver` line",
            },
            &[Avoid::Ip(own.ip())],
        );
        assert_eq!(
            state.servers.iter().map(|s| s.addr).collect::<Vec<_>>(),
            [SocketAddr::from(([10, 0, 0, 1], 53))],
            "meow's own address is gone from both the fresh read and the retained set"
        );
    }
}
