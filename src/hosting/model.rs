//! Hosting data model plus every validation rule. Pure functions only (no
//! I/O, no state), so the API handlers and the unit tests exercise exactly
//! the same code.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::Protocol;

/// Why a hosting request was rejected: `Invalid` maps to HTTP 400, `Conflict` to 409.
#[derive(Debug, PartialEq, Eq)]
pub enum HostingError {
    /// The request itself is malformed or breaks a rule (HTTP 400).
    Invalid(String),
    /// The request is well-formed but clashes with existing state (HTTP 409).
    Conflict(String),
}

/// Result type of the validators below.
type Check = Result<(), HostingError>;

/// Shorthand for returning `HostingError::Invalid`.
fn invalid<T>(msg: impl Into<String>) -> Result<T, HostingError> {
    Err(HostingError::Invalid(msg.into()))
}

/// Shorthand for returning `HostingError::Conflict`.
fn conflict<T>(msg: impl Into<String>) -> Result<T, HostingError> {
    Err(HostingError::Conflict(msg.into()))
}

/// A block of public addresses routed to this host (for example a /28)
/// from which customer-facing addresses are handed out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostingPool {
    /// Short slug that doubles as the class name: `standard`, `ham`, ...
    pub name: String,
    pub cidr: Ipv4Net,
    #[serde(default)]
    pub description: String,
    /// Addresses in `cidr` that are never handed out automatically or on
    /// request (kept for the proxy's own use).
    #[serde(default)]
    pub reserved: Vec<Ipv4Addr>,
    /// Private network the hosted VMs live in. When set, every allocation's
    /// `vm_ip` must be inside it.
    #[serde(default)]
    pub vm_cidr: Option<Ipv4Net>,
    /// The proxy's own address on `vm_cidr`; the default gateway a hosted VM
    /// must be configured with. Informational for provisioning tools.
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// IPv6 prefix routed to this host for the pool's VMs (usually a /64),
    /// on-link on the VM network with the proxy as `::1`. Optional. A VM's
    /// IPv6 address is not stored: it is this prefix plus the last octet of
    /// its public IPv4 address (see [`vm_ip6`]), so 204.0.2.26 becomes
    /// `<prefix>::26` -- the same number customers already know. No NAT.
    #[serde(default)]
    pub cidr6: Option<Ipv6Net>,
    /// Optional larger IPv6 prefix (a /56 to /63) carved into one routed /64
    /// per pool address: the allocation at IPv4 index `i` (its public address
    /// minus the pool's network address) gets the `i`-th /64, routed via its
    /// on-link `cidr6` address (see [`routed_block6`]). Needs `cidr6`.
    #[serde(default)]
    pub routed6: Option<Ipv6Net>,
}

/// An allocation's IPv6 address: its pool's `cidr6` plus the last octet of
/// the public IPv4 address (in hex the same digits read as decimal would not
/// match, so the octet goes in as its decimal digits: .226 -> `::226`).
/// `None` when the pool has no `cidr6`.
pub fn vm_ip6(pool: &HostingPool, a: &Allocation) -> Option<Ipv6Addr> {
    let net = pool.cidr6?;
    let octet = a.public_ip.octets()[3];
    // Decimal digits written as a hex group, e.g. 226 -> 0x226.
    let group = u128::from_str_radix(&octet.to_string(), 16).ok()?;
    let ip = Ipv6Addr::from(u128::from(net.network()) | group);
    // 0x255 needs 10 host bits; validate_pool allows /64-/112, but never hand
    // out an address that would land outside the prefix.
    net.contains(&ip).then_some(ip)
}

/// An allocation's routed IPv6 /64: the pool's `routed6` base with the
/// last octet of the public IPv4 address added to its 4th group as decimal
/// digits (the same convention as [`vm_ip6`]), e.g. `routed6` 2001:db8:1::/52
/// and 204.0.2.228 -> 2001:db8:1:228::/64; 2001:db8:1:4000::/52 and
/// .228 -> 2001:db8:1:4228::/64. `None` when the pool has no `routed6` or no
/// `cidr6` (the block is routed via the VM's `cidr6` address), when the
/// address is outside the pool, or when the block would overlap any pool's
/// `cidr6` in `all_pools` (e.g. octet 241 next to an on-link `...:241::/64`).
pub fn routed_block6(
    pool: &HostingPool,
    all_pools: &[HostingPool],
    a: &Allocation,
) -> Option<Ipv6Net> {
    routed_block6_for(pool, all_pools, a.public_ip)
}

/// As [`routed_block6`], for any address of the pool, allocated or not.
pub fn routed_block6_for(
    pool: &HostingPool,
    all_pools: &[HostingPool],
    public_ip: Ipv4Addr,
) -> Option<Ipv6Net> {
    let routed = pool.routed6?;
    pool.cidr6?;
    if !pool.cidr.contains(&public_ip) {
        return None;
    }
    let octet = public_ip.octets()[3];
    let group = u128::from_str_radix(&octet.to_string(), 16).ok()?;
    let block = Ipv6Net::new(
        Ipv6Addr::from(u128::from(routed.network()) | (group << 64)),
        64,
    )
    .ok()?;
    if !routed.contains(&block.network()) {
        return None;
    }
    let clashes = all_pools
        .iter()
        .chain(std::iter::once(pool))
        .filter_map(|p| p.cidr6)
        .any(|c6| nets6_overlap(&c6, &block));
    (!clashes).then_some(block)
}

/// Normalises a MAC address (`:` or `-` separated, any case) to lower-case
/// `xx:xx:xx:xx:xx:xx`; `None` if it is not one.
pub fn parse_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    let ok = parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
    ok.then(|| parts.join(":").to_ascii_lowercase())
}

/// True if the two IPv6 networks share any addresses.
fn nets6_overlap(a: &Ipv6Net, b: &Ipv6Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// How an allocation's public address is forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardMode {
    /// Every protocol and port on the public address maps 1:1 to the VM.
    All,
    /// Only the listed ports are forwarded; everything else to the public
    /// address is dropped.
    Ports,
}

/// One forwarded port range of an allocation (see `ForwardMode::Ports`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSpec {
    pub protocol: Protocol,
    pub port_start: u16,
    pub port_end: u16,
    /// Port on the VM to translate to (DNAT port remap). `None` keeps the
    /// public port number. Every public port in `port_start..=port_end`
    /// maps to this one VM port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_port: Option<u16>,
    /// `IpAllow` ACLs restricting which sources may reach this port. Empty
    /// means any source. A non-empty list whose ACLs resolve to no entries
    /// forwards nothing (fail closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_ids: Vec<Uuid>,
}

/// One customer VM: a public address from a pool mapped to the VM's private address, plus what is forwarded and who may reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub id: Uuid,
    pub pool: String,
    pub public_ip: Ipv4Addr,
    pub name: String,
    #[serde(default)]
    pub customer: String,
    #[serde(default)]
    pub notes: String,
    /// The VM's private address. Until it is set the public IP is merely
    /// reserved: nothing answers on it.
    pub vm_ip: Option<Ipv4Addr>,
    /// Proxmox VMID, informational.
    pub vm_id: Option<u32>,
    /// The VM NIC's MAC address (lower-case `xx:xx:xx:xx:xx:xx`), set by the
    /// operator. A routed `/64` is opened only when this is set: it is the
    /// only frame source allowed to send from the block, and the VM's
    /// on-link address is pinned to it as a permanent neighbour entry, so
    /// neither can be taken over by another VM on the shared network.
    #[serde(default)]
    pub vm_mac: Option<String>,
    pub forward: ForwardMode,
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

impl Allocation {
    /// Forwarding is live only for an enabled allocation that has a VM.
    pub fn is_active(&self) -> bool {
        self.enabled && self.vm_ip.is_some()
    }

    /// Lifecycle label for the UI: `disabled`, `reserved` (no VM address yet) or `active`.
    pub fn state(&self) -> &'static str {
        if !self.enabled {
            "disabled"
        } else if self.vm_ip.is_none() {
            "reserved"
        } else {
            "active"
        }
    }
}

/// Most port ranges one allocation may list.
const MAX_PORT_SPECS: usize = 64;

/// Checks a pool name: 1-32 characters of a-z, 0-9 and `-`, not starting or ending with `-`.
pub fn validate_slug(name: &str) -> Check {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        invalid(
            "pool name must be 1-32 characters of a-z, 0-9 and '-' (not starting or ending with '-')",
        )
    }
}

/// True for the carrier-grade NAT range 100.64.0.0/10.
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

/// RFC 1918 or CGNAT (100.64.0.0/10): address space a hosted VM may use internally.
fn is_internal(ip: Ipv4Addr) -> bool {
    ip.is_private() || is_cgnat(ip)
}

/// True for addresses valid as a public IPv4 address (not private, loopback, link-local, multicast, CGNAT, reserved...).
fn is_publicly_routable(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || is_cgnat(ip)
        || ip.octets()[0] >= 240)
}

/// The IPv4 addresses in the proxy's own dedicated-address list (IPv6 entries are ignored).
fn dedicated_v4(dedicated: &[IpAddr]) -> Vec<Ipv4Addr> {
    dedicated
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// True if the two networks share any addresses (one contains the other's start).
fn nets_overlap(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Addresses in `pool` that may be handed out: the network and broadcast
/// addresses are skipped for anything larger than a /31, and `reserved`
/// entries never qualify.
pub fn usable_addresses(pool: &HostingPool) -> Vec<Ipv4Addr> {
    let all: Vec<Ipv4Addr> = pool.cidr.hosts().collect();
    all.into_iter()
        .filter(|ip| !pool.reserved.contains(ip))
        .collect()
}

/// True if `ip` is in the pool and may be handed out (see `usable_addresses`).
pub fn is_usable(pool: &HostingPool, ip: Ipv4Addr) -> bool {
    pool.cidr.contains(&ip) && usable_addresses(pool).contains(&ip)
}

/// The lowest address in `pool` that no allocation holds yet.
pub fn next_free_ip(pool: &HostingPool, allocations: &[Allocation]) -> Option<Ipv4Addr> {
    let taken: HashSet<Ipv4Addr> = allocations.iter().map(|a| a.public_ip).collect();
    usable_addresses(pool)
        .into_iter()
        .find(|ip| !taken.contains(ip))
}

/// A private address in the pool's `vm_cidr` that is neither the
/// network/broadcast address, any pool's gateway, nor already used by an
/// allocation. Prefers the address whose last octet equals `public_ip`'s (so
/// the private and public addresses line up); otherwise the lowest free one.
/// `None` when the pool has no `vm_cidr` or it is full.
pub fn next_free_vm_ip(
    pool: &HostingPool,
    all_pools: &[HostingPool],
    allocations: &[Allocation],
    public_ip: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    let net = pool.vm_cidr?;
    let taken: HashSet<Ipv4Addr> = allocations.iter().filter_map(|a| a.vm_ip).collect();
    let free = |ip: &Ipv4Addr| {
        !taken.contains(ip)
            && pool.gateway != Some(*ip)
            && !all_pools.iter().any(|p| p.gateway == Some(*ip))
    };
    if let Some(public) = public_ip {
        let octet = public.octets()[3];
        if let Some(ip) = net.hosts().find(|ip| ip.octets()[3] == octet && free(ip)) {
            return Some(ip);
        }
    }
    net.hosts().find(free)
}

/// `others` are the pools other than the one being validated.
pub fn validate_pool(
    candidate: &HostingPool,
    others: &[HostingPool],
    dedicated: &[IpAddr],
) -> Check {
    validate_slug(&candidate.name)?;
    if candidate.description.len() > 256 {
        return invalid("description must be at most 256 characters");
    }
    let net = candidate.cidr;
    if net.prefix_len() < 24 {
        return invalid("pool cidr must be a /24 or smaller");
    }
    if net != net.trunc() {
        return invalid(format!(
            "pool cidr has host bits set (did you mean {}?)",
            net.trunc()
        ));
    }
    if !is_publicly_routable(net.network()) || !is_publicly_routable(net.broadcast()) {
        return invalid("pool cidr must be publicly routable address space");
    }
    for other in others {
        if nets_overlap(&net, &other.cidr) {
            return conflict(format!(
                "pool cidr overlaps pool '{}' ({})",
                other.name, other.cidr
            ));
        }
    }
    // The dedicated addresses are the proxy's own sites; a pool covering one
    // would let an allocation take it over.
    if let Some(ip) = dedicated_v4(dedicated)
        .into_iter()
        .find(|ip| net.contains(ip))
    {
        return invalid(format!(
            "pool cidr contains network.dedicated_ips address {ip}, which hosting must never touch"
        ));
    }
    if let Some(net6) = candidate.cidr6 {
        // A VM's address is the prefix plus the last IPv4 octet's decimal
        // digits as a hex group (up to 0x255, 10 bits): /112 keeps 16.
        if !(64..=112).contains(&net6.prefix_len()) {
            return invalid("pool cidr6 must be between a /64 and a /112");
        }
        if net6 != net6.trunc() {
            return invalid(format!(
                "pool cidr6 has host bits set (did you mean {}?)",
                net6.trunc()
            ));
        }
        for other in others {
            if let Some(o6) = other.cidr6
                && (o6.contains(&net6.network()) || net6.contains(&o6.network()))
            {
                return conflict(format!("pool cidr6 overlaps pool '{}' ({o6})", other.name));
            }
        }
    }
    if let Some(r6) = candidate.routed6 {
        // The last IPv4 octet's decimal digits go in the 4th group as hex
        // (up to 0x255, 10 bits): a /52 keeps 12 bits of that group free.
        if candidate.cidr6.is_none() {
            return invalid(
                "pool routed6 needs a cidr6 (blocks are routed via the VM's cidr6 address)",
            );
        }
        if !(48..=52).contains(&r6.prefix_len()) {
            return invalid("pool routed6 must be between a /48 and a /52");
        }
        if r6 != r6.trunc() {
            return invalid(format!(
                "pool routed6 has host bits set (did you mean {}?)",
                r6.trunc()
            ));
        }
        // Blocks are numbered by the last octet only, so two pools sharing a
        // base would hand out the same /64s.
        for other in others {
            if let Some(o6) = other.routed6
                && nets6_overlap(&r6, &o6)
            {
                return conflict(format!(
                    "pool routed6 overlaps pool '{}' routed6 ({o6})",
                    other.name
                ));
            }
        }
    }
    for ip in &candidate.reserved {
        if !net.contains(ip) {
            return invalid(format!("reserved address {ip} is outside the pool"));
        }
    }
    if candidate.reserved.len() > 256 {
        return invalid("too many reserved addresses");
    }
    if candidate.gateway.is_some() != candidate.vm_cidr.is_some() {
        return invalid("vm_cidr and gateway must be set together or both left out");
    }
    if let (Some(vm_net), Some(gw)) = (candidate.vm_cidr, candidate.gateway) {
        if !is_internal(vm_net.network()) || !is_internal(vm_net.broadcast()) {
            return invalid(
                "vm_cidr must be a private (RFC 1918) or CGNAT (100.64.0.0/10) network",
            );
        }
        if vm_net.prefix_len() > 29 {
            return invalid("vm_cidr must be a /29 or larger");
        }
        if !vm_net.contains(&gw) || gw == vm_net.network() || gw == vm_net.broadcast() {
            return invalid("gateway must be a host address inside vm_cidr");
        }
        for other in others {
            if let Some(other_net) = other.vm_cidr {
                // Pools may share one VM network (e.g. one hosting network for several
                // classes) as long as it is the same network with the same gateway.
                let same_network = other_net == vm_net && other.gateway == Some(gw);
                if nets_overlap(&vm_net, &other_net) && !same_network {
                    return conflict(format!(
                        "vm_cidr overlaps pool '{}' vm_cidr {}",
                        other.name, other_net
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Checks the free-text fields of an allocation: name, customer and notes length and no control characters.
pub fn validate_text_fields(a: &Allocation) -> Check {
    let bad = |s: &str| s.chars().any(|c| c.is_control());
    if a.name.trim().is_empty() || a.name.chars().count() > 64 || bad(&a.name) {
        return invalid("name must be 1-64 characters with no control characters");
    }
    if a.customer.chars().count() > 128 || bad(&a.customer) {
        return invalid("customer must be at most 128 characters with no control characters");
    }
    if a.notes.chars().count() > 512 || a.notes.chars().any(|c| c.is_control() && c != '\n') {
        return invalid("notes must be at most 512 characters");
    }
    Ok(())
}

/// Checks the port list against the forward mode: `All` takes no ports, `Ports` needs valid, non-overlapping ranges.
pub fn validate_ports(forward: ForwardMode, ports: &[PortSpec]) -> Check {
    match forward {
        ForwardMode::All => {
            if !ports.is_empty() {
                return invalid("ports must be empty when forward is \"all\"");
            }
            Ok(())
        }
        ForwardMode::Ports => {
            if ports.is_empty() {
                return invalid("forward \"ports\" needs at least one port entry");
            }
            if ports.len() > MAX_PORT_SPECS {
                return invalid(format!("at most {MAX_PORT_SPECS} port entries are allowed"));
            }
            for p in ports {
                if p.port_start == 0 || p.port_end == 0 {
                    return invalid("ports must not be 0");
                }
                if p.port_start > p.port_end {
                    return invalid("port_start must be <= port_end");
                }
                if p.vm_port == Some(0) {
                    return invalid("vm_port must not be 0");
                }
            }
            // Overlapping intervals in one nft set are a hard load error, so
            // refuse them here rather than let a sync fail later.
            for (i, a) in ports.iter().enumerate() {
                for b in &ports[i + 1..] {
                    if a.protocol == b.protocol
                        && a.port_start <= b.port_end
                        && b.port_start <= a.port_end
                    {
                        return invalid(format!(
                            "overlapping {:?} port ranges {}-{} and {}-{}",
                            a.protocol, a.port_start, a.port_end, b.port_start, b.port_end
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

/// Everything an allocation is checked against. `others` excludes the
/// allocation itself (by id) so an update does not collide with its own
/// previous version; `bound_ips` are the IPv4 addresses existing hosts and
/// port rules are explicitly bound to.
pub struct AllocationContext<'a> {
    pub pool: &'a HostingPool,
    pub all_pools: &'a [HostingPool],
    pub others: &'a [Allocation],
    pub dedicated: &'a [IpAddr],
    pub bound_ips: &'a HashSet<Ipv4Addr>,
}

/// Full validation of an allocation against its pool and the other allocations: the public IP must be inside the pool and allocatable, not clash with the proxy's own addresses, and so on (see the checks below).
pub fn validate_allocation(a: &Allocation, ctx: &AllocationContext<'_>) -> Check {
    validate_text_fields(a)?;
    validate_ports(a.forward, &a.ports)?;

    if a.pool != ctx.pool.name {
        return invalid("allocation pool does not match the pool it was validated against");
    }
    if !ctx.pool.cidr.contains(&a.public_ip) {
        return invalid(format!(
            "{} is not inside pool '{}' ({})",
            a.public_ip, ctx.pool.name, ctx.pool.cidr
        ));
    }
    if !is_usable(ctx.pool, a.public_ip) {
        return invalid(format!(
            "{} is not allocatable in pool '{}' (network, broadcast or reserved address)",
            a.public_ip, ctx.pool.name
        ));
    }
    if dedicated_v4(ctx.dedicated).contains(&a.public_ip) {
        return invalid(format!(
            "{} is a network.dedicated_ips address and can never be hosted",
            a.public_ip
        ));
    }
    if ctx.bound_ips.contains(&a.public_ip) {
        return conflict(format!(
            "{} is already the bind address of a host or port rule",
            a.public_ip
        ));
    }
    if ctx.others.iter().any(|o| o.public_ip == a.public_ip) {
        return conflict(format!("{} is already allocated", a.public_ip));
    }
    if let Some(mac) = &a.vm_mac {
        if parse_mac(mac).as_deref() != Some(mac.as_str()) {
            return invalid("vm_mac must be a MAC address like bc:24:11:00:00:01");
        }
        let first = u8::from_str_radix(&mac[..2], 16).unwrap_or(1);
        if first & 1 == 1 || mac == "00:00:00:00:00:00" {
            return invalid("vm_mac must be a unicast address (not multicast or all zero)");
        }
        if ctx
            .others
            .iter()
            .any(|o| o.vm_mac.as_deref() == Some(mac.as_str()))
        {
            return conflict(format!(
                "vm_mac {mac} is already used by another allocation"
            ));
        }
    }
    if let Some(vm_ip) = a.vm_ip {
        if !is_internal(vm_ip) {
            return invalid("vm_ip must be a private (RFC 1918) or CGNAT (100.64.0.0/10) address");
        }
        if ctx.all_pools.iter().any(|p| p.cidr.contains(&vm_ip)) {
            return invalid("vm_ip must not be inside a hosting pool");
        }
        if dedicated_v4(ctx.dedicated).contains(&vm_ip) {
            return invalid("vm_ip must not be a network.dedicated_ips address");
        }
        if let Some(vm_net) = ctx.pool.vm_cidr {
            if !vm_net.contains(&vm_ip) {
                return invalid(format!(
                    "vm_ip {vm_ip} is outside pool '{}' vm_cidr {vm_net}",
                    ctx.pool.name
                ));
            }
            if vm_ip == vm_net.network() || vm_ip == vm_net.broadcast() {
                return invalid(
                    "vm_ip must be a host address, not the network or broadcast address",
                );
            }
        }
        if ctx.pool.gateway == Some(vm_ip) {
            return invalid("vm_ip must not be the pool gateway");
        }
        if ctx.all_pools.iter().any(|p| p.gateway == Some(vm_ip)) {
            return invalid("vm_ip must not be a pool gateway");
        }
        if ctx.others.iter().any(|o| o.vm_ip == Some(vm_ip)) {
            return conflict(format!(
                "vm_ip {vm_ip} is already used by another allocation"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn pool(name: &str, cidr: &str) -> HostingPool {
        HostingPool {
            name: name.into(),
            cidr: cidr.parse().unwrap(),
            description: String::new(),
            reserved: vec![],
            vm_cidr: None,
            gateway: None,
            cidr6: None,
            routed6: None,
        }
    }

    pub(crate) fn alloc(pool: &str, public_ip: &str, vm_ip: Option<&str>) -> Allocation {
        Allocation {
            id: Uuid::new_v4(),
            pool: pool.into(),
            public_ip: public_ip.parse().unwrap(),
            name: "vm".into(),
            customer: String::new(),
            notes: String::new(),
            vm_ip: vm_ip.map(|s| s.parse().unwrap()),
            vm_id: None,
            vm_mac: None,
            forward: ForwardMode::All,
            ports: vec![],
            enabled: true,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn next_free_vm_ip_skips_gateway_network_and_used() {
        let mut p = pool("standard", "203.0.113.224/28");
        p.vm_cidr = Some("172.16.63.0/29".parse().unwrap());
        p.gateway = Some("172.16.63.1".parse().unwrap());
        let pools = vec![p.clone()];
        assert_eq!(
            next_free_vm_ip(&p, &pools, &[], None),
            Some("172.16.63.2".parse().unwrap())
        );
        let used = vec![alloc("standard", "203.0.113.226", Some("172.16.63.2"))];
        assert_eq!(
            next_free_vm_ip(&p, &pools, &used, None),
            Some("172.16.63.3".parse().unwrap())
        );
        let all: Vec<Allocation> = (2..=6)
            .map(|i| {
                alloc(
                    "standard",
                    &format!("203.0.113.{}", 224 + i),
                    Some(&format!("172.16.63.{i}")),
                )
            })
            .collect();
        assert_eq!(
            next_free_vm_ip(&p, &pools, &all, None),
            None,
            "/29 holds .1 gateway + .2-.6"
        );
        p.vm_cidr = None;
        assert_eq!(next_free_vm_ip(&p, &pools, &[], None), None);
    }

    #[test]
    fn next_free_vm_ip_prefers_matching_last_octet() {
        let mut p = pool("standard", "203.0.113.224/28");
        p.vm_cidr = Some("100.64.241.224/28".parse().unwrap());
        p.gateway = Some("100.64.241.225".parse().unwrap());
        let pools = vec![p.clone()];
        let public: Ipv4Addr = "203.0.113.230".parse().unwrap();
        assert_eq!(
            next_free_vm_ip(&p, &pools, &[], Some(public)),
            Some("100.64.241.230".parse().unwrap())
        );
        let used = vec![alloc("standard", "203.0.113.231", Some("100.64.241.230"))];
        assert_eq!(
            next_free_vm_ip(&p, &pools, &used, Some(public)),
            Some("100.64.241.226".parse().unwrap())
        );
        let gw: Ipv4Addr = "203.0.113.225".parse().unwrap();
        assert_eq!(
            next_free_vm_ip(&p, &pools, &[], Some(gw)),
            Some("100.64.241.226".parse().unwrap())
        );
    }

    fn check(a: &Allocation, p: &HostingPool, others: &[Allocation]) -> Check {
        let pools = vec![p.clone()];
        let bound = HashSet::new();
        validate_allocation(
            a,
            &AllocationContext {
                pool: p,
                all_pools: &pools,
                others,
                dedicated: &[],
                bound_ips: &bound,
            },
        )
    }

    #[test]
    fn slug_rules() {
        assert!(validate_slug("standard").is_ok());
        assert!(validate_slug("ham-2").is_ok());
        for bad in ["", "Standard", "-a", "a-", "a b", "a_b", &"x".repeat(33)] {
            assert!(validate_slug(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn pool_must_be_public_aligned_and_small() {
        let none: Vec<HostingPool> = vec![];
        assert!(validate_pool(&pool("standard", "203.0.113.224/28"), &none, &[]).is_ok());
        assert!(validate_pool(&pool("ham", "198.51.100.224/28"), &none, &[]).is_ok());
        for bad in [
            "10.0.0.0/28",
            "192.168.1.0/28",
            "100.64.0.0/28",
            "127.0.0.0/28",
            "224.0.0.0/28",
        ] {
            assert!(
                validate_pool(&pool("p", bad), &none, &[]).is_err(),
                "{bad} should be rejected"
            );
        }
        assert!(validate_pool(&pool("p", "204.52.0.0/16"), &none, &[]).is_err());
        assert!(validate_pool(&pool("p", "203.0.113.225/28"), &none, &[]).is_err());
    }

    #[test]
    fn pools_may_not_overlap() {
        let existing = vec![pool("standard", "203.0.113.224/28")];
        let err = validate_pool(&pool("other", "203.0.113.232/29"), &existing, &[]).unwrap_err();
        assert!(matches!(err, HostingError::Conflict(_)));
        assert!(validate_pool(&pool("other", "203.0.113.240/28"), &existing, &[]).is_ok());
    }

    #[test]
    fn pool_may_not_cover_a_dedicated_ip() {
        let dedicated: Vec<IpAddr> = vec!["203.0.113.250".parse().unwrap()];
        assert!(validate_pool(&pool("p", "203.0.113.240/28"), &[], &dedicated).is_err());
        assert!(validate_pool(&pool("p", "203.0.113.224/28"), &[], &dedicated).is_ok());
    }

    #[test]
    fn vm_network_and_gateway_are_validated_together() {
        let mut p = pool("standard", "203.0.113.224/28");
        p.vm_cidr = Some("172.16.63.0/24".parse().unwrap());
        assert!(
            validate_pool(&p, &[], &[]).is_err(),
            "gateway required with vm_cidr"
        );
        p.gateway = Some("172.16.63.1".parse().unwrap());
        assert!(validate_pool(&p, &[], &[]).is_ok());
        p.gateway = Some("172.16.64.1".parse().unwrap());
        assert!(
            validate_pool(&p, &[], &[]).is_err(),
            "gateway outside vm_cidr"
        );
        p.gateway = Some("172.16.63.255".parse().unwrap());
        assert!(
            validate_pool(&p, &[], &[]).is_err(),
            "gateway is the broadcast address"
        );
        p.gateway = Some("172.16.63.1".parse().unwrap());
        p.vm_cidr = Some("8.8.8.0/24".parse().unwrap());
        assert!(
            validate_pool(&p, &[], &[]).is_err(),
            "vm_cidr must be private"
        );
        p.vm_cidr = Some("100.64.241.0/24".parse().unwrap());
        p.gateway = Some("100.64.241.1".parse().unwrap());
        assert!(
            validate_pool(&p, &[], &[]).is_ok(),
            "CGNAT vm_cidr is allowed"
        );
        p.vm_cidr = Some("100.128.0.0/24".parse().unwrap());
        p.gateway = Some("100.128.0.1".parse().unwrap());
        assert!(
            validate_pool(&p, &[], &[]).is_err(),
            "just above 100.64/10 is public"
        );
        p.gateway = Some("172.16.63.1".parse().unwrap());
        let mut q = pool("ham", "198.51.100.224/28");
        q.vm_cidr = Some("172.16.63.0/25".parse().unwrap());
        q.gateway = Some("172.16.63.1".parse().unwrap());
        let mut first = pool("standard", "203.0.113.224/28");
        first.vm_cidr = Some("172.16.63.0/24".parse().unwrap());
        first.gateway = Some("172.16.63.1".parse().unwrap());
        assert!(matches!(
            validate_pool(&q, &[first.clone()], &[]).unwrap_err(),
            HostingError::Conflict(_)
        ));

        let mut shared = pool("ham", "198.51.100.224/28");
        shared.vm_cidr = first.vm_cidr;
        shared.gateway = first.gateway;
        assert!(
            validate_pool(&shared, &[first.clone()], &[]).is_ok(),
            "same vm_cidr and gateway may be shared by several pools"
        );
        shared.gateway = Some("172.16.63.2".parse().unwrap());
        assert!(
            matches!(
                validate_pool(&shared, &[first], &[]).unwrap_err(),
                HostingError::Conflict(_)
            ),
            "same vm_cidr with a different gateway is a conflict"
        );
    }

    #[test]
    fn usable_addresses_skip_network_broadcast_and_reserved() {
        let mut p = pool("standard", "203.0.113.224/28");
        p.reserved = vec!["203.0.113.225".parse().unwrap()];
        let usable = usable_addresses(&p);
        assert_eq!(usable.len(), 13);
        assert_eq!(usable[0], "203.0.113.226".parse::<Ipv4Addr>().unwrap());
        assert_eq!(
            *usable.last().unwrap(),
            "203.0.113.238".parse::<Ipv4Addr>().unwrap()
        );
        assert!(!is_usable(&p, "203.0.113.224".parse().unwrap()));
        assert!(!is_usable(&p, "203.0.113.239".parse().unwrap()));
        assert!(!is_usable(&p, "203.0.113.225".parse().unwrap()));
    }

    #[test]
    fn next_free_ip_picks_the_lowest_unallocated_and_runs_out() {
        let p = pool("tiny", "203.0.113.224/30");
        assert_eq!(
            next_free_ip(&p, &[]),
            Some("203.0.113.225".parse().unwrap())
        );
        let taken = vec![alloc("tiny", "203.0.113.225", None)];
        assert_eq!(
            next_free_ip(&p, &taken),
            Some("203.0.113.226".parse().unwrap())
        );
        let full = vec![
            alloc("tiny", "203.0.113.225", None),
            alloc("tiny", "203.0.113.226", None),
        ];
        assert_eq!(next_free_ip(&p, &full), None);
    }

    #[test]
    fn allocation_public_ip_rules() {
        let p = pool("standard", "203.0.113.224/28");
        assert!(check(&alloc("standard", "203.0.113.226", None), &p, &[]).is_ok());
        assert!(check(&alloc("standard", "203.0.113.224", None), &p, &[]).is_err());
        assert!(check(&alloc("standard", "203.0.113.239", None), &p, &[]).is_err());
        assert!(check(&alloc("standard", "203.0.113.250", None), &p, &[]).is_err());
        let existing = vec![alloc("standard", "203.0.113.226", None)];
        assert!(matches!(
            check(&alloc("standard", "203.0.113.226", None), &p, &existing).unwrap_err(),
            HostingError::Conflict(_)
        ));
    }

    #[test]
    fn allocation_refuses_dedicated_and_bound_addresses() {
        let p = pool("standard", "203.0.113.224/28");
        let pools = vec![p.clone()];
        let dedicated: Vec<IpAddr> = vec!["203.0.113.226".parse().unwrap()];
        let a = alloc("standard", "203.0.113.226", None);
        let bound = HashSet::new();
        let err = validate_allocation(
            &a,
            &AllocationContext {
                pool: &p,
                all_pools: &pools,
                others: &[],
                dedicated: &dedicated,
                bound_ips: &bound,
            },
        )
        .unwrap_err();
        assert!(matches!(err, HostingError::Invalid(_)));
        let bound: HashSet<Ipv4Addr> = ["203.0.113.226".parse().unwrap()].into_iter().collect();
        let err = validate_allocation(
            &a,
            &AllocationContext {
                pool: &p,
                all_pools: &pools,
                others: &[],
                dedicated: &[],
                bound_ips: &bound,
            },
        )
        .unwrap_err();
        assert!(matches!(err, HostingError::Conflict(_)));
    }

    #[test]
    fn vm_ip_rules() {
        let mut p = pool("standard", "203.0.113.224/28");
        p.vm_cidr = Some("172.16.63.0/24".parse().unwrap());
        p.gateway = Some("172.16.63.1".parse().unwrap());
        assert!(
            check(
                &alloc("standard", "203.0.113.226", Some("172.16.63.10")),
                &p,
                &[]
            )
            .is_ok()
        );
        for bad in [
            "8.8.8.8",
            "172.16.64.10",
            "172.16.63.1",
            "172.16.63.0",
            "172.16.63.255",
            "203.0.113.230",
        ] {
            assert!(
                check(&alloc("standard", "203.0.113.226", Some(bad)), &p, &[]).is_err(),
                "vm_ip {bad} should be rejected"
            );
        }
        let existing = vec![alloc("standard", "203.0.113.227", Some("172.16.63.10"))];
        assert!(matches!(
            check(
                &alloc("standard", "203.0.113.226", Some("172.16.63.10")),
                &p,
                &existing
            )
            .unwrap_err(),
            HostingError::Conflict(_)
        ));
    }

    #[test]
    fn port_forward_rules() {
        let tcp = |s, e| PortSpec {
            protocol: Protocol::Tcp,
            port_start: s,
            port_end: e,
            vm_port: None,
            acl_ids: vec![],
        };
        let udp = |s, e| PortSpec {
            protocol: Protocol::Udp,
            port_start: s,
            port_end: e,
            vm_port: None,
            acl_ids: vec![],
        };
        assert!(validate_ports(ForwardMode::All, &[]).is_ok());
        assert!(validate_ports(ForwardMode::All, &[tcp(22, 22)]).is_err());
        assert!(validate_ports(ForwardMode::Ports, &[]).is_err());
        assert!(
            validate_ports(
                ForwardMode::Ports,
                &[tcp(22, 22), tcp(80, 443), udp(53, 53)]
            )
            .is_ok()
        );
        assert!(validate_ports(ForwardMode::Ports, &[tcp(0, 10)]).is_err());
        let mut remap = tcp(443, 443);
        remap.vm_port = Some(11443);
        assert!(validate_ports(ForwardMode::Ports, &[remap.clone()]).is_ok());
        remap.vm_port = Some(0);
        assert!(validate_ports(ForwardMode::Ports, &[remap]).is_err());
        assert!(validate_ports(ForwardMode::Ports, &[tcp(10, 5)]).is_err());
        assert!(validate_ports(ForwardMode::Ports, &[tcp(80, 90), tcp(90, 100)]).is_err());
        assert!(validate_ports(ForwardMode::Ports, &[tcp(53, 53), udp(53, 53)]).is_ok());
        let many: Vec<PortSpec> = (1..=65u16).map(|p| tcp(p * 2, p * 2)).collect();
        assert!(validate_ports(ForwardMode::Ports, &many).is_err());
    }

    #[test]
    fn text_fields_reject_control_characters_and_blank_names() {
        let p = pool("standard", "203.0.113.224/28");
        let mut a = alloc("standard", "203.0.113.226", None);
        a.name = "  ".into();
        assert!(check(&a, &p, &[]).is_err());
        a.name = "web\u{0}01".into();
        assert!(check(&a, &p, &[]).is_err());
        a.name = "web01".into();
        a.customer = "x".repeat(129);
        assert!(check(&a, &p, &[]).is_err());
    }

    #[test]
    fn allocation_state_reflects_vm_and_enabled() {
        let mut a = alloc("standard", "203.0.113.226", None);
        assert_eq!(a.state(), "reserved");
        assert!(!a.is_active());
        a.vm_ip = Some("172.16.63.10".parse().unwrap());
        assert_eq!(a.state(), "active");
        assert!(a.is_active());
        a.enabled = false;
        assert_eq!(a.state(), "disabled");
        assert!(!a.is_active());
    }

    #[test]
    fn cidr6_must_leave_room_for_the_octet_and_not_overlap() {
        let mut p = pool("standard", "198.51.100.224/28");
        for (c, ok) in [
            ("2001:db8:1:241::/64", true),
            ("2001:db8:1:241::/112", true),
            ("2001:db8:1:241::/113", false),
            ("2001:db8:1:241::/120", false),
            ("2001:db8::/48", false),
        ] {
            p.cidr6 = Some(c.parse().unwrap());
            assert_eq!(validate_pool(&p, &[], &[]).is_ok(), ok, "{c}");
        }
        p.cidr6 = Some("2001:db8:1:241::/64".parse().unwrap());
        let mut other = pool("ham", "198.51.100.240/28");
        other.cidr6 = Some("2001:db8:1:241::/80".parse().unwrap());
        assert!(validate_pool(&p, &[other], &[]).is_err());
    }

    #[test]
    fn routed_block6_puts_the_octet_in_the_fourth_group() {
        let mut std_pool = pool("standard", "203.0.113.224/28");
        std_pool.cidr6 = Some("2001:db8:1:241::/64".parse().unwrap());
        std_pool.routed6 = Some("2001:db8:1::/52".parse().unwrap());
        let mut ham = pool("ham", "198.51.100.224/28");
        ham.cidr6 = Some("2001:db8:1:244::/64".parse().unwrap());
        ham.routed6 = Some("2001:db8:1:4000::/52".parse().unwrap());
        let all = vec![std_pool.clone(), ham.clone()];
        let block = |p: &HostingPool, ip: &str| {
            routed_block6(p, &all, &alloc(&p.name, ip, None)).map(|n| n.to_string())
        };
        assert_eq!(
            block(&std_pool, "203.0.113.228").as_deref(),
            Some("2001:db8:1:228::/64")
        );
        assert_eq!(
            block(&std_pool, "203.0.113.226").as_deref(),
            Some("2001:db8:1:226::/64")
        );
        assert_eq!(
            block(&std_pool, "203.0.113.239").as_deref(),
            Some("2001:db8:1:239::/64")
        );
        assert_eq!(
            block(&std_pool, "203.0.113.224").as_deref(),
            Some("2001:db8:1:224::/64")
        );
        assert_eq!(
            block(&ham, "198.51.100.228").as_deref(),
            Some("2001:db8:1:4228::/64")
        );
        assert_eq!(block(&std_pool, "203.0.113.240"), None, "outside the pool");
        // Octet 241 would be the standard pool's on-link cidr6: no block.
        let mut wide = std_pool.clone();
        wide.cidr = "203.0.113.0/24".parse().unwrap();
        assert_eq!(block(&wide, "203.0.113.241"), None);
        assert_eq!(block(&wide, "203.0.113.244"), None, "another pool's cidr6");
        assert_eq!(
            block(&wide, "203.0.113.255").as_deref(),
            Some("2001:db8:1:255::/64")
        );
        assert_eq!(
            block(&wide, "203.0.113.0").as_deref(),
            Some("2001:db8:1::/64")
        );
        let mut no_routed = std_pool.clone();
        no_routed.routed6 = None;
        assert!(block(&no_routed, "203.0.113.228").is_none());
        let mut no_cidr6 = std_pool.clone();
        no_cidr6.cidr6 = None;
        assert!(block(&no_cidr6, "203.0.113.228").is_none());
    }

    #[test]
    fn routed6_is_validated() {
        let mut p = pool("standard", "203.0.113.224/28");
        p.cidr6 = Some("2001:db8:1:241::/64".parse().unwrap());
        for (r, ok) in [
            ("2001:db8:1::/52", true),
            ("2001:db8:1::/48", true),
            ("2001:db8:1:4000::/52", true),
            ("2001:db8:1::/53", false),
            ("2001:db8:1::/56", false),
            ("2001:db8::/47", false),
            ("2001:db8:1:4100::/52", false), // host bits
        ] {
            p.routed6 = Some(r.parse().unwrap());
            assert_eq!(validate_pool(&p, &[], &[]).is_ok(), ok, "{r}");
        }
        // Needs a cidr6.
        let mut bare = pool("bare", "203.0.113.224/28");
        bare.routed6 = Some("2001:db8:1::/52".parse().unwrap());
        assert!(validate_pool(&bare, &[], &[]).is_err());
        // Two pools may not share (or nest) a routed6 base.
        p.routed6 = Some("2001:db8:1::/52".parse().unwrap());
        let mut ham = pool("ham", "198.51.100.224/28");
        ham.cidr6 = Some("2001:db8:1:244::/64".parse().unwrap());
        ham.routed6 = Some("2001:db8:1::/48".parse().unwrap());
        assert!(matches!(
            validate_pool(&p, std::slice::from_ref(&ham), &[]),
            Err(HostingError::Conflict(_))
        ));
        ham.routed6 = Some("2001:db8:1:4000::/52".parse().unwrap());
        assert!(validate_pool(&p, std::slice::from_ref(&ham), &[]).is_ok());
    }

    #[test]
    fn vm_mac_is_normalised_unicast_and_unique() {
        assert_eq!(
            parse_mac("BC-24-11-00-02-28").as_deref(),
            Some("bc:24:11:00:02:28")
        );
        assert!(parse_mac("bc:24:11:00:02").is_none() && parse_mac("zz:24:11:00:02:28").is_none());
        let p = pool("standard", "203.0.113.224/28");
        let mut a = alloc("standard", "203.0.113.228", None);
        let mut other = alloc("standard", "203.0.113.227", None);
        let ctx = |a: &Allocation, others: &[Allocation]| -> Check {
            validate_allocation(
                a,
                &AllocationContext {
                    pool: &p,
                    all_pools: std::slice::from_ref(&p),
                    others,
                    dedicated: &[],
                    bound_ips: &HashSet::new(),
                },
            )
        };
        for (mac, ok) in [
            ("bc:24:11:00:02:28", true),
            ("BC:24:11:00:02:28", false), // not normalised
            ("01:00:5e:00:00:01", false), // multicast
            ("ff:ff:ff:ff:ff:ff", false),
            ("00:00:00:00:00:00", false),
            ("bc:24:11:00:02", false),
        ] {
            a.vm_mac = Some(mac.into());
            assert_eq!(ctx(&a, &[]).is_ok(), ok, "{mac}");
        }
        a.vm_mac = Some("bc:24:11:00:02:28".into());
        other.vm_mac = Some("bc:24:11:00:02:28".into());
        assert!(matches!(
            ctx(&a, std::slice::from_ref(&other)),
            Err(HostingError::Conflict(_))
        ));
        other.vm_mac = Some("bc:24:11:00:02:27".into());
        assert!(ctx(&a, std::slice::from_ref(&other)).is_ok());
    }
}
