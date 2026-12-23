//! Pure-text generation for the hosting apply layer, kept free of I/O so it
//! can be unit-tested without a netfilter stack (same split as
//! `nftables::generator`). Only typed values (addresses, port numbers) are
//! ever interpolated into the ruleset -- names, customers and notes never
//! reach nft, so there is nothing to inject through them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use uuid::Uuid;

use super::model::{
    Allocation, ForwardMode, HostingPool, PortSpec, routed_block6, routed_block6_for, vm_ip6,
};
use crate::config::Protocol;
use crate::nftables::generator::PASS_CT_MARK;

/// Name of the nftables table that holds all hosting rules.
pub const TABLE: &str = "rust_proxy_hosting";

/// IPv4 source networks to refuse for hosted addresses: `global` for every
/// hosted VM, `acl` per block list, which a forwarded port can select. Also
/// carries `passes`: per IP-allow list, the Login lists whose mobile passes
/// it accepts at the firewall (`AclList::mobile_pass_firewall`).
#[derive(Debug, Default, Clone)]
pub struct HostingBlocks {
    pub global: Vec<Ipv4Net>,
    pub acl: HashMap<Uuid, Vec<Ipv4Net>>,
    pub passes: HashMap<Uuid, Vec<Uuid>>,
}

/// Formats IPv4 networks as an nftables set literal, e.g. `{ 10.0.0.0/8, ... }`.
fn net_set(nets: &[Ipv4Net]) -> String {
    let items: Vec<String> = nets.iter().map(Ipv4Net::to_string).collect();
    format!("{{ {} }}", items.join(", "))
}

/// Private/internal IPv4 ranges (RFC 1918 and CGNAT).
const PRIVATE_NETS: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10";

/// Collapses the ports of one protocol into an nftables set of ranges; `None` if there are none.
fn port_set(ports: &[&PortSpec], protocol: Protocol) -> Option<String> {
    let mut ranges: Vec<(u16, u16)> = ports
        .iter()
        .filter(|p| p.protocol == protocol)
        .map(|p| (p.port_start, p.port_end))
        .collect();
    if ranges.is_empty() {
        return None;
    }
    ranges.sort_unstable();
    let items: Vec<String> = ranges
        .into_iter()
        .map(|(s, e)| {
            if s == e {
                s.to_string()
            } else {
                format!("{s}-{e}")
            }
        })
        .collect();
    Some(format!("{{ {} }}", items.join(", ")))
}

/// Formats IPv4 addresses as an nftables set literal.
fn ip_set(ips: &[Ipv4Addr]) -> String {
    let items: Vec<String> = ips.iter().map(Ipv4Addr::to_string).collect();
    format!("{{ {} }}", items.join(", "))
}

/// Builds the whole `ip rust_proxy_hosting` table. `allocations` may hold
/// inactive entries; only active ones produce rules. The leading
/// `add`/`delete`/`table` sequence replaces the table atomically, whether or
/// not it already exists.
///
/// - `prerouting`: 1:1 DNAT of the public address (all protocols, or just the
///   listed ports) to the VM.
/// - `postrouting`: SNAT of the VM's egress to its public address, so the
///   address a customer is reached on is also the one they appear from.
///   Traffic to private ranges is left alone.
/// - `input`: anything still addressed to a hosted public address after DNAT
///   was not forwarded, so it would land on this host's own wildcard
///   listeners and rules (80/443, SSH carve-outs, the admin port). Dropped,
///   except ICMP.
/// - `forward`: a hosted VM may not open new connections to private or CGNAT ranges,
///   which keeps customer VMs off the internal networks.
#[cfg(test)]
pub fn generate_ruleset(allocations: &[Allocation]) -> String {
    generate_ruleset_with_served(allocations, &[])
}

/// As [`generate_ruleset`], plus `proxy_served`: `(public ip, tcp port)` pairs
/// that a rust-proxy host is deliberately bound to on a hosted address. Those
/// ports are accepted at `input` ahead of the blanket drop, so the proxy can
/// answer on an address whose other ports still belong to the VM.
#[cfg(test)]
pub fn generate_ruleset_with_served(
    allocations: &[Allocation],
    proxy_served: &[(Ipv4Addr, u16)],
) -> String {
    generate_ruleset_full(
        allocations,
        proxy_served,
        &HashMap::new(),
        &HostingBlocks::default(),
    )
}

/// As [`generate_ruleset_with_served`], plus `acl_sources`: the IPv4 source
/// networks of each `IpAllow` ACL, keyed by ACL id. A forwarded port whose
/// `acl_ids` is non-empty is DNAT'd only for sources in the union of those
/// ACLs; an unknown ACL or one with no IPv4 entries contributes nothing, so a
/// port restricted to an empty list forwards to no one. Everything not
/// forwarded falls through to the `input` drop below, which is also what keeps
/// this host's own sshd from answering on a hosted address.
pub fn generate_ruleset_full(
    allocations: &[Allocation],
    proxy_served: &[(Ipv4Addr, u16)],
    acl_sources: &HashMap<Uuid, Vec<Ipv4Net>>,
    blocks: &HostingBlocks,
) -> String {
    let mut active: Vec<&Allocation> = allocations.iter().filter(|a| a.is_active()).collect();
    active.sort_by_key(|a| a.public_ip);

    let mut out = String::new();
    let _ = writeln!(out, "add table ip {TABLE}");
    let _ = writeln!(out, "delete table ip {TABLE}");
    let _ = writeln!(out, "table ip {TABLE} {{");
    let mut pass_logins: Vec<Uuid> = blocks.passes.values().flatten().copied().collect();
    pass_logins.sort();
    pass_logins.dedup();
    for login in &pass_logins {
        let _ = writeln!(
            out,
            "    set {} {{ type ipv4_addr; flags timeout; }}",
            crate::nftables::generator::pass_set_name(*login, false)
        );
    }

    // Forward-chain lines that keep each pass-admitted connection alive only
    // while the rule that admitted it still would (see `PASS_CT_MARK`).
    let mut revalidate: Vec<String> = Vec::new();

    let _ = writeln!(out, "    chain prerouting {{");
    let _ = writeln!(
        out,
        "        type nat hook prerouting priority dstnat; policy accept;"
    );
    for a in &active {
        let (Some(vm), public) = (a.vm_ip, a.public_ip) else {
            continue;
        };
        match a.forward {
            ForwardMode::All => {
                let _ = writeln!(out, "        ip daddr {public} dnat to {vm}");
            }
            ForwardMode::Ports => {
                let mut groups: BTreeMap<Vec<Uuid>, Vec<&PortSpec>> = BTreeMap::new();
                for p in &a.ports {
                    let mut key = p.acl_ids.clone();
                    key.sort();
                    key.dedup();
                    groups.entry(key).or_default().push(p);
                }
                for (acls, specs) in &groups {
                    // Each source clause gets its own DNAT rule: the lists'
                    // own networks, then each accepted Login list's live
                    // mobile passes.
                    // (match, pass set name if the match is a pass set)
                    let sources: Vec<(String, Option<String>)> = if acls.is_empty() {
                        vec![(String::new(), None)]
                    } else {
                        let mut nets: Vec<Ipv4Net> = acls
                            .iter()
                            .flat_map(|id| acl_sources.get(id).into_iter().flatten().copied())
                            .collect();
                        nets.sort();
                        nets.dedup();
                        let mut logins: Vec<Uuid> = acls
                            .iter()
                            .flat_map(|id| blocks.passes.get(id).into_iter().flatten().copied())
                            .collect();
                        logins.sort();
                        logins.dedup();
                        let mut sources = Vec::new();
                        if !nets.is_empty() {
                            let items: Vec<String> = nets.iter().map(Ipv4Net::to_string).collect();
                            sources.push((format!("ip saddr {{ {} }} ", items.join(", ")), None));
                        }
                        for login in logins {
                            let set = crate::nftables::generator::pass_set_name(login, false);
                            sources.push((format!("ip saddr @{set} "), Some(set)));
                        }
                        if sources.is_empty() {
                            continue;
                        }
                        sources
                    };
                    let mut blocked: Vec<Ipv4Net> = acls
                        .iter()
                        .flat_map(|id| blocks.acl.get(id).into_iter().flatten().copied())
                        .collect();
                    blocked.sort();
                    blocked.dedup();
                    for (proto, name) in [(Protocol::Tcp, "tcp"), (Protocol::Udp, "udp")] {
                        if let Some(set) = port_set(specs, proto)
                            && !blocked.is_empty()
                        {
                            let _ = writeln!(
                                out,
                                "        ip daddr {public} ip saddr {} {name} dport {set} drop",
                                net_set(&blocked)
                            );
                        }
                        let mut targets: BTreeMap<Option<u16>, Vec<&PortSpec>> = BTreeMap::new();
                        for p in specs.iter().filter(|p| p.protocol == proto) {
                            targets.entry(p.vm_port).or_default().push(p);
                        }
                        for (vm_port, group) in &targets {
                            let Some(set) = port_set(group, proto) else {
                                continue;
                            };
                            let to = match vm_port {
                                Some(vp) => format!("{vm}:{vp}"),
                                None => vm.to_string(),
                            };
                            for (source, pass_set) in &sources {
                                // The mark goes after every match, so only a
                                // connection this rule really admits gets it.
                                let mark = if pass_set.is_some() {
                                    format!("ct mark set {PASS_CT_MARK} ")
                                } else {
                                    String::new()
                                };
                                let _ = writeln!(
                                    out,
                                    "        ip daddr {public} {source}{name} dport {set} {mark}dnat to {to}"
                                );
                                if let Some(pass_set) = pass_set {
                                    // After DNAT the packet is addressed to the
                                    // VM, on the translated port if there is one.
                                    let vm_ports = match vm_port {
                                        Some(vp) => vp.to_string(),
                                        None => set.clone(),
                                    };
                                    revalidate.push(format!(
                                        "ct direction original ct mark {PASS_CT_MARK} ip daddr {vm} ip saddr @{pass_set} {name} dport {vm_ports} accept"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "    chain postrouting {{");
    let _ = writeln!(
        out,
        "        type nat hook postrouting priority srcnat; policy accept;"
    );
    for a in &active {
        if let Some(vm) = a.vm_ip {
            let _ = writeln!(
                out,
                "        ip saddr {vm} ip daddr != {{ {PRIVATE_NETS} }} snat to {}",
                a.public_ip
            );
        }
    }
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "    chain input {{");
    let _ = writeln!(
        out,
        "        type filter hook input priority -10; policy accept;"
    );
    if !active.is_empty() {
        let publics: Vec<Ipv4Addr> = active.iter().map(|a| a.public_ip).collect();
        let mut served: Vec<&(Ipv4Addr, u16)> = proxy_served
            .iter()
            .filter(|(ip, _)| publics.contains(ip))
            .collect();
        served.sort();
        served.dedup();
        for (ip, port) in served {
            let _ = writeln!(out, "        ip daddr {ip} tcp dport {port} accept");
        }
        let _ = writeln!(
            out,
            "        ip daddr {} meta l4proto != icmp drop",
            ip_set(&publics)
        );
    }
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority -10; policy accept;"
    );
    if !active.is_empty() {
        let vms: Vec<Ipv4Addr> = active.iter().filter_map(|a| a.vm_ip).collect();
        // A VM with an operator-set `vm_mac` may send from its private
        // address only in frames from that MAC (frames from non-Ethernet
        // interfaces never match `ether saddr`, so are left alone).
        for a in &active {
            if let (Some(vm), Some(mac)) = (a.vm_ip, a.vm_mac.as_deref().filter(|m| is_safe_mac(m)))
            {
                let _ = writeln!(out, "        ip saddr {vm} ether saddr != {mac} drop");
            }
        }
        if !blocks.global.is_empty() && !vms.is_empty() {
            let _ = writeln!(
                out,
                "        ip saddr {} ip daddr {} drop",
                net_set(&blocks.global),
                ip_set(&vms)
            );
        }
        let _ = writeln!(
            out,
            "        ip saddr {} ip daddr {{ {PRIVATE_NETS} }} ct state new drop",
            ip_set(&vms)
        );
        for line in &revalidate {
            let _ = writeln!(out, "        {line}");
        }
        let _ = writeln!(
            out,
            "        ct direction original ct mark {PASS_CT_MARK} drop"
        );
    }
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "}}");
    out
}

pub const TABLE6: &str = "rust_proxy_hosting6";

/// IPv6 inputs for [`generate_ruleset_v6`]: per `IpAllow` ACL its IPv6
/// source networks, the global and per-ACL IPv6 block lists, and the
/// operator's internal ranges (`network.hosting_v6_internal_nets`).
#[derive(Debug, Default, Clone)]
pub struct HostingV6 {
    pub acl_sources: HashMap<Uuid, Vec<Ipv6Net>>,
    pub global_blocks: Vec<Ipv6Net>,
    pub acl_blocks: HashMap<Uuid, Vec<Ipv6Net>>,
    pub internal: Vec<Ipv6Net>,
    /// Interfaces the hosted VMs sit on (where the pools' `cidr6` is
    /// on-link). Isolation is matched on these, not only on source
    /// addresses, so a VM cannot dodge it by forging its source. Names are
    /// checked against [`is_safe_ifname`] before they reach nft.
    pub vm_interfaces: Vec<String>,
}

/// MAC addresses are interpolated into nft: only `xx:xx:xx:xx:xx:xx` hex.
pub fn is_safe_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// One active allocation's IPv6 routing: the `/64` routed to it and the
/// on-link address it is routed via.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedBlock {
    pub block: Ipv6Net,
    pub via: Ipv6Addr,
    /// The pool's on-link `cidr6`: the route goes out the interface holding it.
    pub on_link: Ipv6Net,
    /// The operator-set `vm_mac` (checked with [`is_safe_mac`]); `None`
    /// keeps the block closed.
    pub mac: Option<String>,
}

/// The routed `/64` of every active allocation whose pool has a `routed6`
/// (and a `cidr6`), sorted by block. See [`routed_block6`].
pub fn routed_blocks(allocations: &[Allocation], pools: &[HostingPool]) -> Vec<RoutedBlock> {
    let mut out: Vec<RoutedBlock> = allocations
        .iter()
        .filter(|a| a.is_active())
        .filter_map(|a| {
            let pool = pools.iter().find(|p| p.name == a.pool)?;
            Some(RoutedBlock {
                block: routed_block6(pool, pools, a)?,
                via: vm_ip6(pool, a)?,
                on_link: pool.cidr6?,
                mac: a.vm_mac.clone().filter(|m| is_safe_mac(m)),
            })
        })
        .collect();
    out.sort_by_key(|r| r.block);
    out.dedup_by_key(|r| r.block);
    out
}

/// Interface names are interpolated into nft, so only the characters Linux
/// interface names normally use are accepted.
pub fn is_safe_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Formats IPv6 networks as an nftables set literal, aggregated first: nft
/// rejects the whole table if an interval set has overlapping members.
fn net6_set(nets: &[Ipv6Net]) -> String {
    let items: Vec<String> = Ipv6Net::aggregate(&nets.to_vec())
        .iter()
        .map(Ipv6Net::to_string)
        .collect();
    format!("{{ {} }}", items.join(", "))
}

/// Builds the `ip6 rust_proxy_hosting6` table for pools that have a `cidr6`.
/// Hosted VMs get real IPv6 addresses (prefix + last IPv4 octet, see
/// [`vm_ip6`]); there is no NAT, so this table is the whole policy:
///
/// - `prerouting`: DNAT only where a port is remapped (`vm_port`).
/// - `forward`: replies to established traffic pass; inbound to a VM only on
///   its allocated ports (same ACL sources, block lists and remaps as IPv4;
///   everything for `ForwardMode::All`); anything else addressed to a hosting
///   prefix is dropped. A VM may not open connections to the operator's
///   internal ranges, unique-local, link-local or any hosting prefix.
/// - `input`: VMs use the proxy as their router (ICMPv6, neighbour
///   discovery) but may not open connections to the proxy itself.
///
/// Mobile passes are IPv4-only, so a port reachable only through a pass
/// forwards nothing over IPv6 (fail closed).
pub fn generate_ruleset_v6(
    allocations: &[Allocation],
    pools: &[HostingPool],
    v6: &HostingV6,
) -> String {
    // (allocation, VM address, routed /64 if any, its MAC if set)
    let mut active: Vec<(&Allocation, Ipv6Addr, Option<Ipv6Net>, Option<&str>)> = allocations
        .iter()
        .filter(|a| a.is_active())
        .filter_map(|a| {
            let pool = pools.iter().find(|p| p.name == a.pool)?;
            let mac = a.vm_mac.as_deref().filter(|m| is_safe_mac(m));
            Some((a, vm_ip6(pool, a)?, routed_block6(pool, pools, a), mac))
        })
        .collect();
    active.sort_by_key(|(a, ..)| a.public_ip);
    // Hosting prefixes: every on-link cidr6, plus the routed /64 of each
    // active allocation (open or closed). Never a pool's routed6 base
    // itself: that covers address space (other networks, the proxy's own
    // addresses) that is not hosting at all.
    let prefixes: Vec<Ipv6Net> = pools
        .iter()
        .filter_map(|p| p.cidr6)
        .chain(active.iter().filter_map(|(_, _, b, _)| *b))
        .collect();

    let mut out = String::new();
    let _ = writeln!(out, "add table ip6 {TABLE6}");
    let _ = writeln!(out, "delete table ip6 {TABLE6}");
    let _ = writeln!(out, "table ip6 {TABLE6} {{");

    // (vm, "ip6 saddr {..} " or "", protocol name, public port set, remap)
    let mut accepts: Vec<String> = Vec::new();
    let mut dnats: Vec<String> = Vec::new();
    let mut drops: Vec<String> = Vec::new();
    for (a, vm, block, mac) in &active {
        // Inbound policy covers the VM's address and, once it is open (a
        // `vm_mac` is set), its routed /64 alike.
        let dst = match (block, mac) {
            (Some(b), Some(_)) => format!("{{ {vm}, {b} }}"),
            _ => vm.to_string(),
        };
        match a.forward {
            ForwardMode::All => accepts.push(format!("ip6 daddr {dst} accept")),
            ForwardMode::Ports => {
                let mut groups: BTreeMap<Vec<Uuid>, Vec<&PortSpec>> = BTreeMap::new();
                for p in &a.ports {
                    let mut key = p.acl_ids.clone();
                    key.sort();
                    key.dedup();
                    groups.entry(key).or_default().push(p);
                }
                for (acls, specs) in &groups {
                    let source = if acls.is_empty() {
                        String::new()
                    } else {
                        let mut nets: Vec<Ipv6Net> = acls
                            .iter()
                            .flat_map(|id| v6.acl_sources.get(id).into_iter().flatten().copied())
                            .collect();
                        nets.sort();
                        nets.dedup();
                        if nets.is_empty() {
                            continue; // restricted to lists with no IPv6 entries: closed
                        }
                        format!("ip6 saddr {} ", net6_set(&nets))
                    };
                    let mut blocked: Vec<Ipv6Net> = acls
                        .iter()
                        .flat_map(|id| v6.acl_blocks.get(id).into_iter().flatten().copied())
                        .collect();
                    blocked.sort();
                    blocked.dedup();
                    for (proto, name) in [(Protocol::Tcp, "tcp"), (Protocol::Udp, "udp")] {
                        if let Some(set) = port_set(specs, proto)
                            && !blocked.is_empty()
                        {
                            drops.push(format!(
                                "ip6 daddr {dst} ip6 saddr {} {name} dport {set} drop",
                                net6_set(&blocked)
                            ));
                        }
                        let mut targets: BTreeMap<Option<u16>, Vec<&PortSpec>> = BTreeMap::new();
                        for p in specs.iter().filter(|p| p.protocol == proto) {
                            targets.entry(p.vm_port).or_default().push(p);
                        }
                        for (vm_port, group) in &targets {
                            let Some(set) = port_set(group, proto) else {
                                continue;
                            };
                            match vm_port {
                                None => accepts.push(format!(
                                    "ip6 daddr {dst} {source}{name} dport {set} accept"
                                )),
                                // A remap targets the VM's own address, so it
                                // applies to that address only, not the block.
                                Some(vp) => {
                                    dnats.push(format!(
                                        "ip6 daddr {vm} {source}{name} dport {set} dnat to [{vm}]:{vp}"
                                    ));
                                    accepts.push(format!(
                                        "ip6 daddr {vm} {source}{name} dport {vp} ct status dnat accept"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = writeln!(out, "    chain prerouting {{");
    let _ = writeln!(
        out,
        "        type nat hook prerouting priority dstnat; policy accept;"
    );
    for line in &dnats {
        let _ = writeln!(out, "        {line}");
    }
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "    chain input {{");
    let _ = writeln!(
        out,
        "        type filter hook input priority -10; policy accept;"
    );
    let ifaces: Vec<&String> = v6
        .vm_interfaces
        .iter()
        .filter(|i| is_safe_ifname(i))
        .collect();
    let if_set = format!(
        "{{ {} }}",
        ifaces
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !prefixes.is_empty() {
        let pre = net6_set(&prefixes);
        // Keyed on the source prefix and, where known, the VM interfaces:
        // a VM may use the proxy as its router (ICMPv6) but not open
        // connections to it, whatever source address it claims.
        let _ = writeln!(
            out,
            "        ip6 saddr {pre} meta l4proto != ipv6-icmp ct state new drop"
        );
        if !ifaces.is_empty() {
            let _ = writeln!(
                out,
                "        iifname {if_set} ip6 saddr != {pre} ip6 saddr != fe80::/10 drop"
            );
            let _ = writeln!(
                out,
                "        iifname {if_set} meta l4proto != ipv6-icmp ct state new drop"
            );
        }
    }
    let _ = writeln!(out, "    }}");

    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority -10; policy accept;"
    );
    if !prefixes.is_empty() {
        let pre = net6_set(&prefixes);
        // Block lists first (as in the IPv4 table): they also cut existing flows.
        if !v6.global_blocks.is_empty() {
            let _ = writeln!(
                out,
                "        ip6 saddr {} ip6 daddr {pre} drop",
                net6_set(&v6.global_blocks)
            );
        }
        for line in &drops {
            let _ = writeln!(out, "        {line}");
        }
        // The VMs share one network, so a VM's own addresses are bound to
        // its operator-set `vm_mac`: its on-link address and its routed /64
        // are valid sources only in frames from that MAC. A routed /64
        // without a `vm_mac` is closed (no valid source at all).
        let on_vm_if = if ifaces.is_empty() {
            String::new()
        } else {
            format!("iifname {if_set} ")
        };
        for (_, vm, block, mac) in &active {
            match (mac, block) {
                (Some(mac), Some(block)) => {
                    let _ = writeln!(
                        out,
                        "        {on_vm_if}ip6 saddr {{ {vm}, {block} }} ether saddr != {mac} drop"
                    );
                }
                (Some(mac), None) => {
                    let _ = writeln!(
                        out,
                        "        {on_vm_if}ip6 saddr {vm} ether saddr != {mac} drop"
                    );
                }
                (None, Some(block)) => {
                    let _ = writeln!(out, "        {on_vm_if}ip6 saddr {block} drop");
                }
                (None, None) => {}
            }
        }
        // Anti-spoofing: from the VM networks only the pools' own addresses.
        if !ifaces.is_empty() {
            let _ = writeln!(out, "        iifname {if_set} ip6 saddr != {pre} drop");
        }
        let _ = writeln!(
            out,
            "        ip6 daddr {pre} ct state established,related accept"
        );
        let _ = writeln!(
            out,
            "        ip6 saddr {pre} ct state established,related accept"
        );
        let _ = writeln!(
            out,
            "        ip6 daddr {pre} icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request }} accept"
        );
        for line in &accepts {
            let _ = writeln!(out, "        {line}");
        }
        let _ = writeln!(out, "        ip6 daddr {pre} drop");
        let mut inside: Vec<Ipv6Net> = v6.internal.clone();
        inside.extend(prefixes.iter().copied());
        inside.push("fc00::/7".parse().expect("static net"));
        inside.push("fe80::/10".parse().expect("static net"));
        let _ = writeln!(
            out,
            "        ip6 saddr {pre} ip6 daddr {} ct state new drop",
            net6_set(&inside)
        );
        // Only an active allocation's VM may start outbound connections; a
        // disabled or unassigned one loses egress, as its IPv4 NAT does.
        let mut vms: Vec<String> = active.iter().map(|(_, vm, ..)| vm.to_string()).collect();
        vms.extend(
            active
                .iter()
                .filter_map(|(_, _, b, mac)| mac.and(b.as_ref()).map(Ipv6Net::to_string)),
        );
        if !vms.is_empty() {
            let _ = writeln!(out, "        ip6 saddr {{ {} }} accept", vms.join(", "));
        }
        let _ = writeln!(out, "        ip6 saddr {pre} drop");
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

/// Routing protocol number set on every route this program adds for a
/// routed `/64` (`ip -6 route ... proto 77`). Stale routes are found by
/// listing this protocol only, so routes anyone else made are never touched.
pub const ROUTE6_PROTO: &str = "77";

/// One route in `ip -6 route show proto 77` output: a blackhole, or a
/// gateway route with its device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route6 {
    pub dst: Ipv6Net,
    pub blackhole: bool,
    pub via: Option<Ipv6Addr>,
    pub dev: Option<String>,
}

impl Route6 {
    /// A route to `dst` via the VM's on-link address.
    pub fn via(dst: Ipv6Net, via: Ipv6Addr, dev: &str) -> Self {
        Route6 {
            dst,
            blackhole: false,
            via: Some(via),
            dev: Some(dev.to_string()),
        }
    }

    /// A blackhole for `dst` (an unallocated or unroutable block).
    pub fn blackhole(dst: Ipv6Net) -> Self {
        Route6 {
            dst,
            blackhole: true,
            via: None,
            dev: None,
        }
    }

    /// True if the kernel route `current` already is this route. A
    /// blackhole is listed with `dev lo`, so only its type counts.
    fn satisfied_by(&self, current: &Route6) -> bool {
        self.dst == current.dst
            && self.blackhole == current.blackhole
            && (self.blackhole || (self.via == current.via && self.dev == current.dev))
    }
}

/// Parses `ip -6 route show proto 77`. Lines that do not start with an IPv6
/// network (or a bare address, read as a /128), optionally after
/// `blackhole`, are skipped.
pub fn parse_routes6(output: &str) -> Vec<Route6> {
    output
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace().peekable();
            let blackhole = f.next_if_eq(&"blackhole").is_some();
            let first = f.next()?;
            let dst: Ipv6Net = first
                .parse()
                .ok()
                .or_else(|| first.parse::<Ipv6Addr>().ok().map(Ipv6Net::from))?;
            let (mut via, mut dev) = (None, None);
            while let Some(word) = f.next() {
                match word {
                    "via" => via = f.next().and_then(|v| v.parse().ok()),
                    "dev" => dev = f.next().map(str::to_string),
                    _ => {}
                }
            }
            Some(Route6 {
                dst,
                blackhole,
                via,
                dev,
            })
        })
        .collect()
}

/// Every routed /64 the kernel should have: for each pool with a `routed6`
/// (and `cidr6`), every address of its IPv4 cidr whose block exists (see
/// [`routed_block6_for`]) gets a route -- via the VM's on-link address for
/// an active allocation, out `dev_for(pool cidr6)`, otherwise a blackhole,
/// so traffic for an unallocated block never follows the default route back
/// out. Sorted by destination.
pub fn desired_routes6(
    allocations: &[Allocation],
    pools: &[HostingPool],
    dev_for: impl Fn(Ipv6Net) -> Option<String>,
) -> Vec<Route6> {
    let mut out = Vec::new();
    for pool in pools.iter().filter(|p| p.routed6.is_some()) {
        let Some(cidr6) = pool.cidr6 else { continue };
        let dev = dev_for(cidr6).filter(|d| is_safe_ifname(d));
        let (first, last) = (
            u32::from(pool.cidr.network()),
            u32::from(pool.cidr.broadcast()),
        );
        for n in first..=last {
            let ip = Ipv4Addr::from(n);
            let Some(block) = routed_block6_for(pool, pools, ip) else {
                continue;
            };
            let live = allocations
                .iter()
                .find(|a| a.pool == pool.name && a.public_ip == ip && a.is_active())
                .and_then(|a| vm_ip6(pool, a));
            out.push(match (live, &dev) {
                (Some(via), Some(dev)) => Route6::via(block, via, dev),
                _ => Route6::blackhole(block),
            });
        }
    }
    out.sort_by_key(|r| r.dst);
    out.dedup_by_key(|r| r.dst);
    out
}

/// What to change in the kernel's routed-`/64` routes: `replace` holds the
/// desired routes that are missing or differ, `remove` our (`proto 77`)
/// routes, of either kind, whose destination is no longer wanted.
pub fn plan_routes6(desired: &[Route6], current: &[Route6]) -> (Vec<Route6>, Vec<Route6>) {
    let replace = desired
        .iter()
        .filter(|d| !current.iter().any(|c| d.satisfied_by(c)))
        .cloned()
        .collect();
    let mut remove: Vec<Route6> = current
        .iter()
        .filter(|c| !desired.iter().any(|d| d.dst == c.dst))
        .cloned()
        .collect();
    remove.sort_by_key(|r| r.dst);
    remove.dedup_by_key(|r| r.dst);
    (replace, remove)
}

/// One change to the kernel's routed-`/64` routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOp {
    Replace(Route6),
    Delete(Route6),
}

impl RouteOp {
    /// The `ip` arguments for this change.
    pub fn args(&self) -> Vec<String> {
        match self {
            RouteOp::Replace(r) => route6_replace_args(r),
            RouteOp::Delete(r) => route6_del_args(r),
        }
    }
}

/// Route changes split by when they may run relative to loading the v6
/// ruleset (whose forward chain has policy accept):
/// - `close`: deletes, routes becoming blackholes, and (as a blackhole
///   first) a via route whose next hop changes. Run BEFORE the ruleset, so
///   a block never routes to a VM while the rules no longer cover it.
/// - `open`: via routes for blocks that were blackholed or absent (and the
///   new next hop of a changed one). Run AFTER the ruleset, so the rules
///   covering them are in place first.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    pub close: Vec<RouteOp>,
    pub open: Vec<RouteOp>,
}

/// [`plan_routes6`], phased (see [`RoutePlan`]).
pub fn plan_routes6_phased(desired: &[Route6], current: &[Route6]) -> RoutePlan {
    let (replace, remove) = plan_routes6(desired, current);
    let mut plan = RoutePlan {
        close: remove.into_iter().map(RouteOp::Delete).collect(),
        open: Vec::new(),
    };
    for r in replace {
        if r.blackhole {
            plan.close.push(RouteOp::Replace(r));
        } else {
            if current.iter().any(|c| c.dst == r.dst && !c.blackhole) {
                plan.close.push(RouteOp::Replace(Route6::blackhole(r.dst)));
            }
            plan.open.push(RouteOp::Replace(r));
        }
    }
    plan
}

/// The `ip` arguments that install one routed `/64` (or its blackhole).
pub fn route6_replace_args(r: &Route6) -> Vec<String> {
    let mut args = vec!["-6".to_string(), "route".into(), "replace".into()];
    if r.blackhole {
        args.push("blackhole".into());
    }
    args.push(r.dst.to_string());
    if !r.blackhole {
        if let Some(via) = r.via {
            args.extend(["via".into(), via.to_string()]);
        }
        if let Some(dev) = &r.dev {
            args.extend(["dev".into(), dev.clone()]);
        }
    }
    args.extend(["proto".into(), ROUTE6_PROTO.into()]);
    args
}

/// The `ip` arguments that remove one of our routed `/64`s.
pub fn route6_del_args(r: &Route6) -> Vec<String> {
    let mut args = vec!["-6".to_string(), "route".into(), "del".into()];
    if r.blackhole {
        args.push("blackhole".into());
    }
    args.extend([r.dst.to_string(), "proto".into(), ROUTE6_PROTO.into()]);
    args
}

/// A permanent neighbour entry pinning a VM's on-link address to its
/// `vm_mac`, so traffic routed to its block cannot be redirected by another
/// VM answering neighbour discovery for that address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neigh6 {
    pub ip: Ipv6Addr,
    pub dev: String,
    pub mac: String,
}

/// The neighbour entries to pin: one per open routed block (active, with a
/// `vm_mac`), on the device its route uses.
pub fn desired_neighbours6(blocks: &[RoutedBlock], routes: &[Route6]) -> Vec<Neigh6> {
    let mut out: Vec<Neigh6> = blocks
        .iter()
        .filter_map(|b| {
            let mac = b.mac.clone()?;
            let route = routes.iter().find(|r| r.dst == b.block && !r.blackhole)?;
            Some(Neigh6 {
                ip: b.via,
                dev: route.dev.clone()?,
                mac,
            })
        })
        .collect();
    out.sort_by(|a, b| (a.ip, &a.dev).cmp(&(b.ip, &b.dev)));
    out.dedup();
    out
}

/// What to change in the permanent neighbour entries. `current` is from
/// `ip -6 neigh show nud permanent`; only entries whose address is inside
/// one of `managed` (the pools' cidr6) are ever removed, so anything the
/// operator pinned elsewhere is left alone.
pub fn plan_neighbours6(
    desired: &[Neigh6],
    current: &HashMap<(std::net::IpAddr, String), String>,
    managed: &[Ipv6Net],
) -> (Vec<Neigh6>, Vec<(Ipv6Addr, String)>) {
    let replace = desired
        .iter()
        .filter(|d| current.get(&(std::net::IpAddr::V6(d.ip), d.dev.clone())) != Some(&d.mac))
        .cloned()
        .collect();
    let mut remove: Vec<(Ipv6Addr, String)> = current
        .keys()
        .filter_map(|(ip, dev)| match ip {
            std::net::IpAddr::V6(v6) => Some((*v6, dev.clone())),
            std::net::IpAddr::V4(_) => None,
        })
        .filter(|(ip, dev)| {
            managed.iter().any(|m| m.contains(ip))
                && !desired.iter().any(|d| d.ip == *ip && &d.dev == dev)
        })
        .collect();
    remove.sort();
    (replace, remove)
}

/// Splits the desired pins into those the neighbour table already holds
/// (`confirmed`) and those to `neigh replace`. With an unreadable table
/// (`current` is `None`) nothing is confirmed yet: every pin is attempted
/// and only the successful ones count (see [`gate_routes6`]).
pub fn pins_to_apply(
    desired: &[Neigh6],
    current: Option<&HashMap<(std::net::IpAddr, String), String>>,
) -> (Vec<Neigh6>, Vec<Neigh6>) {
    desired.iter().cloned().partition(|d| {
        current.is_some_and(|c| c.get(&(std::net::IpAddr::V6(d.ip), d.dev.clone())) == Some(&d.mac))
    })
}

/// Fails closed per block: a via route whose VM needs a pin (its block is
/// open, see [`desired_neighbours6`]) that is not `confirmed` this sync
/// becomes a blackhole, so traffic for the block can never follow an
/// unpinned, possibly hijacked neighbour entry. Fed to
/// [`plan_routes6_phased`], an already-installed via route turns into a
/// blackhole in the close phase and a new one is simply not opened.
pub fn gate_routes6(desired: &[Route6], pins: &[Neigh6], confirmed: &[Neigh6]) -> Vec<Route6> {
    desired
        .iter()
        .map(|r| {
            let needs_unconfirmed_pin = !r.blackhole
                && pins.iter().any(|p| {
                    Some(p.ip) == r.via && Some(&p.dev) == r.dev.as_ref() && !confirmed.contains(p)
                });
            if needs_unconfirmed_pin {
                Route6::blackhole(r.dst)
            } else {
                r.clone()
            }
        })
        .collect()
}

/// The `ip` arguments that pin one neighbour entry.
pub fn neigh6_replace_args(n: &Neigh6) -> Vec<String> {
    [
        "-6",
        "neigh",
        "replace",
        &n.ip.to_string(),
        "lladdr",
        &n.mac,
        "nud",
        "permanent",
        "dev",
        &n.dev,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// The `ip` arguments that remove one pinned neighbour entry.
pub fn neigh6_del_args(ip: &Ipv6Addr, dev: &str) -> Vec<String> {
    ["-6", "neigh", "del", &ip.to_string(), "dev", dev]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Link-layer addresses from `ip neigh show` (either family), keyed by
/// address and device. Entries without `lladdr` (FAILED, INCOMPLETE) and
/// malformed MACs are skipped.
pub fn parse_neighbours(output: &str) -> HashMap<(std::net::IpAddr, String), String> {
    let mut out = HashMap::new();
    for line in output.lines() {
        let mut f = line.split_whitespace();
        let Some(ip) = f.next().and_then(|s| s.parse::<std::net::IpAddr>().ok()) else {
            continue;
        };
        let (mut dev, mut mac) = (None, None);
        while let Some(word) = f.next() {
            match word {
                "dev" => dev = f.next(),
                "lladdr" => mac = f.next(),
                _ => {}
            }
        }
        if let (Some(dev), Some(mac)) = (dev, mac)
            && is_safe_mac(mac)
        {
            out.insert((ip, dev.to_string()), mac.to_ascii_lowercase());
        }
    }
    out
}

/// Interfaces (from `ip -6 -o addr show`) holding an address inside one of
/// `prefixes`, deduplicated and sorted. Unsafe names are skipped.
pub fn interfaces_holding(output: &str, prefixes: &[Ipv6Net]) -> Vec<String> {
    let mut out: Vec<String> = output
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let _idx = f.next()?;
            let ifname = f.next()?.split('@').next()?.to_string();
            let family = f.next()?;
            let addr = f.next()?;
            if family != "inet6" {
                return None;
            }
            let ip: Ipv6Addr = addr.split('/').next()?.parse().ok()?;
            (prefixes.iter().any(|p| p.contains(&ip)) && is_safe_ifname(&ifname)).then_some(ifname)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Which `/32`s to add to / remove from `lo`. Only addresses inside one of
/// the hosting pools are ever considered for removal, so the proxy's own
/// addresses (dedicated IPs, the egress address) are never touched.
pub fn plan_addresses(
    desired: &BTreeSet<Ipv4Addr>,
    current_lo: &BTreeSet<Ipv4Addr>,
    pools: &[Ipv4Net],
) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
    let add = desired.difference(current_lo).copied().collect();
    let remove = current_lo
        .iter()
        .filter(|ip| !desired.contains(ip) && pools.iter().any(|p| p.contains(*ip)))
        .copied()
        .collect();
    (add, remove)
}

/// Extracts the `/32` IPv4 addresses from `ip -4 -o addr show dev lo`.
pub fn parse_lo_addresses(output: &str) -> BTreeSet<Ipv4Addr> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            while let Some(f) = fields.next() {
                if f == "inet" {
                    let cidr = fields.next()?;
                    let (ip, len) = cidr.split_once('/')?;
                    return (len == "32").then(|| ip.parse().ok()).flatten();
                }
            }
            None
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn alloc(
        public_ip: &str,
        vm_ip: Option<&str>,
        forward: ForwardMode,
        ports: Vec<PortSpec>,
    ) -> Allocation {
        Allocation {
            id: Uuid::new_v4(),
            pool: "standard".into(),
            public_ip: public_ip.parse().unwrap(),
            name: "evil\"; flush ruleset; #".into(),
            customer: "x".into(),
            notes: String::new(),
            vm_ip: vm_ip.map(|s| s.parse().unwrap()),
            vm_id: None,
            vm_mac: None,
            forward,
            ports,
            enabled: true,
            created_at: Utc::now(),
        }
    }

    fn spec(protocol: Protocol, s: u16, e: u16) -> PortSpec {
        PortSpec {
            protocol,
            port_start: s,
            port_end: e,
            vm_port: None,
            acl_ids: vec![],
        }
    }

    #[test]
    fn empty_input_yields_an_empty_but_valid_table() {
        let out = generate_ruleset(&[]);
        assert!(
            out.starts_with(
                "add table ip rust_proxy_hosting\ndelete table ip rust_proxy_hosting\n"
            )
        );
        assert!(!out.contains("dnat"));
        assert!(
            !out.contains("drop"),
            "no set means no rule referencing it: {out}"
        );
        assert_eq!(out.matches('{').count(), out.matches('}').count());
    }

    #[test]
    fn full_forward_is_one_to_one_dnat_with_matching_snat() {
        let out = generate_ruleset(&[alloc(
            "203.0.113.226",
            Some("172.16.63.10"),
            ForwardMode::All,
            vec![],
        )]);
        assert!(out.contains("ip daddr 203.0.113.226 dnat to 172.16.63.10\n"));
        assert!(out.contains(
            "ip saddr 172.16.63.10 ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } snat to 203.0.113.226\n"
        ));
        assert!(out.contains("ip daddr { 203.0.113.226 } meta l4proto != icmp drop\n"));
        assert!(out.contains(
            "ip saddr { 172.16.63.10 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } ct state new drop\n"
        ));
    }

    #[test]
    fn proxy_served_ports_are_accepted_before_the_blanket_drop() {
        let hosted = alloc(
            "198.51.100.254",
            Some("100.64.244.254"),
            ForwardMode::All,
            vec![],
        );
        let other = alloc(
            "203.0.113.226",
            Some("172.16.63.10"),
            ForwardMode::All,
            vec![],
        );
        let served = [
            ("198.51.100.254".parse().unwrap(), 443),
            ("198.51.100.254".parse().unwrap(), 80),
            ("198.51.100.254".parse().unwrap(), 443),
            ("9.9.9.9".parse().unwrap(), 443),
        ];
        let out = generate_ruleset_with_served(&[hosted, other], &served);
        let accept80 = out
            .find("ip daddr 198.51.100.254 tcp dport 80 accept\n")
            .unwrap();
        let accept443 = out
            .find("ip daddr 198.51.100.254 tcp dport 443 accept\n")
            .unwrap();
        let drop = out.find("meta l4proto != icmp drop").unwrap();
        assert!(accept80 < accept443 && accept443 < drop);
        assert_eq!(
            out.matches("tcp dport 443 accept").count(),
            1,
            "duplicates collapse: {out}"
        );
        assert!(
            !out.contains("9.9.9.9"),
            "only addresses that are actually hosted: {out}"
        );
        assert!(
            !out.contains("ip daddr 203.0.113.226 tcp dport"),
            "unserved hosted IPs stay fully dropped"
        );
    }

    #[test]
    fn vm_port_remaps_with_dnat_to_addr_port() {
        let mut https = spec(Protocol::Tcp, 443, 443);
        https.vm_port = Some(11443);
        let mut web = spec(Protocol::Tcp, 80, 80);
        web.vm_port = Some(8080);
        let out = generate_ruleset(&[alloc(
            "203.0.113.226",
            Some("100.64.241.226"),
            ForwardMode::Ports,
            vec![
                https,
                web,
                spec(Protocol::Tcp, 22, 22),
                spec(Protocol::Udp, 3478, 3478),
            ],
        )]);
        assert!(
            out.contains("ip daddr 203.0.113.226 tcp dport { 22 } dnat to 100.64.241.226\n"),
            "{out}"
        );
        assert!(
            out.contains("ip daddr 203.0.113.226 tcp dport { 443 } dnat to 100.64.241.226:11443\n"),
            "{out}"
        );
        assert!(
            out.contains("ip daddr 203.0.113.226 tcp dport { 80 } dnat to 100.64.241.226:8080\n"),
            "{out}"
        );
        assert!(
            out.contains("ip daddr 203.0.113.226 udp dport { 3478 } dnat to 100.64.241.226\n"),
            "{out}"
        );
    }

    #[test]
    fn port_forward_emits_sorted_per_protocol_sets() {
        let ports = vec![
            spec(Protocol::Tcp, 443, 443),
            spec(Protocol::Tcp, 22, 22),
            spec(Protocol::Udp, 20100, 20200),
            spec(Protocol::Tcp, 8000, 8100),
        ];
        let out = generate_ruleset(&[alloc(
            "203.0.113.226",
            Some("172.16.63.10"),
            ForwardMode::Ports,
            ports,
        )]);
        assert!(out.contains(
            "ip daddr 203.0.113.226 tcp dport { 22, 443, 8000-8100 } dnat to 172.16.63.10\n"
        ));
        assert!(
            out.contains("ip daddr 203.0.113.226 udp dport { 20100-20200 } dnat to 172.16.63.10\n")
        );
    }

    #[test]
    fn only_active_allocations_produce_rules() {
        let reserved = alloc("203.0.113.226", None, ForwardMode::All, vec![]);
        let mut disabled = alloc(
            "203.0.113.227",
            Some("172.16.63.11"),
            ForwardMode::All,
            vec![],
        );
        disabled.enabled = false;
        let active = alloc(
            "203.0.113.228",
            Some("172.16.63.12"),
            ForwardMode::All,
            vec![],
        );
        let out = generate_ruleset(&[reserved, disabled, active]);
        assert!(!out.contains("203.0.113.226"));
        assert!(!out.contains("203.0.113.227"));
        assert!(!out.contains("172.16.63.11"));
        assert!(out.contains("203.0.113.228"));
    }

    #[test]
    fn free_text_never_reaches_the_ruleset() {
        let out = generate_ruleset(&[alloc(
            "203.0.113.226",
            Some("172.16.63.10"),
            ForwardMode::All,
            vec![],
        )]);
        assert!(!out.contains("flush"));
        assert!(!out.contains("evil"));
    }

    #[test]
    fn multiple_allocations_are_sorted_and_grouped_in_one_set() {
        let out = generate_ruleset(&[
            alloc(
                "203.0.113.228",
                Some("172.16.63.12"),
                ForwardMode::All,
                vec![],
            ),
            alloc(
                "203.0.113.226",
                Some("172.16.63.10"),
                ForwardMode::All,
                vec![],
            ),
        ]);
        let first = out.find("ip daddr 203.0.113.226 dnat").unwrap();
        let second = out.find("ip daddr 203.0.113.228 dnat").unwrap();
        assert!(first < second);
        assert!(
            out.contains("ip daddr { 203.0.113.226, 203.0.113.228 } meta l4proto != icmp drop")
        );
    }

    #[test]
    fn global_block_drops_forwarded_traffic_to_hosted_vms() {
        let blocks = HostingBlocks {
            global: vec!["203.0.113.0/24".parse().unwrap()],
            acl: HashMap::new(),
            passes: HashMap::new(),
        };
        let a = alloc(
            "203.0.113.226",
            Some("172.16.63.10"),
            ForwardMode::All,
            vec![],
        );
        let out = generate_ruleset_full(&[a], &[], &HashMap::new(), &blocks);
        assert!(
            out.contains("ip saddr { 203.0.113.0/24 } ip daddr { 172.16.63.10 } drop"),
            "{out}"
        );
    }

    #[test]
    fn address_plan_adds_missing_and_removes_only_stale_pool_addresses() {
        let pools: Vec<Ipv4Net> = vec!["203.0.113.224/28".parse().unwrap()];
        let ip = |s: &str| -> Ipv4Addr { s.parse().unwrap() };
        let desired: BTreeSet<Ipv4Addr> = [ip("203.0.113.226"), ip("203.0.113.227")]
            .into_iter()
            .collect();
        let current: BTreeSet<Ipv4Addr> = [
            ip("127.0.0.1"),
            ip("203.0.113.227"),
            ip("203.0.113.228"),
            ip("203.0.113.250"),
        ]
        .into_iter()
        .collect();
        let (add, remove) = plan_addresses(&desired, &current, &pools);
        assert_eq!(add, vec![ip("203.0.113.226")]);
        assert_eq!(
            remove,
            vec![ip("203.0.113.228")],
            "the dedicated .250 and 127.0.0.1 must survive"
        );
    }

    #[test]
    fn lo_output_parses_only_slash_32_ipv4() {
        let out = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n\
                   1: lo    inet 203.0.113.249/32 scope global lo\\       valid_lft forever preferred_lft forever\n\
                   1: lo    inet 203.0.113.226/32 scope global lo\\       valid_lft forever preferred_lft forever\n";
        let got = parse_lo_addresses(out);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&"203.0.113.226".parse().unwrap()));
        assert!(!got.contains(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn acl_restricted_port_is_dnat_only_for_acl_sources() {
        let acl = Uuid::new_v4();
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let open = spec(Protocol::Tcp, 443, 443);
        let a = alloc(
            "198.51.100.254",
            Some("100.64.244.254"),
            ForwardMode::Ports,
            vec![ssh, open],
        );
        let mut sources = HashMap::new();
        sources.insert(
            acl,
            vec![
                "172.16.0.0/16".parse().unwrap(),
                "10.1.2.3/32".parse().unwrap(),
            ],
        );
        let out = generate_ruleset_full(&[a], &[], &sources, &HostingBlocks::default());
        assert!(out.contains(
            "ip daddr 198.51.100.254 ip saddr { 10.1.2.3/32, 172.16.0.0/16 } tcp dport { 22 } dnat to 100.64.244.254\n"
        ), "{out}");
        assert!(
            out.contains("ip daddr 198.51.100.254 tcp dport { 443 } dnat to 100.64.244.254\n"),
            "{out}"
        );
    }

    #[test]
    fn acl_restricted_port_with_no_resolvable_sources_forwards_nothing() {
        let acl = Uuid::new_v4();
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let a = alloc(
            "198.51.100.254",
            Some("100.64.244.254"),
            ForwardMode::Ports,
            vec![ssh],
        );
        for sources in [HashMap::new(), HashMap::from([(acl, vec![])])] {
            let out = generate_ruleset_full(
                std::slice::from_ref(&a),
                &[],
                &sources,
                &HostingBlocks::default(),
            );
            assert!(!out.contains("dnat"), "fail closed: {out}");
            assert!(
                out.contains("meta l4proto != icmp drop"),
                "own sshd stays shut: {out}"
            );
        }
    }

    #[test]
    fn acl_restricted_port_also_forwards_for_mobile_passes() {
        let (acl, login) = (Uuid::new_v4(), Uuid::new_v4());
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let a = alloc(
            "198.51.100.254",
            Some("100.64.244.254"),
            ForwardMode::Ports,
            vec![ssh],
        );
        let set = crate::nftables::generator::pass_set_name(login, false);
        let blocks = HostingBlocks {
            passes: HashMap::from([(acl, vec![login])]),
            ..Default::default()
        };
        // With the list's own networks and passes: one DNAT rule for each.
        let sources = HashMap::from([(acl, vec!["172.16.0.0/16".parse().unwrap()])]);
        let out = generate_ruleset_full(std::slice::from_ref(&a), &[], &sources, &blocks);
        assert!(
            out.contains(&format!(
                "    set {set} {{ type ipv4_addr; flags timeout; }}\n"
            )),
            "{out}"
        );
        assert!(out.contains("ip daddr 198.51.100.254 ip saddr { 172.16.0.0/16 } tcp dport { 22 } dnat to 100.64.244.254\n"), "{out}");
        assert!(
            out.contains(&format!(
                "ip daddr 198.51.100.254 ip saddr @{set} tcp dport {{ 22 }} ct mark set {} dnat to 100.64.244.254\n",
                crate::nftables::generator::PASS_CT_MARK
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "ct direction original ct mark {0} ip daddr 100.64.244.254 ip saddr @{set} tcp dport {{ 22 }} accept\n        ct direction original ct mark {0} drop\n",
                crate::nftables::generator::PASS_CT_MARK
            )),
            "{out}"
        );
        // A list with no entries of its own still forwards for pass holders, and only them.
        let out = generate_ruleset_full(std::slice::from_ref(&a), &[], &HashMap::new(), &blocks);
        assert_eq!(out.matches("dnat to").count(), 1, "{out}");
        assert!(
            out.contains(&format!(
                "ip saddr @{set} tcp dport {{ 22 }} ct mark set {} dnat",
                crate::nftables::generator::PASS_CT_MARK
            )),
            "{out}"
        );
    }

    fn pool6(cidr6: Option<&str>) -> HostingPool {
        HostingPool {
            name: "standard".into(),
            cidr: "198.51.100.224/28".parse().unwrap(),
            description: String::new(),
            reserved: vec![],
            vm_cidr: None,
            gateway: None,
            cidr6: cidr6.map(|c| c.parse().unwrap()),
            routed6: None,
        }
    }

    #[test]
    fn vm_ip6_uses_the_last_ipv4_octet_as_written() {
        let a = alloc(
            "198.51.100.226",
            Some("100.64.241.226"),
            ForwardMode::All,
            vec![],
        );
        let ip = vm_ip6(&pool6(Some("2001:db8:1:241::/64")), &a).unwrap();
        assert_eq!(ip.to_string(), "2001:db8:1:241::226");
        assert!(vm_ip6(&pool6(None), &a).is_none());
    }

    #[test]
    fn v6_table_is_empty_without_a_cidr6() {
        let a = alloc(
            "198.51.100.226",
            Some("100.64.241.226"),
            ForwardMode::All,
            vec![],
        );
        let out = generate_ruleset_v6(&[a], &[pool6(None)], &HostingV6::default());
        assert!(out.starts_with(
            "add table ip6 rust_proxy_hosting6\ndelete table ip6 rust_proxy_hosting6\n"
        ));
        assert!(!out.contains("ip6 daddr"), "{out}");
        assert!(!out.contains("evil"), "names never reach nft");
    }

    #[test]
    fn v6_ports_mode_allows_only_allocated_ports_and_remaps() {
        let mut https = spec(Protocol::Tcp, 443, 443);
        https.vm_port = Some(11443);
        let a = alloc(
            "198.51.100.226",
            Some("100.64.241.226"),
            ForwardMode::Ports,
            vec![
                spec(Protocol::Tcp, 22, 22),
                https,
                spec(Protocol::Udp, 3478, 3478),
            ],
        );
        let v6 = HostingV6 {
            internal: vec!["2001:db8:1::/48".parse().unwrap()],
            ..Default::default()
        };
        let out = generate_ruleset_v6(&[a], &[pool6(Some("2001:db8:1:241::/64"))], &v6);
        assert!(
            out.contains("ip6 daddr 2001:db8:1:241::226 tcp dport { 22 } accept"),
            "{out}"
        );
        assert!(
            out.contains("ip6 daddr 2001:db8:1:241::226 udp dport { 3478 } accept"),
            "{out}"
        );
        assert!(
            out.contains("tcp dport { 443 } dnat to [2001:db8:1:241::226]:11443"),
            "{out}"
        );
        assert!(
            out.contains("tcp dport 11443 ct status dnat accept"),
            "{out}"
        );
        // Everything else to the prefix is dropped, after the accepts.
        let drop_at = out
            .find("ip6 daddr { 2001:db8:1:241::/64 } drop")
            .expect(&out);
        assert!(out.find("dport { 22 } accept").unwrap() < drop_at);
        // VMs may not reach internal, unique-local or link-local space, nor the proxy.
        assert!(out.contains("ip6 saddr { 2001:db8:1:241::/64 } ip6 daddr { 2001:db8:1::/48, fc00::/7, fe80::/10 } ct state new drop"), "{out}");
        assert!(
            out.contains(
                "ip6 saddr { 2001:db8:1:241::/64 } meta l4proto != ipv6-icmp ct state new drop"
            ),
            "{out}"
        );
    }

    #[test]
    fn v6_port_restricted_to_an_ipv4_only_list_stays_closed() {
        let acl = Uuid::new_v4();
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let a = alloc(
            "198.51.100.226",
            Some("100.64.241.226"),
            ForwardMode::Ports,
            vec![ssh],
        );
        let mut v6 = HostingV6::default();
        v6.acl_sources.insert(acl, vec![]);
        let out = generate_ruleset_v6(
            std::slice::from_ref(&a),
            &[pool6(Some("2001:db8:1:241::/64"))],
            &v6,
        );
        assert!(!out.contains("dport { 22 } accept"), "{out}");
        v6.acl_sources
            .insert(acl, vec!["2001:db8:9::/48".parse().unwrap()]);
        let out = generate_ruleset_v6(&[a], &[pool6(Some("2001:db8:1:241::/64"))], &v6);
        assert!(
            out.contains("ip6 saddr { 2001:db8:9::/48 } tcp dport { 22 } accept"),
            "{out}"
        );
    }

    #[test]
    fn v6_isolation_uses_vm_interfaces_and_active_only_egress() {
        let acl = Uuid::new_v4();
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let a = alloc(
            "198.51.100.226",
            Some("100.64.241.226"),
            ForwardMode::Ports,
            vec![ssh],
        );
        let mut off = alloc(
            "198.51.100.227",
            Some("100.64.241.227"),
            ForwardMode::All,
            vec![],
        );
        off.enabled = false;
        let mut v6 = HostingV6 {
            vm_interfaces: vec!["eth1".into(), "bad\"; flush ruleset".into()],
            global_blocks: vec!["2001:db8:bad::/48".parse().unwrap()],
            ..Default::default()
        };
        v6.acl_sources
            .insert(acl, vec!["2001:db8:9::/48".parse().unwrap()]);
        v6.acl_blocks
            .insert(acl, vec!["2001:db8:9:6::/64".parse().unwrap()]);
        let out = generate_ruleset_v6(&[a, off], &[pool6(Some("2001:db8:1:241::/64"))], &v6);
        assert!(
            !out.contains("flush"),
            "unsafe interface names never reach nft: {out}"
        );
        assert!(
            out.contains("iifname { \"eth1\" } ip6 saddr != { 2001:db8:1:241::/64 } drop"),
            "{out}"
        );
        assert!(
            out.contains("iifname { \"eth1\" } meta l4proto != ipv6-icmp ct state new drop"),
            "{out}"
        );
        // Block lists come before the established accept.
        let est = out
            .find("ip6 daddr { 2001:db8:1:241::/64 } ct state established")
            .unwrap();
        assert!(out.find("ip6 saddr { 2001:db8:bad::/48 }").unwrap() < est);
        assert!(out.find("ip6 saddr { 2001:db8:9:6::/64 }").unwrap() < est);
        // Only the active VM may start connections out.
        assert!(
            out.contains("ip6 saddr { 2001:db8:1:241::226 } accept"),
            "{out}"
        );
        assert!(!out.contains("2001:db8:1:241::227"), "{out}");
        assert!(
            out.trim_end()
                .contains("ip6 saddr { 2001:db8:1:241::/64 } drop")
        );
    }

    #[test]
    fn interfaces_holding_finds_vm_networks() {
        let out = "1: lo    inet6 ::1/128 scope host\n\
                   3: eth1@if160    inet6 2001:db8:1:241::1/64 scope global\n\
                   3: eth1@if160    inet6 fe80::1/64 scope link\n\
                   4: eth0@if153    inet6 2001:db8:1:62::177/64 scope global\n";
        let got = interfaces_holding(out, &["2001:db8:1:241::/64".parse().unwrap()]);
        assert_eq!(got, vec!["eth1".to_string()]);
    }

    /// The example pool: standard 203.0.113.224/28, cidr6
    /// 2001:db8:1:241::/64, optional routed6, with .227 (all ports, no
    /// vm_mac) and .228 (tcp 22,80,443 + udp 443, vm_mac bc:24:11:00:02:28).
    fn routed_example(routed6: Option<&str>) -> (Vec<Allocation>, Vec<HostingPool>, HostingV6) {
        let mut pool = pool6(Some("2001:db8:1:241::/64"));
        pool.cidr = "203.0.113.224/28".parse().unwrap();
        pool.routed6 = routed6.map(|r| r.parse().unwrap());
        let all = alloc(
            "203.0.113.227",
            Some("172.16.63.227"),
            ForwardMode::All,
            vec![],
        );
        let mut ports = alloc(
            "203.0.113.228",
            Some("172.16.63.228"),
            ForwardMode::Ports,
            vec![
                spec(Protocol::Tcp, 22, 22),
                spec(Protocol::Tcp, 80, 80),
                spec(Protocol::Tcp, 443, 443),
                spec(Protocol::Udp, 443, 443),
            ],
        );
        ports.vm_mac = Some("bc:24:11:00:02:28".into());
        let v6 = HostingV6 {
            vm_interfaces: vec!["eth1".into()],
            ..Default::default()
        };
        (vec![all, ports], vec![pool], v6)
    }

    /// The v6 ruleset for a pool without routed6, as it was before routed6
    /// existed: adding the feature must not change a byte of it.
    const NO_ROUTED6: &str = "add table ip6 rust_proxy_hosting6
delete table ip6 rust_proxy_hosting6
table ip6 rust_proxy_hosting6 {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
    }
    chain input {
        type filter hook input priority -10; policy accept;
        ip6 saddr { 2001:db8:1:241::/64 } meta l4proto != ipv6-icmp ct state new drop
        iifname { \"eth1\" } ip6 saddr != { 2001:db8:1:241::/64 } ip6 saddr != fe80::/10 drop
        iifname { \"eth1\" } meta l4proto != ipv6-icmp ct state new drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname { \"eth1\" } ip6 saddr != { 2001:db8:1:241::/64 } drop
        ip6 daddr { 2001:db8:1:241::/64 } ct state established,related accept
        ip6 saddr { 2001:db8:1:241::/64 } ct state established,related accept
        ip6 daddr { 2001:db8:1:241::/64 } icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request } accept
        ip6 daddr 2001:db8:1:241::227 accept
        ip6 daddr 2001:db8:1:241::228 tcp dport { 22, 80, 443 } accept
        ip6 daddr 2001:db8:1:241::228 udp dport { 443 } accept
        ip6 daddr { 2001:db8:1:241::/64 } drop
        ip6 saddr { 2001:db8:1:241::/64 } ip6 daddr { 2001:db8:1:241::/64, fc00::/7, fe80::/10 } ct state new drop
        ip6 saddr { 2001:db8:1:241::227, 2001:db8:1:241::228 } accept
        ip6 saddr { 2001:db8:1:241::/64 } drop
    }
}
";

    /// Every `{ ... }` set in `out` whose members are all IPv6 networks or
    /// addresses, as networks.
    fn v6_sets(out: &str) -> Vec<Vec<Ipv6Net>> {
        let mut sets = Vec::new();
        let mut rest = out;
        while let Some(open) = rest.find("{ ") {
            let Some(close) = rest[open..].find(" }") else {
                break;
            };
            let body = &rest[open + 2..open + close];
            let members: Vec<Option<Ipv6Net>> = body
                .split(", ")
                .map(|m| {
                    m.parse::<Ipv6Net>()
                        .ok()
                        .or_else(|| m.parse::<Ipv6Addr>().ok().map(Ipv6Net::from))
                })
                .collect();
            if !members.is_empty() && members.iter().all(Option::is_some) {
                sets.push(members.into_iter().flatten().collect());
            }
            rest = &rest[open + 2..];
        }
        sets
    }

    fn assert_no_overlapping_set_members(out: &str) {
        for set in v6_sets(out) {
            for (i, a) in set.iter().enumerate() {
                for b in &set[i + 1..] {
                    assert!(
                        !(a.contains(&b.network()) || b.contains(&a.network())),
                        "{a} and {b} overlap in one set:\n{out}"
                    );
                }
            }
        }
    }

    #[test]
    fn v6_ruleset_without_routed6_is_unchanged() {
        let (mut allocs, pools, v6) = routed_example(None);
        // Without vm_mac (see vm_mac_binds_the_on_link_address_even_without_routed6
        // for with), the output is the pre-routed6 snapshot.
        allocs[1].vm_mac = None;
        assert_eq!(generate_ruleset_v6(&allocs, &pools, &v6), NO_ROUTED6);
        assert!(routed_blocks(&allocs, &pools).is_empty());
        assert!(desired_routes6(&allocs, &pools, |_| Some("eth1".into())).is_empty());
    }

    #[test]
    fn v6_open_block_shares_the_vms_policy_and_a_closed_one_is_shut() {
        let (allocs, pools, v6) = routed_example(Some("2001:db8:1::/52"));
        let out = generate_ruleset_v6(&allocs, &pools, &v6);
        assert_no_overlapping_set_members(&out);
        // .228 is open (vm_mac set): its block shares its allow-list.
        assert!(out.contains("        ip6 daddr { 2001:db8:1:241::228, 2001:db8:1:228::/64 } tcp dport { 22, 80, 443 } accept\n"), "{out}");
        assert!(out.contains("        ip6 daddr { 2001:db8:1:241::228, 2001:db8:1:228::/64 } udp dport { 443 } accept\n"), "{out}");
        // .227 has no vm_mac: its block is closed both ways.
        assert!(
            out.contains("        ip6 daddr 2001:db8:1:241::227 accept\n"),
            "{out}"
        );
        assert!(!out.contains("2001:db8:1:227::/64 }"), "{out}");
        let close227 = out
            .find("        iifname { \"eth1\" } ip6 saddr 2001:db8:1:227::/64 drop\n")
            .expect(&out);
        let bind228 = out
            .find("        iifname { \"eth1\" } ip6 saddr { 2001:db8:1:241::228, 2001:db8:1:228::/64 } ether saddr != bc:24:11:00:02:28 drop\n")
            .expect(&out);
        // Both allocated blocks (never the routed6 base) are hosting prefixes,
        // so a closed block's inbound falls to the prefix drop.
        assert!(out.contains("        ip6 daddr { 2001:db8:1:227::/64, 2001:db8:1:228::/64, 2001:db8:1:241::/64 } drop\n"), "{out}");
        assert!(!out.contains("::/52"), "{out}");
        let accept = out
            .find("        ip6 saddr { 2001:db8:1:241::227, 2001:db8:1:241::228, 2001:db8:1:228::/64 } accept\n")
            .expect(&out);
        // The source checks come before any accept in the forward chain.
        let fwd = out.find("chain forward").unwrap();
        let body = fwd + out[fwd..].find("policy accept;").unwrap() + "policy accept;".len();
        let first_accept = body + out[body..].find("accept").unwrap();
        assert!(
            close227 < first_accept && bind228 < first_accept && first_accept < accept,
            "{out}"
        );
    }

    #[test]
    fn v6_one_vm_cannot_send_from_another_vms_block() {
        // Simulates the forward chain's source checks for a frame from the
        // VM network: (source block, source MAC) -> accepted?
        let (mut allocs, pools, v6) = routed_example(Some("2001:db8:1::/52"));
        allocs[0].vm_mac = Some("bc:24:11:00:02:27".into());
        let out = generate_ruleset_v6(&allocs, &pools, &v6);
        // The rest of the binding line whose source (address or set)
        // includes `src`.
        let mac_rule = |src: &str| -> Option<String> {
            let prefix = "iifname { \"eth1\" } ip6 saddr ";
            out.lines().map(str::trim).find_map(|l| {
                let rest = l.strip_prefix(prefix)?;
                let (members, tail) = match rest.strip_prefix("{ ") {
                    Some(set) => {
                        let (m, t) = set.split_once(" } ")?;
                        (m.split(", ").collect::<Vec<_>>(), t)
                    }
                    None => {
                        let (m, t) = rest.split_once(' ')?;
                        (vec![m], t)
                    }
                };
                members.contains(&src).then(|| tail.to_string())
            })
        };
        // The binding rule drops everything from the block except frames
        // from the bound MAC; no binding rule means no accept either.
        let admits = |block: &str, mac: &str| {
            mac_rule(block).is_some_and(|rest| rest == format!("ether saddr != {mac} drop"))
        };
        assert!(admits("2001:db8:1:227::/64", "bc:24:11:00:02:27"));
        assert!(admits("2001:db8:1:228::/64", "bc:24:11:00:02:28"));
        assert!(
            !admits("2001:db8:1:228::/64", "bc:24:11:00:02:27"),
            "A from B's block"
        );
        assert!(
            !admits("2001:db8:1:227::/64", "bc:24:11:00:02:28"),
            "B from A's block"
        );
        // The same goes for the on-link addresses.
        assert!(admits("2001:db8:1:241::227", "bc:24:11:00:02:27"));
        assert!(
            !admits("2001:db8:1:241::228", "bc:24:11:00:02:27"),
            "A as B"
        );
        // An unallocated /64 has no binding, is in no accept set, and from
        // the VM network fails the anti-spoof drop.
        assert!(mac_rule("2001:db8:1:229::/64").is_none());
        assert!(!out.contains("2001:db8:1:229::"));
        assert!(out.contains("iifname { \"eth1\" } ip6 saddr != { 2001:db8:1:227::/64, 2001:db8:1:228::/64, 2001:db8:1:241::/64 } drop"), "{out}");
    }

    #[test]
    fn v6_routed6_base_never_reaches_the_ruleset_and_spares_other_pools() {
        // standard (routed6 2001:db8:1::/52 on eth1) next to ham, whose
        // cidr6 2001:db8:1:243::/64 sits inside that /52, on eth4.
        let build = |routed6: Option<&str>| {
            let (mut allocs, mut pools, mut v6) = routed_example(routed6);
            let mut ham = pool6(Some("2001:db8:1:243::/64"));
            ham.name = "ham".into();
            ham.cidr = "198.51.100.224/28".parse().unwrap();
            pools.push(ham);
            let mut h = alloc(
                "198.51.100.230",
                Some("100.64.243.230"),
                ForwardMode::Ports,
                vec![spec(Protocol::Udp, 62031, 62031)],
            );
            h.pool = "ham".into();
            allocs.push(h);
            v6.vm_interfaces = vec!["eth1".into(), "eth4".into()];
            generate_ruleset_v6(&allocs, &pools, &v6)
        };
        let with = build(Some("2001:db8:1::/52"));
        let without = build(None);
        assert_no_overlapping_set_members(&with);
        assert!(!with.contains("2001:db8:1::/52"), "{with}");
        assert!(!with.contains("::/52"), "{with}");
        // No network in the ruleset covers address space outside the pools:
        // the proxy's own site addresses and uplink, other home networks.
        let nets: Vec<Ipv6Net> = with
            .split(|c: char| c.is_whitespace() || c == ',' || c == '{' || c == '}')
            .filter_map(|t| t.parse::<Ipv6Net>().ok())
            .collect();
        for outside in [
            "2001:db8:1:248::1",
            "2001:db8:1:62::177",
            "2001:db8:1::1",
            "2001:db8:1:fff::1",
        ] {
            let ip: Ipv6Addr = outside.parse().unwrap();
            assert!(
                !nets.iter().any(|n| n.contains(&ip)),
                "{outside} covered in {with}"
            );
        }
        let ham_vm: Ipv6Addr = "2001:db8:1:243::230".parse().unwrap();
        let covering: BTreeSet<String> = nets
            .iter()
            .filter(|n| n.contains(&ham_vm))
            .map(Ipv6Net::to_string)
            .collect();
        assert_eq!(
            covering.into_iter().collect::<Vec<_>>(),
            vec!["2001:db8:1:243::/64".to_string()],
            "{with}"
        );
        // The ham VM's own allow/drop lines are the same with or without routed6.
        let ham_lines = |out: &str| -> Vec<String> {
            out.lines()
                .filter(|l| l.contains("2001:db8:1:243::230"))
                .map(|l| l.replace(", 2001:db8:1:228::/64", ""))
                .collect()
        };
        assert_eq!(ham_lines(&with), ham_lines(&without));
        assert!(
            with.contains("        ip6 daddr 2001:db8:1:243::230 udp dport { 62031 } accept\n"),
            "{with}"
        );
    }

    #[test]
    fn v6_sets_are_aggregated_so_nft_accepts_them() {
        // Operator internal ranges that contain the blocks and the cidr6,
        // plus adjacent blocks that merge.
        let (mut allocs, pools, mut v6) = routed_example(Some("2001:db8:1::/52"));
        v6.internal = vec![
            "2001:db8:1::/48".parse().unwrap(),
            "2001:db8:2::/48".parse().unwrap(),
            "2001:db8:1:200::/56".parse().unwrap(),
        ];
        let mut a226 = alloc(
            "203.0.113.226",
            Some("172.16.63.226"),
            ForwardMode::All,
            vec![],
        );
        a226.vm_mac = Some("bc:24:11:00:02:26".into());
        allocs.push(a226);
        let out = generate_ruleset_v6(&allocs, &pools, &v6);
        assert_no_overlapping_set_members(&out);
        assert!(out.contains("ip6 daddr { 2001:db8:1::/48, 2001:db8:2::/48, fc00::/7, fe80::/10 } ct state new drop"), "{out}");
        // :226 and :227 are one aligned /63.
        assert!(
            out.contains(
                "ip6 daddr { 2001:db8:1:226::/63, 2001:db8:1:228::/64, 2001:db8:1:241::/64 } drop"
            ),
            "{out}"
        );
    }

    #[test]
    fn v6_block_colliding_with_a_cidr6_is_neither_routed_nor_opened() {
        let (mut allocs, mut pools, v6) = routed_example(Some("2001:db8:1::/52"));
        pools[0].cidr = "203.0.113.0/24".parse().unwrap();
        let mut a = alloc(
            "203.0.113.241",
            Some("172.16.63.241"),
            ForwardMode::All,
            vec![],
        );
        a.vm_mac = Some("bc:24:11:00:02:41".into());
        allocs.push(a);
        let out = generate_ruleset_v6(&allocs, &pools, &v6);
        assert_no_overlapping_set_members(&out);
        // .241 keeps its on-link address; its would-be block is the cidr6 itself.
        assert!(
            out.contains("        ip6 daddr 2001:db8:1:241::241 accept\n"),
            "{out}"
        );
        assert!(!out.contains("ip6 daddr { 2001:db8:1:241::241, "), "{out}");
        assert!(!out.contains("ip6 saddr 2001:db8:1:241::/64 "), "{out}");
        assert_eq!(routed_blocks(&allocs, &pools).len(), 2);
        let routes = desired_routes6(&allocs, &pools, |_| Some("eth1".into()));
        assert!(
            !routes
                .iter()
                .any(|r| r.dst.to_string() == "2001:db8:1:241::/64")
        );
        assert_eq!(routes.len(), 255, "every /24 octet but 241");
    }

    #[test]
    fn every_pool_address_gets_a_route_or_a_blackhole() {
        let (allocs, pools, _) = routed_example(Some("2001:db8:1::/52"));
        let routes = desired_routes6(&allocs, &pools, |_| Some("eth1".into()));
        assert_eq!(routes.len(), 16, "one per address of the /28");
        let line = |r: &Route6| route6_replace_args(r).join(" ");
        let by = |dst: &str| routes.iter().find(|r| r.dst.to_string() == dst).unwrap();
        assert_eq!(
            line(by("2001:db8:1:227::/64")),
            "-6 route replace 2001:db8:1:227::/64 via 2001:db8:1:241::227 dev eth1 proto 77"
        );
        assert_eq!(
            line(by("2001:db8:1:228::/64")),
            "-6 route replace 2001:db8:1:228::/64 via 2001:db8:1:241::228 dev eth1 proto 77"
        );
        assert_eq!(
            line(by("2001:db8:1:229::/64")),
            "-6 route replace blackhole 2001:db8:1:229::/64 proto 77"
        );
        assert!(by("2001:db8:1:224::/64").blackhole && by("2001:db8:1:239::/64").blackhole);
        // A disabled allocation is blackholed too.
        let mut off = allocs.clone();
        off[1].enabled = false;
        let routes = desired_routes6(&off, &pools, |_| Some("eth1".into()));
        assert!(
            routes
                .iter()
                .find(|r| r.dst.to_string() == "2001:db8:1:228::/64")
                .unwrap()
                .blackhole
        );
        // No interface holds the cidr6: blackholes only, nothing routed out.
        let routes = desired_routes6(&allocs, &pools, |_| None);
        assert!(routes.iter().all(|r| r.blackhole));
    }

    #[test]
    fn routes_are_planned_against_our_proto_only() {
        let (allocs, pools, _) = routed_example(Some("2001:db8:1::/52"));
        let desired = desired_routes6(&allocs, &pools, |_| Some("eth1".into()));
        let mut current_text = String::new();
        for r in &desired {
            if r.dst.to_string() == "2001:db8:1:228::/64" {
                // wrong next hop
                current_text.push_str(
                    "2001:db8:1:228::/64 via 2001:db8:1:241::99 dev eth1 metric 1024 pref medium\n",
                );
            } else if r.blackhole {
                current_text.push_str(&format!(
                    "blackhole {} dev lo metric 1024 pref medium\n",
                    r.dst
                ));
            } else {
                current_text.push_str(&format!(
                    "{} via {} dev eth1 metric 1024 pref medium\n",
                    r.dst,
                    r.via.unwrap()
                ));
            }
        }
        // left over from a pool that no longer has this block
        current_text.push_str("blackhole 2001:db8:2:230::/64 dev lo metric 1024 pref medium\n");
        current_text.push_str(
            "2001:db8:2:231::/64 via 2001:db8:1:241::231 dev eth1 metric 1024 pref medium\n",
        );
        let current = parse_routes6(&current_text);
        assert_eq!(current.len(), 18);
        let (replace, remove) = plan_routes6(&desired, &current);
        assert_eq!(replace.len(), 1, "only the changed .228 route: {replace:?}");
        assert_eq!(
            route6_replace_args(&replace[0]).join(" "),
            "-6 route replace 2001:db8:1:228::/64 via 2001:db8:1:241::228 dev eth1 proto 77"
        );
        let dels: Vec<String> = remove
            .iter()
            .map(|r| route6_del_args(r).join(" "))
            .collect();
        assert_eq!(
            dels,
            vec![
                "-6 route del blackhole 2001:db8:2:230::/64 proto 77",
                "-6 route del 2001:db8:2:231::/64 proto 77",
            ]
        );
        // routed6 removed from the pool: every one of our routes goes.
        let mut bare = pools.clone();
        bare[0].routed6 = None;
        let desired = desired_routes6(&allocs, &bare, |_| Some("eth1".into()));
        let (replace, remove) = plan_routes6(&desired, &current);
        assert!(replace.is_empty());
        assert_eq!(remove.len(), 18);
    }

    #[test]
    fn open_blocks_pin_their_vm_neighbour_and_stale_pins_go() {
        let (allocs, pools, _) = routed_example(Some("2001:db8:1::/52"));
        let routes = desired_routes6(&allocs, &pools, |_| Some("eth1".into()));
        let want = desired_neighbours6(&routed_blocks(&allocs, &pools), &routes);
        assert_eq!(want.len(), 1, ".227 has no vm_mac: {want:?}");
        assert_eq!(
            neigh6_replace_args(&want[0]).join(" "),
            "-6 neigh replace 2001:db8:1:241::228 lladdr bc:24:11:00:02:28 nud permanent dev eth1"
        );
        let current = parse_neighbours(
            "2001:db8:1:241::228 dev eth1 lladdr bc:24:11:00:02:28 PERMANENT\n\
             2001:db8:1:241::230 dev eth1 lladdr bc:24:11:00:02:30 PERMANENT\n\
             2001:db8:1:62::1 dev eth0 lladdr bc:24:11:00:00:01 PERMANENT\n",
        );
        let managed = [pools[0].cidr6.unwrap()];
        let (pin, unpin) = plan_neighbours6(&want, &current, &managed);
        assert!(pin.is_empty(), "already pinned: {pin:?}");
        assert_eq!(
            unpin,
            vec![("2001:db8:1:241::230".parse().unwrap(), "eth1".to_string())]
        );
        assert_eq!(
            neigh6_del_args(&unpin[0].0, &unpin[0].1).join(" "),
            "-6 neigh del 2001:db8:1:241::230 dev eth1"
        );
        // A changed MAC is re-pinned.
        let mut moved = allocs.clone();
        moved[1].vm_mac = Some("bc:24:11:00:09:99".into());
        let want = desired_neighbours6(&routed_blocks(&moved, &pools), &routes);
        let (pin, _) = plan_neighbours6(&want, &current, &managed);
        assert_eq!(pin.len(), 1);
    }

    #[test]
    fn neighbours_parse_only_complete_safe_entries() {
        let out = "2001:db8:1:241::227 dev eth1 lladdr BC:24:11:00:02:27 PERMANENT\n\
                   2001:db8:1:241::228 dev eth1 FAILED\n\
                   172.16.63.228 dev eth1 lladdr bc:24:11:00:02:28 PERMANENT\n\
                   fe80::1 dev eth0 lladdr x;flush ruleset PERMANENT\n";
        let n = parse_neighbours(out);
        assert_eq!(n.len(), 2, "{n:?}");
        assert_eq!(
            n.get(&("2001:db8:1:241::227".parse().unwrap(), "eth1".into()))
                .map(String::as_str),
            Some("bc:24:11:00:02:27")
        );
        assert!(
            is_safe_mac("bc:24:11:00:02:28")
                && !is_safe_mac("bc:24:11:00:02")
                && !is_safe_mac("zz:24:11:00:02:28")
        );
    }

    #[test]
    fn route_changes_that_close_run_before_the_ruleset_and_opens_after() {
        let block = |n: &str| -> Ipv6Net { format!("2001:db8:1:{n}::/64").parse().unwrap() };
        let via = |n: &str| -> Ipv6Addr { format!("2001:db8:1:241::{n}").parse().unwrap() };
        let current = vec![
            Route6::via(block("226"), via("226"), "eth1"), // allocation deleted -> blackhole
            Route6::via(block("227"), via("227"), "eth1"), // unchanged
            Route6::via(block("228"), via("228"), "eth1"), // moves to eth2
            Route6::blackhole(block("229")),               // allocation created -> via
            Route6::via(block("230"), via("230"), "eth1"), // pool dropped -> delete
            Route6::blackhole(block("231")),               // pool dropped -> delete
        ];
        let desired = vec![
            Route6::blackhole(block("226")),
            Route6::via(block("227"), via("227"), "eth1"),
            Route6::via(block("228"), via("228"), "eth2"),
            Route6::via(block("229"), via("229"), "eth1"),
            Route6::via(block("232"), via("232"), "eth1"), // brand new
        ];
        let plan = plan_routes6_phased(&desired, &current);
        let lines =
            |ops: &[RouteOp]| -> Vec<String> { ops.iter().map(|o| o.args().join(" ")).collect() };
        assert_eq!(
            lines(&plan.close),
            vec![
                "-6 route del 2001:db8:1:230::/64 proto 77",
                "-6 route del blackhole 2001:db8:1:231::/64 proto 77",
                "-6 route replace blackhole 2001:db8:1:226::/64 proto 77",
                "-6 route replace blackhole 2001:db8:1:228::/64 proto 77",
            ]
        );
        assert_eq!(
            lines(&plan.open),
            vec![
                "-6 route replace 2001:db8:1:228::/64 via 2001:db8:1:241::228 dev eth2 proto 77",
                "-6 route replace 2001:db8:1:229::/64 via 2001:db8:1:241::229 dev eth1 proto 77",
                "-6 route replace 2001:db8:1:232::/64 via 2001:db8:1:241::232 dev eth1 proto 77",
            ]
        );
        // Nothing to do when the kernel already matches.
        assert_eq!(
            plan_routes6_phased(&desired[1..2], &current[1..2])
                .close
                .len(),
            0
        );
        // Closing never routes anything to a VM; opening never removes anything.
        assert!(plan.close.iter().all(|o| match o {
            RouteOp::Replace(r) => r.blackhole,
            RouteOp::Delete(_) => true,
        }));
        assert!(
            plan.open
                .iter()
                .all(|o| matches!(o, RouteOp::Replace(r) if !r.blackhole))
        );
    }

    #[test]
    fn vm_mac_binds_the_on_link_address_even_without_routed6() {
        let (mut allocs, pools, v6) = routed_example(None);
        // .228 has vm_mac in the example; without routed6 it binds its address.
        let out = generate_ruleset_v6(&allocs, &pools, &v6);
        assert_ne!(out, NO_ROUTED6);
        let bind = "        iifname { \"eth1\" } ip6 saddr 2001:db8:1:241::228 ether saddr != bc:24:11:00:02:28 drop\n";
        assert_eq!(
            out.replace(bind, ""),
            NO_ROUTED6,
            "only the binding line is added"
        );
        let fwd = out.find("chain forward").unwrap();
        let spoof = fwd
            + out[fwd..]
                .find("iifname { \"eth1\" } ip6 saddr != ")
                .unwrap();
        assert!(out.find(bind).unwrap() > fwd);
        assert!(out.find(bind).unwrap() < spoof);
        // With routed6 the address and the block share one binding.
        let (routed, pools6, v6r) = routed_example(Some("2001:db8:1::/52"));
        let out = generate_ruleset_v6(&routed, &pools6, &v6r);
        assert!(out.contains("        iifname { \"eth1\" } ip6 saddr { 2001:db8:1:241::228, 2001:db8:1:228::/64 } ether saddr != bc:24:11:00:02:28 drop\n"), "{out}");
        assert!(
            !out.contains("ip6 saddr 2001:db8:1:228::/64 ether"),
            "{out}"
        );
        // No vm_mac anywhere: byte-identical to the snapshot.
        allocs[1].vm_mac = None;
        assert_eq!(generate_ruleset_v6(&allocs, &pools, &v6), NO_ROUTED6);
    }

    #[test]
    fn vm_mac_binds_the_private_ipv4_address() {
        let mut a = alloc(
            "203.0.113.228",
            Some("172.16.63.228"),
            ForwardMode::All,
            vec![],
        );
        let before = generate_ruleset(std::slice::from_ref(&a));
        assert!(!before.contains("ether"), "{before}");
        a.vm_mac = Some("bc:24:11:00:02:28".into());
        let out = generate_ruleset(std::slice::from_ref(&a));
        let line = "        ip saddr 172.16.63.228 ether saddr != bc:24:11:00:02:28 drop\n";
        assert_eq!(
            out.replace(line, ""),
            before,
            "only the binding line is added"
        );
        let fwd = out.find("chain forward").unwrap();
        assert!(out.find(line).unwrap() > fwd);
        // An unsafe stored value never reaches nft.
        a.vm_mac = Some("x; flush ruleset".into());
        assert_eq!(generate_ruleset(std::slice::from_ref(&a)), before);
    }

    #[test]
    fn an_unconfirmed_pin_keeps_its_block_blackholed() {
        let (allocs, pools, _) = routed_example(Some("2001:db8:1::/52"));
        let desired = desired_routes6(&allocs, &pools, |_| Some("eth1".into()));
        let pins = desired_neighbours6(&routed_blocks(&allocs, &pools), &desired);
        assert_eq!(pins.len(), 1, ".228 only (has vm_mac): {pins:?}");
        let by = |routes: &[Route6], dst: &str| {
            routes
                .iter()
                .find(|r| r.dst.to_string() == dst)
                .cloned()
                .unwrap()
        };
        let pinned =
            parse_neighbours("2001:db8:1:241::228 dev eth1 lladdr bc:24:11:00:02:28 PERMANENT\n");
        let wrong_mac =
            parse_neighbours("2001:db8:1:241::228 dev eth1 lladdr bc:24:11:00:09:99 PERMANENT\n");

        // Already pinned: confirmed without a replace, nothing gated.
        let (confirmed, to_pin) = pins_to_apply(&pins, Some(&pinned));
        assert_eq!((confirmed.len(), to_pin.len()), (1, 0));
        assert_eq!(gate_routes6(&desired, &pins, &confirmed), desired);

        // Wrong MAC in the table: must be replaced; until that succeeds the
        // block is blackholed, while .227 (no vm_mac, no pin) is unaffected.
        let (confirmed, to_pin) = pins_to_apply(&pins, Some(&wrong_mac));
        assert_eq!((confirmed.len(), to_pin.len()), (0, 1));
        let failed = gate_routes6(&desired, &pins, &confirmed);
        assert!(by(&failed, "2001:db8:1:228::/64").blackhole);
        assert!(!by(&failed, "2001:db8:1:227::/64").blackhole);
        // ...and once the replace succeeded it is routed.
        let ok = gate_routes6(&desired, &pins, &to_pin);
        assert!(!by(&ok, "2001:db8:1:228::/64").blackhole);

        // Unreadable table: every pin is attempted, nothing confirmed up front.
        let (confirmed, to_pin) = pins_to_apply(&pins, None);
        assert_eq!((confirmed.len(), to_pin.len()), (0, 1));

        // New block, pin failed: not opened.
        let none_installed: Vec<Route6> =
            desired.iter().map(|r| Route6::blackhole(r.dst)).collect();
        let plan = plan_routes6_phased(&failed, &none_installed);
        assert!(plan.close.is_empty(), "{plan:?}");
        assert_eq!(plan.open.len(), 1, "only .227: {plan:?}");
        assert_eq!(
            plan.open[0].args().join(" "),
            "-6 route replace 2001:db8:1:227::/64 via 2001:db8:1:241::227 dev eth1 proto 77"
        );
        // Installed via route, pin cannot be confirmed: blackholed in the
        // close phase (before the ruleset), never re-opened this sync.
        let plan = plan_routes6_phased(&failed, &desired);
        assert_eq!(
            plan.close
                .iter()
                .map(|o| o.args().join(" "))
                .collect::<Vec<_>>(),
            vec!["-6 route replace blackhole 2001:db8:1:228::/64 proto 77"]
        );
        assert!(plan.open.is_empty(), "{plan:?}");
    }
}
