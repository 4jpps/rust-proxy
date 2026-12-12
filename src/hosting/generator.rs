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

use super::model::{Allocation, ForwardMode, HostingPool, PortSpec, vm_ip6};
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

/// Interface names are interpolated into nft, so only the characters Linux
/// interface names normally use are accepted.
pub fn is_safe_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn net6_set(nets: &[Ipv6Net]) -> String {
    let items: Vec<String> = nets.iter().map(Ipv6Net::to_string).collect();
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
    let prefixes: Vec<Ipv6Net> = pools.iter().filter_map(|p| p.cidr6).collect();
    let mut active: Vec<(&Allocation, Ipv6Addr)> = allocations
        .iter()
        .filter(|a| a.is_active())
        .filter_map(|a| {
            let pool = pools.iter().find(|p| p.name == a.pool)?;
            Some((a, vm_ip6(pool, a)?))
        })
        .collect();
    active.sort_by_key(|(a, _)| a.public_ip);

    let mut out = String::new();
    let _ = writeln!(out, "add table ip6 {TABLE6}");
    let _ = writeln!(out, "delete table ip6 {TABLE6}");
    let _ = writeln!(out, "table ip6 {TABLE6} {{");

    // (vm, "ip6 saddr {..} " or "", protocol name, public port set, remap)
    let mut accepts: Vec<String> = Vec::new();
    let mut dnats: Vec<String> = Vec::new();
    let mut drops: Vec<String> = Vec::new();
    for (a, vm) in &active {
        match a.forward {
            ForwardMode::All => accepts.push(format!("ip6 daddr {vm} accept")),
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
                                "ip6 daddr {vm} ip6 saddr {} {name} dport {set} drop",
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
                                    "ip6 daddr {vm} {source}{name} dport {set} accept"
                                )),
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
        inside.sort();
        inside.dedup();
        let _ = writeln!(
            out,
            "        ip6 saddr {pre} ip6 daddr {} ct state new drop",
            net6_set(&inside)
        );
        // Only an active allocation's VM may start outbound connections; a
        // disabled or unassigned one loses egress, as its IPv4 NAT does.
        let vms: Vec<String> = active.iter().map(|(_, vm)| vm.to_string()).collect();
        if !vms.is_empty() {
            let _ = writeln!(out, "        ip6 saddr {{ {} }} accept", vms.join(", "));
        }
        let _ = writeln!(out, "        ip6 saddr {pre} drop");
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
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
            "204.52.221.226",
            Some("172.16.63.10"),
            ForwardMode::All,
            vec![],
        )]);
        assert!(out.contains("ip daddr 204.52.221.226 dnat to 172.16.63.10\n"));
        assert!(out.contains(
            "ip saddr 172.16.63.10 ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } snat to 204.52.221.226\n"
        ));
        assert!(out.contains("ip daddr { 204.52.221.226 } meta l4proto != icmp drop\n"));
        assert!(out.contains(
            "ip saddr { 172.16.63.10 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } ct state new drop\n"
        ));
    }

    #[test]
    fn proxy_served_ports_are_accepted_before_the_blanket_drop() {
        let hosted = alloc(
            "44.30.51.254",
            Some("100.64.244.254"),
            ForwardMode::All,
            vec![],
        );
        let other = alloc(
            "204.52.221.226",
            Some("172.16.63.10"),
            ForwardMode::All,
            vec![],
        );
        let served = [
            ("44.30.51.254".parse().unwrap(), 443),
            ("44.30.51.254".parse().unwrap(), 80),
            ("44.30.51.254".parse().unwrap(), 443),
            ("9.9.9.9".parse().unwrap(), 443),
        ];
        let out = generate_ruleset_with_served(&[hosted, other], &served);
        let accept80 = out
            .find("ip daddr 44.30.51.254 tcp dport 80 accept\n")
            .unwrap();
        let accept443 = out
            .find("ip daddr 44.30.51.254 tcp dport 443 accept\n")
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
            !out.contains("ip daddr 204.52.221.226 tcp dport"),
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
            "204.52.221.226",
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
            out.contains("ip daddr 204.52.221.226 tcp dport { 22 } dnat to 100.64.241.226\n"),
            "{out}"
        );
        assert!(
            out.contains(
                "ip daddr 204.52.221.226 tcp dport { 443 } dnat to 100.64.241.226:11443\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("ip daddr 204.52.221.226 tcp dport { 80 } dnat to 100.64.241.226:8080\n"),
            "{out}"
        );
        assert!(
            out.contains("ip daddr 204.52.221.226 udp dport { 3478 } dnat to 100.64.241.226\n"),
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
            "204.52.221.226",
            Some("172.16.63.10"),
            ForwardMode::Ports,
            ports,
        )]);
        assert!(out.contains(
            "ip daddr 204.52.221.226 tcp dport { 22, 443, 8000-8100 } dnat to 172.16.63.10\n"
        ));
        assert!(
            out.contains(
                "ip daddr 204.52.221.226 udp dport { 20100-20200 } dnat to 172.16.63.10\n"
            )
        );
    }

    #[test]
    fn only_active_allocations_produce_rules() {
        let reserved = alloc("204.52.221.226", None, ForwardMode::All, vec![]);
        let mut disabled = alloc(
            "204.52.221.227",
            Some("172.16.63.11"),
            ForwardMode::All,
            vec![],
        );
        disabled.enabled = false;
        let active = alloc(
            "204.52.221.228",
            Some("172.16.63.12"),
            ForwardMode::All,
            vec![],
        );
        let out = generate_ruleset(&[reserved, disabled, active]);
        assert!(!out.contains("204.52.221.226"));
        assert!(!out.contains("204.52.221.227"));
        assert!(!out.contains("172.16.63.11"));
        assert!(out.contains("204.52.221.228"));
    }

    #[test]
    fn free_text_never_reaches_the_ruleset() {
        let out = generate_ruleset(&[alloc(
            "204.52.221.226",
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
                "204.52.221.228",
                Some("172.16.63.12"),
                ForwardMode::All,
                vec![],
            ),
            alloc(
                "204.52.221.226",
                Some("172.16.63.10"),
                ForwardMode::All,
                vec![],
            ),
        ]);
        let first = out.find("ip daddr 204.52.221.226 dnat").unwrap();
        let second = out.find("ip daddr 204.52.221.228 dnat").unwrap();
        assert!(first < second);
        assert!(
            out.contains("ip daddr { 204.52.221.226, 204.52.221.228 } meta l4proto != icmp drop")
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
            "204.52.221.226",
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
        let pools: Vec<Ipv4Net> = vec!["204.52.221.224/28".parse().unwrap()];
        let ip = |s: &str| -> Ipv4Addr { s.parse().unwrap() };
        let desired: BTreeSet<Ipv4Addr> = [ip("204.52.221.226"), ip("204.52.221.227")]
            .into_iter()
            .collect();
        let current: BTreeSet<Ipv4Addr> = [
            ip("127.0.0.1"),
            ip("204.52.221.227"),
            ip("204.52.221.228"),
            ip("204.52.221.250"),
        ]
        .into_iter()
        .collect();
        let (add, remove) = plan_addresses(&desired, &current, &pools);
        assert_eq!(add, vec![ip("204.52.221.226")]);
        assert_eq!(
            remove,
            vec![ip("204.52.221.228")],
            "the dedicated .250 and 127.0.0.1 must survive"
        );
    }

    #[test]
    fn lo_output_parses_only_slash_32_ipv4() {
        let out = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n\
                   1: lo    inet 204.52.221.249/32 scope global lo\\       valid_lft forever preferred_lft forever\n\
                   1: lo    inet 204.52.221.226/32 scope global lo\\       valid_lft forever preferred_lft forever\n";
        let got = parse_lo_addresses(out);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&"204.52.221.226".parse().unwrap()));
        assert!(!got.contains(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn acl_restricted_port_is_dnat_only_for_acl_sources() {
        let acl = Uuid::new_v4();
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let open = spec(Protocol::Tcp, 443, 443);
        let a = alloc(
            "44.30.51.254",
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
            "ip daddr 44.30.51.254 ip saddr { 10.1.2.3/32, 172.16.0.0/16 } tcp dport { 22 } dnat to 100.64.244.254\n"
        ), "{out}");
        assert!(
            out.contains("ip daddr 44.30.51.254 tcp dport { 443 } dnat to 100.64.244.254\n"),
            "{out}"
        );
    }

    #[test]
    fn acl_restricted_port_with_no_resolvable_sources_forwards_nothing() {
        let acl = Uuid::new_v4();
        let mut ssh = spec(Protocol::Tcp, 22, 22);
        ssh.acl_ids = vec![acl];
        let a = alloc(
            "44.30.51.254",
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
            "44.30.51.254",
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
        assert!(out.contains("ip daddr 44.30.51.254 ip saddr { 172.16.0.0/16 } tcp dport { 22 } dnat to 100.64.244.254\n"), "{out}");
        assert!(
            out.contains(&format!(
                "ip daddr 44.30.51.254 ip saddr @{set} tcp dport {{ 22 }} ct mark set {} dnat to 100.64.244.254\n",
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
        assert!(out.contains("ip6 saddr { 2001:db8:1:241::/64 } ip6 daddr { 2001:db8:1::/48, 2001:db8:1:241::/64, fc00::/7, fe80::/10 } ct state new drop"), "{out}");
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
}
