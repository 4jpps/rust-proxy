//! Public-address hosting: hands out addresses from routed pools and wires
//! each to a customer VM (1:1 DNAT in, SNAT out). The data model and rules
//! live in `model`, ruleset text in `generator`; this module applies them.
//!
//! Inert by default: with no pools and no allocations the sync loop does
//! nothing at all (no `ip`, no `nft`), so an existing install is unaffected
//! until an operator creates a pool.
//!
//! What a sync does, in order, each step idempotent:
//! 1. add a `/32` on `lo` for every active allocation (a local address beats
//!    the pool's blackhole route, which is what makes the address answer);
//! 2. `ip route replace blackhole <pool>` for each pool, so unallocated
//!    addresses stay silent;
//! 3. load the `ip rust_proxy_hosting` nftables table in one atomic call;
//! 4. remove `/32`s of addresses no longer allocated -- only ever inside a
//!    pool, never the proxy's own or `dedicated_ips` addresses.
//!
//! For pools with a `cidr6` it also loads the `ip6 rust_proxy_hosting6`
//! table. For pools with a `routed6` every pool address's /64 gets a
//! `proto 77` route: `via <vm cidr6 address> dev <vm interface>` for an
//! active allocation, `blackhole` otherwise; `proto 77` routes no longer
//! wanted are deleted (routes with any other protocol are never touched).
//! An open block's VM address is pinned with `ip -6 neigh replace ... nud
//! permanent` to its `vm_mac`; stale permanent entries inside a pool cidr6
//! are removed. Order: neighbour pins; route changes that close a block
//! (to blackhole, or deleted); the v6 ruleset; routes that open a block;
//! unpins. A neighbour failure is reported in the status but does not stop
//! the route steps, and fails closed per block: an open block whose pin is
//! not confirmed this sync is (or stays) blackholed.
//!
//! Needs `CAP_NET_ADMIN` (already granted by the systemd unit). Forwarded
//! traffic must also be admitted by whatever forward policy the host has
//! (e.g. an `ip proxy_router` table with policy drop); this module does not
//! override another table's drop.

pub mod generator;
pub mod model;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::Ipv4Net;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::state::AppState;
use model::Allocation;

/// Time between forced re-syncs when no change notification arrives.
const FALLBACK_RESYNC_INTERVAL: Duration = Duration::from_secs(300);

/// Set once anything has been applied, so that emptying the configuration
/// afterwards still clears the table instead of being skipped as "inert".
static EVER_APPLIED: AtomicBool = AtomicBool::new(false);

/// Result of the latest hosting sync, shown in the UI and API.
#[derive(Debug, Clone, Serialize, Default)]
pub struct HostingStatus {
    pub last_sync_at: Option<DateTime<Utc>>,
    pub ok: bool,
    pub error: Option<String>,
    pub active_allocations: usize,
    /// True when the last sync found nothing configured and did nothing.
    pub inert: bool,
}

/// Background loop that keeps the hosting nftables table and the host's extra IP addresses in line with the current pools and allocations. Runs after every change and periodically.
pub async fn run_sync_loop(state: AppState) -> anyhow::Result<()> {
    loop {
        let status = match sync_once(&state).await {
            Ok(status) => status,
            Err(err) => {
                tracing::error!(error = %err, "hosting sync failed");
                HostingStatus {
                    last_sync_at: Some(Utc::now()),
                    ok: false,
                    error: Some(err.to_string()),
                    active_allocations: state
                        .hosting_allocations()
                        .iter()
                        .filter(|a| a.is_active())
                        .count(),
                    inert: false,
                }
            }
        };
        state.set_hosting_status(status);

        tokio::select! {
            _ = state.hosting_changed() => {}
            _ = tokio::time::sleep(FALLBACK_RESYNC_INTERVAL) => {}
        }
    }
}

/// One sync pass. Does nothing ("inert") if hosting was never configured; otherwise applies addresses and the hosting ruleset and returns the resulting status.
async fn sync_once(state: &AppState) -> anyhow::Result<HostingStatus> {
    let pools = state.hosting_pools();
    let allocations = state.hosting_allocations();

    if pools.is_empty() && allocations.is_empty() && !EVER_APPLIED.load(Ordering::Relaxed) {
        return Ok(HostingStatus {
            last_sync_at: Some(Utc::now()),
            ok: true,
            error: None,
            active_allocations: 0,
            inert: true,
        });
    }

    // Failures that must not stop the rest of the sync (neighbour pins);
    // reported in the status.
    let mut soft_errors: Vec<String> = Vec::new();
    let pool_nets: Vec<Ipv4Net> = pools.iter().map(|p| p.cidr).collect();
    let desired: BTreeSet<Ipv4Addr> = allocations
        .iter()
        .filter(|a| a.is_active())
        .map(|a| a.public_ip)
        .collect();

    let current = generator::parse_lo_addresses(
        &run_capture("ip", &["-4", "-o", "addr", "show", "dev", "lo"]).await?,
    );
    let (add, remove) = generator::plan_addresses(&desired, &current, &pool_nets);

    for ip in &add {
        run_checked("ip", &["addr", "add", &format!("{ip}/32"), "dev", "lo"]).await?;
        tracing::info!(address = %ip, "hosting: address added to lo");
    }
    for net in &pool_nets {
        run_checked("ip", &["route", "replace", "blackhole", &net.to_string()]).await?;
    }
    let hosts = state.hosts();
    let mut proxy_served: Vec<(Ipv4Addr, u16)> = Vec::new();
    for host in hosts.iter().filter(|h| h.enabled) {
        let Some(ip) = host.bind_ip_v4.filter(|ip| !ip.is_unspecified()) else {
            continue;
        };
        proxy_served.push((ip, host.bind_port));
        if host.force_https || crate::acme::opens_port_80_for_acme(host) {
            proxy_served.push((ip, 80));
        }
    }
    let mut acl_sources: std::collections::HashMap<Uuid, Vec<Ipv4Net>> =
        std::collections::HashMap::new();
    let mut pass_logins: std::collections::HashMap<Uuid, Vec<Uuid>> =
        std::collections::HashMap::new();
    let mut v6 = generator::HostingV6 {
        internal: state.network().hosting_v6_internal_nets.clone(),
        ..Default::default()
    };
    for acl_id in allocations
        .iter()
        .filter(|a| a.is_active())
        .flat_map(|a| a.ports.iter().flat_map(|p| p.acl_ids.iter().copied()))
        .collect::<BTreeSet<Uuid>>()
    {
        let resolved = crate::db::resolve_acl_ids(state.db(), &[acl_id]).await?;
        if resolved.has_ip_allow_acl {
            if state.mobile_pass_enabled() && !resolved.firewall_mobile_login_lists.is_empty() {
                pass_logins.insert(acl_id, resolved.firewall_mobile_login_lists.clone());
            }
            let (mut nets, mut nets6) = (Vec::new(), Vec::new());
            for n in resolved.allow_ips {
                match n {
                    ipnet::IpNet::V4(v4) => nets.push(v4),
                    ipnet::IpNet::V6(v6) => nets6.push(v6),
                }
            }
            acl_sources.insert(acl_id, nets);
            v6.acl_sources.insert(acl_id, nets6);
        }
    }
    let index = state.block_index();
    let v4 = |nets: &[ipnet::IpNet]| -> Vec<Ipv4Net> {
        nets.iter()
            .filter_map(|n| match n {
                ipnet::IpNet::V4(v4) => Some(*v4),
                ipnet::IpNet::V6(_) => None,
            })
            .collect()
    };
    let only_v6 = |nets: &[ipnet::IpNet]| -> Vec<ipnet::Ipv6Net> {
        nets.iter()
            .filter_map(|n| match n {
                ipnet::IpNet::V6(v6) => Some(*v6),
                ipnet::IpNet::V4(_) => None,
            })
            .collect()
    };
    v6.global_blocks = only_v6(index.global_nets());
    let mut blocks = generator::HostingBlocks {
        global: v4(index.global_nets()),
        passes: pass_logins,
        ..Default::default()
    };
    for acl_id in allocations
        .iter()
        .filter(|a| a.is_active())
        .flat_map(|a| a.ports.iter().flat_map(|p| p.acl_ids.iter().copied()))
        .collect::<BTreeSet<Uuid>>()
    {
        let all = index.nets_for(&[acl_id]);
        let nets = v4(&all);
        if !nets.is_empty() {
            blocks.acl.insert(acl_id, nets);
        }
        let nets6 = only_v6(&all);
        if !nets6.is_empty() {
            v6.acl_blocks.insert(acl_id, nets6);
        }
    }
    // Recreating the table empties its pass sets; refill them under the
    // same lock as the apply (see `nftables::passes`).
    let ruleset =
        generator::generate_ruleset_full(&allocations, &proxy_served, &acl_sources, &blocks);
    let mut sets = crate::nftables::passes::lock().await;
    apply_ruleset(&ruleset).await?;
    sets.hosting = crate::nftables::passes::declared(&ruleset);
    crate::nftables::passes::refill(state, &sets).await;
    drop(sets);
    // IPv6 for pools with a cidr6 (an empty table when none have one). The
    // VM-facing interfaces are the ones holding an address in a pool's cidr6
    // (the proxy is ::1 there); isolation is matched on them.
    let prefixes6: Vec<ipnet::Ipv6Net> = pools.iter().filter_map(|p| p.cidr6).collect();
    let addr6 = if prefixes6.is_empty() {
        String::new()
    } else {
        run_capture("ip", &["-6", "-o", "addr", "show"]).await?
    };
    if !prefixes6.is_empty() {
        v6.vm_interfaces = generator::interfaces_holding(&addr6, &prefixes6);
    }
    // Routed /64s (pools with a routed6): every block of every pool address
    // gets a `proto 77` route -- via the VM's cidr6 address for an active
    // allocation, a blackhole otherwise -- and each open block (vm_mac set)
    // pins its VM's on-link address to that MAC.
    let dev_for = |net: ipnet::Ipv6Net| {
        generator::interfaces_holding(&addr6, &[net])
            .into_iter()
            .next()
    };
    let desired_routes = generator::desired_routes6(&allocations, &pools, dev_for);
    let blocks6 = generator::routed_blocks(&allocations, &pools);
    let desired_neigh = generator::desired_neighbours6(&blocks6, &desired_routes);
    let current_routes = generator::parse_routes6(
        &run_capture(
            "ip",
            &["-6", "route", "show", "proto", generator::ROUTE6_PROTO],
        )
        .await?,
    );
    // (1) Neighbour pins first: they only protect, never open anything. A
    // failure is reported, not fatal, and fails closed per block: a block
    // whose pin is not confirmed stays (or becomes) a blackhole.
    let current_neigh = match run_capture("ip", &["-6", "neigh", "show", "nud", "permanent"]).await
    {
        Ok(text) => Some(generator::parse_neighbours(&text)),
        Err(e) => {
            soft_errors.push(format!("reading neighbour entries: {e}"));
            None
        }
    };
    let (mut confirmed, to_pin) = generator::pins_to_apply(&desired_neigh, current_neigh.as_ref());
    for n in to_pin {
        match run_args(&generator::neigh6_replace_args(&n)).await {
            Ok(()) => {
                tracing::info!(address = %n.ip, mac = %n.mac, "hosting: VM neighbour entry pinned");
                confirmed.push(n);
            }
            Err(e) => soft_errors.push(format!(
                "pinning {} (its routed /64 stays blackholed): {e}",
                n.ip
            )),
        }
    }
    let gated = generator::gate_routes6(&desired_routes, &desired_neigh, &confirmed);
    let plan = generator::plan_routes6_phased(&gated, &current_routes);
    // (2) Close: no block may route to a VM once the ruleset that filters it
    // is gone (the forward chain is policy accept).
    for op in &plan.close {
        run_args(&op.args()).await?;
        tracing::info!(change = ?op, "hosting: routed /64 closed");
    }
    // (3) The ruleset.
    apply_ruleset(&generator::generate_ruleset_v6(&allocations, &pools, &v6)).await?;
    // (4) Open: routes to VMs whose rules are now loaded and pins confirmed.
    for op in &plan.open {
        run_args(&op.args()).await?;
        tracing::info!(change = ?op, "hosting: routed /64 opened");
    }
    // (5) Unpin stale entries (only when the table could be read).
    let unpin = match &current_neigh {
        Some(current) => generator::plan_neighbours6(&desired_neigh, current, &prefixes6).1,
        None => Vec::new(),
    };
    for (ip, dev) in &unpin {
        match run_args(&generator::neigh6_del_args(ip, dev)).await {
            Ok(()) => tracing::info!(address = %ip, "hosting: VM neighbour entry unpinned"),
            Err(e) => soft_errors.push(format!("unpinning {ip}: {e}")),
        }
    }
    EVER_APPLIED.store(true, Ordering::Relaxed);
    for ip in &remove {
        run_checked("ip", &["addr", "del", &format!("{ip}/32"), "dev", "lo"]).await?;
        tracing::info!(address = %ip, "hosting: address removed from lo");
    }

    tracing::info!(
        active = desired.len(),
        pools = pools.len(),
        "hosting ruleset applied"
    );
    for e in &soft_errors {
        tracing::error!(error = %e, "hosting sync step failed");
    }
    Ok(HostingStatus {
        last_sync_at: Some(Utc::now()),
        ok: soft_errors.is_empty(),
        error: (!soft_errors.is_empty()).then(|| soft_errors.join("; ")),
        active_allocations: desired.len(),
        inert: false,
    })
}

/// Runs an external program and returns its stdout; a non-zero exit becomes an error carrying stderr.
async fn run_capture(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new(program).args(args).output().await?;
    if !output.status.success() {
        anyhow::bail!(
            "`{program} {}` exited with {}: {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `ip` with owned arguments, discarding the output.
async fn run_args(args: &[String]) -> anyhow::Result<()> {
    run_checked("ip", &args.iter().map(String::as_str).collect::<Vec<_>>()).await
}

/// Like `run_capture` but discards the output.
async fn run_checked(program: &str, args: &[&str]) -> anyhow::Result<()> {
    run_capture(program, args).await.map(|_| ())
}

/// Loads the hosting ruleset into nftables by piping it to `nft -f -`.
async fn apply_ruleset(ruleset: &str) -> anyhow::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(ruleset.as_bytes()).await?;
    }
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        anyhow::bail!(
            "nft -f - (hosting) exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// One line of an allocation check: name, pass/fail and detail.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckItem {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Result of checking one allocation (public address bound, firewall rules present, VM answers ping, ...).
#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub id: Uuid,
    pub public_ip: Ipv4Addr,
    pub vm_ip: Option<Ipv4Addr>,
    pub state: &'static str,
    /// True only for an active allocation whose every check passed.
    pub ok: bool,
    pub checks: Vec<CheckItem>,
}

/// Small constructor for `CheckItem`.
fn item(name: &'static str, ok: bool, detail: impl Into<String>) -> CheckItem {
    CheckItem {
        name,
        ok,
        detail: detail.into(),
    }
}

/// The routed-`/64` part of an allocation check, for a pool with a `routed6`.
pub struct RouteCheck<'a> {
    /// `(block, via)`; `None` when the pool has a `routed6` but this
    /// allocation gets no block (it would overlap a pool's `cidr6`).
    pub block: Option<(ipnet::Ipv6Net, std::net::Ipv6Addr)>,
    /// True when the allocation has a `vm_mac`; without one the block is
    /// routed but closed.
    pub open: bool,
    /// Output of `ip -6 route show proto 77`, or why it could not be read.
    pub routes: Result<&'a str, &'a str>,
}

/// Judges the live host state for one allocation. `lo` is the output of
/// `ip -4 -o addr show dev lo`, `ruleset` that of `nft list table ip
/// rust_proxy_hosting`; either is an error string when it could not be read.
/// `route` is present when the allocation's pool has a `routed6`.
pub fn evaluate_check(
    a: &Allocation,
    lo: Result<&str, &str>,
    ruleset: Result<&str, &str>,
    ping: Option<bool>,
    route: Option<RouteCheck<'_>>,
) -> Vec<CheckItem> {
    let Some(vm) = a.vm_ip.filter(|_| a.is_active()) else {
        return vec![item(
            "active",
            false,
            format!("allocation is {}: nothing is forwarded", a.state()),
        )];
    };
    let public = a.public_ip;
    let mut out = vec![item("active", true, "enabled with a VM address")];

    out.push(match lo {
        Ok(text) if generator::parse_lo_addresses(text).contains(&public) => {
            item("address_on_lo", true, format!("{public}/32 is on lo"))
        }
        Ok(_) => item(
            "address_on_lo",
            false,
            format!("{public}/32 is not on lo -- sync has not applied it"),
        ),
        Err(e) => item("address_on_lo", false, format!("could not read lo: {e}")),
    });

    let line_has = |text: &str, parts: &[String]| {
        text.lines()
            .any(|l| parts.iter().all(|p| l.contains(p.as_str())))
    };
    match ruleset {
        Ok(text) => {
            let dnat = line_has(
                text,
                &[format!("ip daddr {public}"), format!("dnat to {vm}")],
            );
            out.push(item(
                "dnat_rule",
                dnat,
                if dnat {
                    format!("{public} -> {vm}")
                } else {
                    format!("no DNAT {public} -> {vm} in table {}", generator::TABLE)
                },
            ));
            let snat = line_has(
                text,
                &[format!("ip saddr {vm}"), format!("snat to {public}")],
            );
            out.push(item(
                "snat_rule",
                snat,
                if snat {
                    format!("{vm} egresses as {public}")
                } else {
                    format!("no SNAT {vm} -> {public} in table {}", generator::TABLE)
                },
            ));
        }
        Err(e) => {
            for name in ["dnat_rule", "snat_rule"] {
                out.push(item(
                    name,
                    false,
                    format!("could not read table {}: {e}", generator::TABLE),
                ));
            }
        }
    }

    if let Some(route) = route {
        out.push(match (route.block, route.routes) {
            (None, _) => item(
                "routed6_route",
                false,
                "no routed /64: this address's block would overlap a pool's cidr6",
            ),
            (Some((block, via)), Ok(text)) => {
                let found = generator::parse_routes6(text)
                    .iter()
                    .any(|r| r.dst == block && r.via == Some(via));
                if found && route.open {
                    item("routed6_route", true, format!("{block} routed via {via}"))
                } else if found {
                    item(
                        "routed6_route",
                        false,
                        format!("{block} is routed via {via} but closed: set vm_mac to open it"),
                    )
                } else {
                    item(
                        "routed6_route",
                        false,
                        format!("no route {block} via {via} -- sync has not applied it"),
                    )
                }
            }
            (Some(_), Err(e)) => item(
                "routed6_route",
                false,
                format!("could not read IPv6 routes: {e}"),
            ),
        });
    }

    out.push(match ping {
        Some(true) => item("vm_reachable", true, format!("{vm} answers ping")),
        Some(false) => item(
            "vm_reachable",
            false,
            format!("{vm} did not answer ping (VM down, or blocks ICMP)"),
        ),
        None => item("vm_reachable", false, "ping could not be run"),
    });
    out
}

/// Sends a single ping (2 s wait, 5 s overall). `None` if ping couldn't be run, otherwise whether the VM replied.
async fn ping_once(ip: Ipv4Addr) -> Option<bool> {
    let run = Command::new("ping")
        .args(["-n", "-c", "1", "-W", "2", &ip.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match tokio::time::timeout(Duration::from_secs(5), run).await {
        Ok(Ok(status)) => Some(status.success()),
        _ => None,
    }
}

/// Inspects the live host for one allocation. Read-only: runs `ip`, `nft
/// list` and a single ping, changes nothing.
pub async fn check_allocation(a: &Allocation, pools: &[model::HostingPool]) -> CheckReport {
    let pool = pools.iter().find(|p| p.name == a.pool);
    let has_routed6 = pool.is_some_and(|p| p.routed6.is_some() && p.cidr6.is_some());
    let checks = if a.is_active() {
        let lo = run_capture("ip", &["-4", "-o", "addr", "show", "dev", "lo"]).await;
        let rules = run_capture("nft", &["list", "table", "ip", generator::TABLE]).await;
        let ping = match a.vm_ip {
            Some(vm) => ping_once(vm).await,
            None => None,
        };
        let routes = if has_routed6 {
            Some(
                run_capture(
                    "ip",
                    &["-6", "route", "show", "proto", generator::ROUTE6_PROTO],
                )
                .await
                .map_err(|e| e.to_string()),
            )
        } else {
            None
        };
        let lo = lo.as_deref().map_err(|e| e.to_string());
        let rules = rules.as_deref().map_err(|e| e.to_string());
        let route = match (pool, &routes) {
            (Some(p), Some(r)) => Some(RouteCheck {
                block: model::routed_block6(p, pools, a).zip(model::vm_ip6(p, a)),
                open: a.vm_mac.is_some(),
                routes: r.as_deref().map_err(String::as_str),
            }),
            _ => None,
        };
        evaluate_check(
            a,
            lo.as_deref().map_err(String::as_str),
            rules.as_deref().map_err(String::as_str),
            ping,
            route,
        )
    } else {
        evaluate_check(a, Ok(""), Ok(""), None, None)
    };
    CheckReport {
        id: a.id,
        public_ip: a.public_ip,
        vm_ip: a.vm_ip,
        state: a.state(),
        ok: a.is_active() && checks.iter().all(|c| c.ok),
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ForwardMode;

    fn active() -> Allocation {
        Allocation {
            id: Uuid::new_v4(),
            pool: "standard".into(),
            public_ip: "203.0.113.226".parse().unwrap(),
            name: "web".into(),
            customer: String::new(),
            notes: String::new(),
            vm_ip: Some("172.16.63.2".parse().unwrap()),
            vm_id: None,
            vm_mac: None,
            forward: ForwardMode::All,
            ports: vec![],
            enabled: true,
            created_at: Utc::now(),
        }
    }

    const LO: &str =
        "1: lo    inet 127.0.0.1/8 scope host lo\n1: lo    inet 203.0.113.226/32 scope global lo";

    #[test]
    fn healthy_allocation_passes_every_check() {
        let a = active();
        let rules = generator::generate_ruleset(std::slice::from_ref(&a));
        let checks = evaluate_check(&a, Ok(LO), Ok(&rules), Some(true), None);
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
        assert_eq!(checks.len(), 5);
    }

    #[test]
    fn missing_pieces_are_reported_individually() {
        let a = active();
        let checks = evaluate_check(
            &a,
            Ok("1: lo inet 127.0.0.1/8"),
            Ok("table ip x {}"),
            Some(false),
            None,
        );
        let failed: Vec<_> = checks.iter().filter(|c| !c.ok).map(|c| c.name).collect();
        assert_eq!(
            failed,
            ["address_on_lo", "dnat_rule", "snat_rule", "vm_reachable"]
        );
        let checks = evaluate_check(&a, Err("boom"), Err("denied"), None, None);
        assert_eq!(checks.iter().filter(|c| !c.ok).count(), 5 - 1);
    }

    #[test]
    fn inactive_allocation_is_one_failed_check() {
        let mut a = active();
        a.vm_ip = None;
        let checks = evaluate_check(&a, Ok(""), Ok(""), None, None);
        assert_eq!(checks.len(), 1);
        assert!(!checks[0].ok);
        assert!(checks[0].detail.contains("reserved"));
    }

    #[test]
    fn routed_block_route_is_its_own_check_line() {
        let a = active();
        let rules = generator::generate_ruleset(std::slice::from_ref(&a));
        let block: ipnet::Ipv6Net = "2001:db8:1:226::/64".parse().unwrap();
        let via: std::net::Ipv6Addr = "2001:db8:1:241::226".parse().unwrap();
        let routes =
            "2001:db8:1:226::/64 via 2001:db8:1:241::226 dev eth1 metric 1024 pref medium\n";
        let run = |block, routes| {
            evaluate_check(
                &a,
                Ok(LO),
                Ok(&rules),
                Some(true),
                Some(RouteCheck {
                    block,
                    routes,
                    open: true,
                }),
            )
        };
        let checks = run(Some((block, via)), Ok(routes));
        assert_eq!(checks.len(), 6);
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
        let route = |checks: &[CheckItem]| {
            checks
                .iter()
                .find(|c| c.name == "routed6_route")
                .cloned()
                .unwrap()
        };
        assert!(!route(&run(Some((block, via)), Ok(""))).ok);
        let other_via = "2001:db8:1:226::/64 via 2001:db8:1:241::227 dev eth1\n";
        assert!(!route(&run(Some((block, via)), Ok(other_via))).ok);
        assert!(!route(&run(Some((block, via)), Err("denied"))).ok);
        let closed = evaluate_check(
            &a,
            Ok(LO),
            Ok(&rules),
            Some(true),
            Some(RouteCheck {
                block: Some((block, via)),
                routes: Ok(routes),
                open: false,
            }),
        );
        let closed = route(&closed);
        assert!(!closed.ok && closed.detail.contains("vm_mac"), "{closed:?}");
        let clash = route(&run(None, Ok(routes)));
        assert!(!clash.ok && clash.detail.contains("overlap"), "{clash:?}");
    }
}
