# Changelog

## [26.12.24.2005] - 2026-12-24

- **Request smuggling: a repeated `chunked` is no longer passed upstream.**
  `Transfer-Encoding: chunked, chunked` (or two `chunked` headers) was
  forwarded as sent while the body was re-chunked once, so a backend that
  reads the list literally could frame the body differently from the proxy.
  The header sent upstream is now any other codings plus one final
  `chunked`; a plain `chunked` request is unchanged.
- **58 end-to-end request-smuggling tests** against a raw backend, covering
  the cases behind Pingora's 2026 advisories (CVE-2026-2833 Upgrade with a
  pipelined request, CVE-2026-2835 HTTP/1.0 and Transfer-Encoding /
  Content-Length framing) plus HTTP/2 to HTTP/1.1 length mismatches and
  pooled-connection reuse. CVE-2026-2836 (cache key) does not apply: no cache.

## [26.12.24.1955] - 2026-12-24

- **Security updates; `cargo audit` reports no vulnerabilities.** The
  bundled SQLite moves to 3.54 (libsqlite3-sys 0.40, through sqlx 0.9), fixing
  CVE-2026-119375 (stale page-cache memory read from a crafted database and
  `-wal` pair). serde_json moves to 1.0.157 (RUSTSEC-2026-0649, -0650,
  -0659: unchecked RawValue, stack overflow on deeply nested input) and
  cookie to 0.18.3 (CVE-2026-140014). The unused `rsa` crate is no longer in
  the lock file, and yanked serde and pin-project-lite versions are replaced.
  sqlx no longer pulls in its own TLS stack (RustProxy's database is local
  SQLite only). Opening real databases from both production proxies was
  checked with the new build before release.

## [26.12.23.1015] - 2026-12-23

- **Hosting: neighbour-pin failures fail closed per routed /64.** Sync now
  pins VM neighbour entries first, and a block whose pin is not confirmed
  this sync (already correct in the neighbour table, or `ip -6 neigh
  replace` succeeded) is not routed to its VM: a new one is not opened, an
  installed one becomes a blackhole before the ruleset is reloaded. If the
  neighbour table cannot be read, every pin is attempted and only
  successes count. Other blocks are unaffected; the failure is reported in
  the hosting status.

## [26.12.23.1000] - 2026-12-23

- **Hosting: safe teardown order for routed /64s.** A sync now closes
  blocks (route to blackhole, or deleted) before it loads the IPv6 ruleset,
  and opens them (blackhole to a route via the VM) only after, so a block
  never routes to a VM while the rules no longer filter it. A next-hop
  change goes through a blackhole first. Neighbour pins/unpins that fail
  are reported in the hosting status without stopping the route steps.
- **Hosting: `vm_mac` also binds the VM's own addresses.** With a `vm_mac`
  set, the VM's on-link IPv6 address (and its routed /64, if any) is a
  valid source only in frames from that MAC, in pools with or without
  `routed6`; its private IPv4 address likewise (`ip saddr <vm_ip> ether
  saddr != <mac> drop` in the hosting forward chain). Without `vm_mac`
  nothing changes.

## [26.12.23.0900] - 2026-12-23

- **Hosting: a routed IPv6 /64 per VM.** A pool can now have a `routed6`
  base (a /48 to /52) next to its on-link `cidr6`. Each pool address's /64
  is numbered by its last octet (base 2001:db8:1::/52, address .228 ->
  2001:db8:1:228::/64). An active allocation's block is routed via its VM's
  `cidr6` address (`ip -6 route ... proto 77`); every other block of the
  pool is blackholed, so it never loops back out the default route. Stale
  `proto 77` routes (either kind) are removed; no other route is touched.
  The base itself never appears in a firewall rule: only the cidr6s and the
  allocated /64s do.
- **A block opens only with the allocation's new `vm_mac`** (operator-set,
  unicast, unique). Then the VM's inbound port policy covers its block, the
  block is a valid source only in frames from that MAC, and the VM's
  on-link address is pinned to it (`ip -6 neigh replace ... nud permanent`;
  stale permanent entries inside a pool cidr6 are removed). Without
  `vm_mac` the block is routed but closed. A block that would overlap any
  pool's `cidr6` is not used. Shown in the pool/allocation API and UI,
  build details (`provision.routed6`) and the allocation check
  (`routed6_route`).
- IPv6 nft sets are now aggregated, so overlapping members (for example
  operator internal ranges containing a pool prefix) can no longer make nft
  reject the table.
- DB: new nullable columns `hosting_pools.routed6` and
  `hosting_allocations.vm_mac` (additive ALTER TABLE).
- Web UI: the pool editor now shows and keeps `cidr6` (saving a pool from the
  UI used to clear it).

## [26.12.12.1810] - 2026-12-12

- Code comments added across the codebase and the web UI, so the code is easier to follow. No behaviour change.
- Comments, docs and UI examples no longer name a particular network; examples use documentation addresses (192.0.2.x) and example.com.

## [26.11.23.1837] - 2026-11-23

- Versions are now the release's date and time (YY.MM.DD.hhmm), shown in the web UI, /api/version, health and metrics. Packages use the Cargo form (26.1123.1837), which sorts above 0.9.2, so apt upgrades as usual.

## [0.9.2] - 2026-11-22

- **Security (HTTP/3): QUIC handshakes in progress are really capped now.**
  0.9.1's cap (`max_incoming`) only counted connections waiting to be picked
  up; once picked up, a handshake no longer counted, so they were unbounded.
  Each listener now counts its own (at most 2048 at once, then refused), and
  past half of that a client whose address isn't proven must prove it first
  with a stateless QUIC Retry, so forged packets cost nothing. Test:
  `handshakes_are_capped_and_unproven_addresses_retry_once_busy`.
  File: `src/proxy/quic.rs`.

## [0.9.1] - 2026-11-22

- **Security (HTTP/3): forged UDP can no longer use up a visitor's connection
  slots.** A QUIC connection took a per-client slot (shared with HTTPS) on its
  first packet, whose source address can be forged, and held it through the
  handshake (up to 10 s). The slot is now taken only after the handshake,
  which proves the address; unfinished handshakes are capped at 2048 per
  listener. Found by review before anyone relied on it (0.9.0 was live for
  under an hour). Test:
  `the_connection_limit_is_charged_after_the_handshake_proves_the_address`.
  File: `src/proxy/quic.rs`.

## [0.9.0] - 2026-11-22

- **HTTP/3.** With `http3 = true` under `[network]`, every HTTPS listener on
  a specific address also serves HTTP/3 (QUIC over UDP, `quinn` + `h3`,
  rustls with ring as before), advertised with `Alt-Svc: h3=":443"; ma=86400`.
  Each QUIC connection is bridged over an in-memory HTTP/2 link into the same
  `handle_https_request` the TCP listener uses, so access lists, logins, rate
  limits, the per-client connection cap, global blocks, SIEM logging and
  forwarding are shared, not duplicated. Client-certificate sites stay on
  HTTPS (closed after the QUIC handshake, never advertised). The firewall
  opens UDP on each HTTPS host's port while it's on. Off by default.
  Tests: `a_request_over_http3_reaches_the_backend_through_the_shared_path`,
  `a_client_certificate_host_is_sent_back_to_https`,
  `alt_svc_is_only_added_when_allowed_and_absent`,
  `http3_opens_the_https_port_for_udp_only_when_on`.
  Files: `src/proxy/quic.rs` (new), `src/proxy/mod.rs`,
  `src/nftables/generator.rs`, `src/nftables/mod.rs`, `src/config.rs`.
- Encrypted Client Hello (ECH) is not included: rustls has no server-side ECH
  yet (rustls issue #1980); it will follow when it does.

## [0.8.3] - 2026-11-10

- Dependency updates (security sweep 2026-11-10): `cargo update`; tests pass.

## [0.8.2] - 2026-11-10

- **Security: a site whose only access list is a client-certificate list
  now refuses visitors without an allowed certificate.** The gate only
  denied when the site also had an IP-allow or login list; with just a
  client-cert list, a request with no certificate (or one not on the list)
  fell through and was served (fail open). It now gets a 403 and a
  `acl_client_cert_denied` SIEM event. Found on a new static landing page
  (a client-cert-only portal) before it held anything sensitive; no other live site
  had only a client-cert list. Test:
  `a_client_cert_only_host_refuses_a_request_without_a_certificate`.
  File: `src/proxy/mod.rs`.

## [0.8.1] - 2026-11-10

- **Fix: adding a second DNS credential no longer breaks existing renewals.**
  With exactly one credential, sites and standalone (wildcard) certificates
  that name none use it implicitly; a second credential left them
  ambiguous, and each one's next renewal would have failed with "multiple
  are configured". Creating the second credential now first pins every such
  site and standalone certificate to the existing one. Found when the RFC
  2136 credential was added on the live proxy (24 sites, 4 wildcard certs,
  pinned by hand there). Test:
  `a_second_dns_credential_pins_hosts_that_used_the_first_implicitly`.
  Files: `src/api/routes.rs`, `src/db.rs`.

## [0.8.0] - 2026-11-10

- **New dns-01 provider: RFC 2136 (your own DNS server).** Certificates can
  now be issued for zones you host yourself on Knot, BIND, PowerDNS or any
  server that accepts TSIG-signed DNS UPDATE (RFC 2136, RFC 8945). The
  credential is five fields in the admin UI: server, TSIG key name,
  algorithm (hmac-sha256/384/512), secret, and an optional zone (otherwise
  found from the server's SOA). Updates go over TCP, are signed, and the
  server's signed reply is verified before a success is believed, so a
  forged answer can't fake one. No new dependencies (HMAC from `ring`).
  Tested live against Knot 3.4 with a key limited to `_acme-challenge` TXT
  records. Files: `src/acme/dns01/rfc2136.rs` (new), `src/acme/dns01/mod.rs`,
  `src/config.rs`, `src/db.rs`, `web/index.html`, `docs/configuration.md`.

## [0.7.2] - 2026-11-02

- **Security: the client-IP header no longer reaches the backend after a
  duplicated or invalid value from a trusted proxy (review RP-8).** 0.7.1
  refused to believe such a header for its own checks but still forwarded
  it untouched whenever the connection came from a trusted proxy, so a
  backend reading `CF-Connecting-IP` itself got the visitor's forged first
  copy. Now every copy is removed and one value is put back only when the
  address really came from a trusted proxy's single valid header. The
  forwarded header is therefore absent or exactly the address RustProxy
  used. `X-Forwarded-For` was already seeded with the resolved address
  and is unchanged. New request-level test
  `forwarded_client_ip_header_is_absent_or_the_resolved_address` (records
  what a fake backend receives; fails on 0.7.1 with both forged values
  forwarded). Files: `src/proxy/mod.rs` (`client_ip_from_header`,
  `sanitize_client_ip_header`), `docs/configuration.md`.

## [0.7.1] - 2026-11-02

- **Client-IP header hardening (follow-up to 0.7.0's trusted proxies).**
  The header is refused (the proxy's own address is used) when a request
  carries it more than once, since a proxy that appends rather than
  overwrites would leave the visitor's own copy first. It is also removed
  from every request that did not come from a trusted proxy, so a backend
  that reads `CF-Connecting-IP` itself can no longer be handed a value a
  visitor made up. Found by a security review of 0.7.0. File:
  `src/proxy/mod.rs`.

## [0.7.0] - 2026-11-02

Review items RP-1, RP-3, RP-6, RP-7:

- **Upstream keep-alive (RP-1).** Connections to a site's backend are now
  reused instead of opening a new TCP (and TLS) connection for every
  request. Pooled per backend address, TLS mode, verification setting and
  upstream `host:port`, so nothing is shared across those; WebSocket
  upgrades always get their own connection. A connection returns to the
  pool only after its response body is fully read, and is dropped after
  `network.upstream_keepalive_seconds` idle (default 4; `0` turns pooling
  off). A pooled connection the backend already closed is retried once on
  a new one, only when hyper reports none of the request was written.
  Bounded at 16 idle per backend and 256 in total. New metrics:
  `rustproxy_upstream_connects_total`, `_reuses_total`,
  `_stale_retries_total` and the `rustproxy_upstream_idle_connections`
  gauge. Measured by a new connection-count test: 20 sequential requests
  open 20 backend connections without the pool and at most 2 with it.
  Files: `src/proxy/pool.rs` (new), `src/proxy/http.rs`, `src/state.rs`,
  `src/config.rs`, `src/api/metrics.rs`.
- **ACL lookups cached (RP-3).** The per-request access-list queries are
  now served from a cache that every ACL write invalidates as soon as it
  finishes, so a revoked IP entry or login stops working on the very next
  request. A 2 s limit covers changes made to the database by another
  program. A lookup that overlaps a write is not cached. New test checks
  that a deleted allow entry stops matching immediately. File: `src/db.rs`.
- **Trusted proxies (RP-6).** New `network.trusted_proxies` and
  `network.client_ip_header` (default `CF-Connecting-IP`): behind a
  Cloudflare tunnel or load balancer, IP allow/block lists, mobile passes,
  rate limits and logs now see the real visitor. The header is read only
  from a listed proxy address and must be a single IP; from anyone else it
  is ignored. Without any trusted proxy, requests from loopback log a
  one-time warning. Both settings are on the Server settings page.
- **UDP passthrough session table (RP-7).** A plain mutex replaces the
  async one, and it is no longer held while a new session's upstream
  socket is bound and connected. Lookups were already uncontended (one
  receive loop per rule), so sharding would not help; this removes an
  async lock from every datagram. Structural, not benchmarked.

## [0.6.6] - 2026-11-02

Per-request overhead (review items RP-4, RP-2, RP-5; structural fixes, not
benchmarked -- there is no load harness yet):

- **`TCP_NODELAY` on proxied sockets.** Accepted client connections (HTTPS,
  HTTP redirect, TCP passthrough) and upstream connections now disable
  Nagle, which with delayed ACK could add tens of milliseconds to small
  request/response exchanges. Files: `src/proxy/mod.rs`,
  `src/proxy/passthrough.rs`, `src/proxy/connect.rs`.
- **Path-rewrite regexes are compiled once.** A site's rewrite pattern was
  compiled on every request; compiled patterns are now cached by their text
  (bounded; a changed pattern is a new entry, an invalid one stays a no-op).
- **No allocation in host matching.** `host_bind_ips`/`port_rule_bind_ips`
  return an iterator over at most two addresses instead of a `Vec`; they run
  once per site on every host lookup.

## [0.6.5] - 2026-11-02

- **Provisioning includes IPv6.** For a pool with a `cidr6`, an
  allocation's `provision` now has `ip6` (the VM's address with prefix
  length), `gateway6` (the proxy, `::1` in the prefix), and `ipconfig0`
  gains `,ip6=...,gw6=...`, so a cloud-init VM built from it comes up
  dual-stack with no extra steps. File: `src/api/hosting.rs`.

## [0.6.4] - 2026-11-02

- **IPv6 hosting hardening (review of 0.6.3, before any pool used it).**
  A VM's isolation is now matched on the VM-facing interfaces too (found
  from where the pools' `cidr6` is on-link), so a VM cannot reach the proxy
  or slip past the rules by forging its source address, and anything from
  those interfaces with a source outside the pools is dropped. Only active
  allocations may start outbound IPv6 connections (a disabled one loses
  egress, as its IPv4 NAT does). Block lists are applied before the
  established-connection accept, as in the IPv4 table. `cidr6` is limited
  to /64-/112 and a VM address outside its prefix is never produced.

## [0.6.3] - 2026-11-02

- **IPv6 for hosted VMs.** A hosting pool can now carry an IPv6 prefix
  (`cidr6`, a /64 to /120 routed to this host and on-link on the VM
  network, with the proxy as `::1`). Each VM gets a real IPv6 address with
  no NAT: the prefix plus the last octet of its public IPv4 address, so
  `.226` becomes `<prefix>::226`. A generated `ip6 rust_proxy_hosting6`
  table applies the same policy as IPv4: only allocated ports reach the VM
  (with the same remaps, ACL sources and block lists), everything else to
  the prefix is dropped, and VMs cannot open connections to the proxy, to
  unique-local or link-local space, to other hosting prefixes, or to the
  ranges in the new `network.hosting_v6_internal_nets` setting. Mobile
  passes stay IPv4-only, so a port reachable only through a pass is closed
  over IPv6. Files: `src/hosting/model.rs`, `src/hosting/generator.rs`,
  `src/hosting/mod.rs`, `src/api/hosting.rs`, `src/config.rs`, `src/db.rs`
  (additive `cidr6` column).

## [0.6.2] - 2026-10-30

- **IPv6 works on the proxy host.** The generated firewall dropped all
  inbound ICMPv6, including neighbour discovery, so a host with an IPv6
  address couldn't be reached even by its own router. It now accepts the
  ICMPv6 that IPv6 needs: neighbour and router discovery, MLD queries,
  echo requests, and the error messages, including packet-too-big (IPv6
  routers never fragment). File: `src/nftables/generator.rs`.

## [0.6.1] - 2026-10-27

- **Security: TLS library update.** rustls 0.23.46 fixes four advisories
  (RUSTSEC-2026-0346 to 0349): secrets visible in debug output, data sent
  to the wrong server after an Encrypted Client Hello rejection, up to
  1 GiB allocated while decompressing a certificate before authentication,
  and an unauthenticated ServerHello weakening later key exchanges.
  rustls-webpki and webpki-roots are updated so distrusted intermediate and
  root certificates are refused (RUSTSEC-2026-0381, 0382).
- **Security: XML parsing for the Namecheap and Route53 DNS providers.**
  quick-xml 0.42 removes a quadratic-time and an unbounded-memory problem
  with hostile XML (RUSTSEC-2026-0194, 0195). A reply cut off part way
  through no longer hangs the parser, and characters such as `&` in a
  provider's error message are kept.

## [0.6.0] - 2026-10-27

- **Firewall changes are shown before they are saved.** Saving a site,
  adding or deleting a port rule, or changing the admin port settings now
  previews the firewall first: the lines that would be added and removed,
  and a clear warning (with **Save anyway**) if the change would lock you
  out of the admin page. A save that leaves the firewall unchanged goes
  straight through. Firewall settings and Overview show whether the last
  firewall update worked.
- **Site types.** Add site starts with a choice of **Web app**,
  **Redirect**, **Static files** or **Maintenance / 404**, and the form
  shows only that type's fields. Switching type keeps what you typed.
  Maintenance starts with a ready-made 503 page.
- **Plainer labels and help.** "Send traffic to (upstream)", "Server
  address", "Auto-SSL (ACME)", "Who can visit", "Block malicious requests",
  "What blocked visitors see" and so on. Each section has a ⓘ link and each
  page a **Guide** button to the matching RustProxy wiki page.
- **Copy a site** from its row, and **sort sites by certificate expiry**.
- **Renew now** on the Certificates page for Auto-SSL certificates
  (`POST /api/certs/renew`), plus a **Managed by** column (Auto-SSL or
  Uploaded). The list is sorted soonest-to-expire first.
- **Plain-language errors.** Common failures (firewall update, Auto-SSL DNS
  or web check, an unreachable server, a lost connection to RustProxy)
  start with what went wrong and what to check, then the technical detail.
- **Phones:** the top bar no longer makes pages wider than the screen.
- **Mobile passes can open port rules too.** An IP allow list that accepts
  mobile passes has a new option, **Also open port rules and hosted
  ports** (off by default). With it on, every port rule and hosted VM port
  that uses the list (SSH, for example) also accepts a phone holding a
  pass, from its current IP only. The IP is kept in an nftables set whose
  entries expire with the 90-second pass, and it is removed at once when
  the phone signs out or its IP changes. Connections a pass let in (an
  open SSH session, say) are cut when the pass ends, not just new ones.

## [0.5.0] - 2026-10-27

- **Every setting in the admin UI.** System > Server shows everything in
  `config.toml` (network, admin UI, certificates, the identity forward
  token) and lets the primary admin change it. Changes are checked before
  saving, comments in the file are kept, and the previous file is saved
  as `config.toml.bak`. **Restart RustProxy** applies them after a
  passing pre-flight, and **Run pre-flight** and **Back up database now**
  replace the command-line steps. A setting that `config.toml` overrides
  on another page (admin allowed addresses, expose admin port, ACME
  contact email, SIEM) can be moved back to that page in one click.
  Packaging makes `/etc/rust-proxy` writable by the service, and the unit
  restarts on exit code 75.

- **Security: a port rule description or host domain could inject
  firewall rules.** Both were written into the nftables ruleset as
  comments, and a line break in the text turned the rest of it into live
  rules. Anyone who could edit hosts or port rules (Admin or Operator)
  could open ports or reach tables outside RustProxy's own. Comment text
  is now flattened to one printable line, domains must use hostname
  characters, and descriptions must be a single line.

- **Health check.** `GET /healthz` on the admin port reports database,
  firewall, certificate expiry, disk space, file descriptors and hosting,
  with `200` or `503`. See Deployment.

- **`rust-proxy check` before an upgrade.** Runs the new binary against
  the live config and a snapshot of the database, and validates the
  firewall ruleset with `nft -c`, without changing anything.

- **Firewall preview.** `GET /api/firewall/preview` shows what the next
  apply would change; `POST` previews a change before you make it and
  warns if it would lock you out of the admin port.

- **Protection against connection floods.** A client can hold at most
  `max_connections_per_ip` connections (default 256, per /64 for IPv6).
  A TLS handshake must finish within 10 seconds, HTTP/1 request headers
  within 30, and idle HTTP/2 connections are pinged and dropped if they
  stop answering. Before this, a client could open connections and send
  nothing, holding them open indefinitely.

- **Per-site rate limit.** New `rate_limit_per_minute` host setting
  ("Requests per minute, per visitor" in the UI) answers `429` with
  `Retry-After` over the limit. Off by default.

- **TCP and UDP port rules survive "too many open files".** A TCP
  passthrough listener used to stop for good on an accept error until its
  rule changed; it now waits briefly and carries on. UDP sessions are
  capped per client and overall, and a session from an address that
  never gets a reply expires after 2 minutes.

- **Static sites stream files from disk** instead of loading each whole
  file into memory per request.

- **Mobile passes end within 90 seconds, not 10 minutes.** Each check-in
  now lasts 90 seconds and the app (0.2.0) checks in about every 30
  seconds, so a phone that goes offline, is closed, or whose public IP
  changes underneath it is dropped almost at once. Switching the app off
  still ends the pass immediately, and a new IP still replaces the old
  one on the spot. Update the app to 0.2.0 first: 0.1.0 checks in only
  every 4 minutes and its pass would lapse between check-ins.

- **Mobile passes: get past IP allow lists from your phone.** An IP allow
  list can now accept "mobile pass logins" from a login list. The new
  RustProxy Mobile Pass app signs in with one of those logins, and while
  its switch is on, the phone's current IP counts as inside the list, so a
  site locked to the home or office network still works from cellular.
  Each check-in lasts 10 minutes and replaces the phone's previous IP;
  passes live in memory only, so no history of addresses is kept.
  Switching the app off ends the pass at once. Off until turned on under
  Network > Mobile passes, which also lists the phones holding a pass.
  Wrong passwords are rate-limited per address and reported to the SIEM.

## [0.4.2] - 2026-10-22

- **Large uploads from HTTP/2 clients reach the upstream again.** The
  upstream always speaks HTTP/1.1, but a request from an HTTP/2 client
  was forwarded still marked HTTP/2. When it had no Content-Length (git
  sends large pushes that way) it went out with no body framing, which
  HTTP/1.1 reads as an empty body: a 40 MB git push reached GitLab as 483
  bytes and failed with a 500. Forwarded requests are now always sent as
  HTTP/1.1, so the body is streamed chunked.

- **Upstream connects give up after 3 seconds and retry.** Each proxied
  request (and each TCP passthrough session) opens its own upstream
  connection, and a connection attempt that got no answer used to wait
  for the kernel's full SYN retry cycle, about two minutes, so the
  visitor's page hung that long. Now an attempt that hasn't connected
  within 3 seconds is abandoned and retried on a new socket, up to 3
  attempts. A refused connection still fails at once.

## [0.4.1] - 2026-10-22

- **Port translation for hosted VMs.** A forwarded port on a hosting
  allocation can set `vm_port` to DNAT to a different port on the VM (public
  443 to VM 11443). The Hosting drawer has a "VM port" field per port entry.
  Entries without it behave as before.

## [0.4.0] - 2026-10-15

- **IP and ASN block lists.** New access list type `ip_block` (deny) that
  takes single IPs, CIDRs and AS numbers (`AS13238`). An ASN expands to every
  prefix it announces, fetched from RIPEstat, cached in the database,
  refreshed daily, and kept at the last good copy if a refresh fails. A list
  selected on a site blocks that site (403, logged as an `ip_blocked` denied
  event) before any allow, login or client-certificate check; a list marked
  global (`PUT /api/acls/:id/global`) is dropped at accept time on every
  HTTPS and port-80 listener. Matching uses an in-memory index, so there is no
  per-request database work. The firewall layer enforces them too: global
  lists are dropped ahead of every accept rule in the `inet rust_proxy` input
  chain (raw TCP/UDP passthrough, SSH, the admin port, established flows
  included; loopback exempt) and in front of hosted VMs; a list selected on a
  port rule or on a hosted VM's forwarded port drops just that traffic. The
  ruleset is rewritten only when the resolved prefixes actually change.

- **Organization lock for client certificates.** New System, Client
  certificates card "Require my organization" (`required_org_id` on
  `PUT /api/trustbridge`; an empty string removes it). When set, only client
  certificates whose organization id matches are honored anywhere: ACL
  matching, the identity headers passed to backends, and admin certificate
  login. Older CN-only certificates and certificates from other
  organizations are treated as if no certificate was presented (sites fall
  back to their login page). Unset keeps the previous CN-only behavior.

- **TrustBridge client certificates from the admin UI, and org identity on
  client certs.** New System, Client certificates page (and
  `GET/PUT /api/trustbridge`, `GET/POST /api/trustbridge/certs`,
  `POST /api/trustbridge/certs/:serial/revoke`) to connect to a TrustBridge
  organization (URL defaults to `https://pki.jpps.us`, https only except
  loopback; the org token is write-only and never returned), see the org's
  tier and usage, list certificates, issue one (the key and `.p12` are shown
  once, never stored) and revoke one (the OCSP verdict cache is cleared so a
  revoke takes effect immediately). Writes are admin only. The proxy now
  also reads the client certificate's organization (O) and organization id
  (`organizationIdentifier`, OID 2.5.4.97, falling back to an `org-id:` OU)
  and forwards them as `X-Client-Cert-Org` and `X-Client-Cert-Org-Id`
  alongside the existing subject header; inbound copies of all identity
  headers are stripped. Org data is carried and forwarded but **not yet
  enforced**: client-certificate ACLs still match on the common name only, so
  existing CN-only certificates keep working.
- **Per-port source ACLs on hosted addresses.** A hosting allocation's
  forwarded ports (`ports[].acl_ids`) can be limited to the sources of one
  or more IP-allow ACLs, e.g. SSH (tcp/22) to a VM from a trusted list only.
  Omitted means any source (the default for client VMs); an ACL with no IPv4
  entries forwards nothing. Everything not forwarded still hits the hosting
  input drop, so the proxy's own sshd never answers on a hosted address.
  Editing an ACL re-syncs hosting immediately. Patching an allocation no
  longer re-runs the dedicated/bound-address checks on its unchanged
  public IP.

## [0.3.0] - 2026-10-14

- **Client certificate revocation (OCSP).** TrustBridge client certificates
  are now checked against the TrustBridge OCSP responder on use, not just
  for chain and expiry. A revoked certificate is treated as no certificate
  (login fallback, no identity headers). The answer must be signed by the
  TrustBridge intermediate. Fails open if the responder is unreachable,
  but a revocation, once seen, is persisted (`revoked_client_certs`) and
  never forgotten. `RUST_PROXY_OCSP_URL` overrides the responder; empty
  disables the check. A ClientCert ACL with no entries trusts no certificate.

- **Default site setting (NPM's Settings, Default Site).** System, Default
  site (admin only; `GET`/`PUT /api/default-site`) chooses what a request
  for a hostname with no matching site receives: an empty 404 (the previous
  behaviour and still the default), a "Congratulations" page, no response
  (connection dropped, like NPM's 444), a redirect, or custom HTML up to
  64 KiB. It applies on port 80 and on HTTPS for names that have a
  certificate. Names with no certificate, and bare IP addresses, are still
  refused at the TLS handshake and never reach it.

- **HSTS and HSTS for subdomains.** New per-host `hsts` and
  `hsts_subdomains` options (checkboxes in the site form's TLS section)
  add `Strict-Transport-Security: max-age=63072000`, with `includeSubDomains`
  when asked, to every HTTPS response. `preload` is intentionally not sent.
  `hsts_subdomains` without `hsts` is rejected.

- **Commercial license field on the About page.** Enter the Commercial
  License key from store.jpps.us once; it is validated a single time against
  the store (`POST /api/v1/validate`, store 0.10.0 or later) and the page
  then shows "Commercial usage authorized" with licensee and expiry. The key
  is kept, shown masked, and never re-checked. Record only: nothing is
  enforced. `GET`/`PUT`/`DELETE /api/license` (writes are admin only).

- **"Add 404 host" in the Hosts page.** NPM's 404 Hosts were already
  supported through `fixed_response`, but only as a field buried in the
  Advanced section of the site form. Hosts now has an **Add 404 host**
  button that opens the form with a 404 response prefilled, the site list
  labels such sites "404 host" instead of showing a blank upstream, and the
  docs explain how wildcard 404 hosts work.

- **Park a site with an HTML landing page.** A `fixed_response` can now set
  `"html": true` to serve its body as `text/html` (with `nosniff`), so a host
  can show a "Coming soon" page until its upstream is ready. The site form
  has a "Serve as an HTML page" checkbox. HTML responses (parked sites and
  the default site) also carry a strict `Content-Security-Policy` that
  blocks scripts, so a page cannot run code even if its HTML is hostile.

- **First-run wizard sets the admin lock-to options.** The wizard now also
  asks which IPs or CIDRs may reach the admin port (with an "Add my address"
  button) and whether to expose the port through the firewall at all. A list
  that excludes the caller is refused. The list is stored in the database,
  and a non-empty `admin.allowed_ips` in `config.toml` still wins. Admins can
  change both later under Network, Firewall settings
  (`PUT /api/firewall-settings` takes `admin_allowed_ips`). There is still no
  default password.

- **An admin cannot change or reset another admin's password.** `PUT
  /api/users/{id}` with a `password` for an admin account is refused (403)
  unless it is the caller's own account. Admins can still reset operators'
  and viewers' passwords, and everyone changes their own at `/api/me/password`.

- **Breaking: a client-certificate access list with no entries now trusts
  no certificate.** Previously an empty list accepted any valid
  TrustBridge-issued certificate. Add at least one allowed Subject CN to each
  client-certificate list before upgrading, or hosts that rely on an empty
  list will fall back to their IP or login gate.

- **Cleaner access-list entry rows.** The Manage entries drawer lays each IP
  or CIDR out with its description underneath, aligned buttons, and a styled
  Add entry box.

## [0.2.0] - 2026-10-14

- **Multiple admin users with roles.** The admin UI and API now support
  more than one account. The owner (the wizard or `config.toml` account) is
  always an admin and is never stored in the new `users` table; admins add
  further users in a new Users tab or through `/api/users`, each as
  `admin`, `operator` (changes proxy configuration, cannot touch users,
  tokens or system settings) or `viewer` (read-only). The session cookie
  proves identity only: the role is looked up on every request, so a role
  change, disable or delete applies immediately. Users, API tokens and the
  `dns-credentials`, `acme-settings`, `firewall-settings`, `siem` and
  `hosting/pools` endpoints are admin-only for writes (users and tokens are
  admin-only to read as well). `rpx_` tokens carry a role (new `role`
  column, default `admin`, so existing tokens are unchanged). `/api/me`
  reports the caller and `/api/me/password` lets a database user change
  their own password. Usernames are case-insensitive, passwords need at
  least 8 characters, and login runs a dummy argon2 verify for unknown or
  disabled users so response time does not reveal which accounts exist.
  Refused requests return 403 and emit an `admin_access_denied` SIEM event;
  the access log and admin SIEM events now include `user` and `role`. The
  web UI hides pages the role cannot use and shows read-only mode for
  viewers. New page: `docs/users-and-roles.md`. This closes the last
  documented NPM gap apart from NPM's finer per-section permissions.

- **Dual licensing: AGPL-3.0 or a $10 lifetime Commercial License.**
  rust-proxy moves from MIT to AGPL-3.0, with a Commercial License
  (`COMMERCIAL-LICENSE.md`) sold by Jeff Parrish PC Services LLC at
  store.jpps.us for people who want to use it without the AGPL's
  source-sharing conditions. `Cargo.toml` declares
  `AGPL-3.0-only OR LicenseRef-Commercial`, the `.deb` ships both texts,
  and `CLA.md` is a short contributor license agreement that lets the LLC
  ship outside contributions under both licenses (contributors keep their
  copyright). `CONTRIBUTING.md` explains the process; Buy Me a Coffee is the
  optional way to support the project. Releases up to 0.1.3 remain MIT.

- **NPM parity: custom locations, block common exploits, fixed response.**
  Three Nginx Proxy Manager features that had no equivalent now exist.
  `locations` routes path prefixes of one host to different upstreams
  (longest segment-boundary prefix wins, a prefix ending in `/` matches
  everything beneath it, the path is forwarded unchanged, each location has
  its own `upstream_https` / `upstream_tls_verify`; up to 64 per host, no
  duplicates, `..`, `//`, `\\`, `?` or `#` in a path). `block_exploits`
  refuses TRACE/TRACK, traversal and injection probes in the
  (twice-percent-decoded) URL and well-known scanner user agents with a
  403 and an `exploit_blocked` SIEM event, before the ACL gate.
  `fixed_response` answers every request with a configured status (200-599)
  and plain-text body (up to 64 KiB) and needs no upstream: the NPM "404
  Host". All three are API fields, sqlite columns (added by additive
  migrations) and controls in the web UI's Advanced section.

- **Per-host path lock / blocked-visitor redirect (`deny_fallback`).** A
  proxy host can now carry an optional `deny_fallback` setting (API field,
  sqlite column and an Advanced panel in the web UI) that replaces the
  plain block page with something more useful. `redirect_path` sends
  visitors to a public landing page (empty means no redirect, just a plain
  404 for anything not allowed), `lock` pins every request to that page,
  and `allow_paths` lists the paths that must keep working so the page can
  load its own resources (a trailing `/` matches everything beneath it;
  `..` segments and encoded slashes or dots never match). `scope` chooses
  who it applies to: `blocked` (visitors an IP-allow ACL turns away; ACL
  members still see the whole site) or `everyone` (a pure path allow-list
  in front of the host, applied before the ACL gate). Only GET and HEAD are
  ever redirected; anything else outside the allow-list is refused. Typical
  uses: a hotspot dashboard whose public `/live/` page stays open while the
  admin area is reachable only from allowed networks, and a UniFi guest
  portal host that exposes only `/guest/`.

- **Hosted VMs: matching last octet, CGNAT networks, DHCP.** Automatic VM
  address assignment now prefers the private address whose last octet
  equals the public one (falling back to the lowest free address). A pool's
  `vm_cidr` and a VM address may now sit in 100.64.0.0/10 as well as RFC
  1918 space, and VMs are isolated from that range like any other private
  network. New `network.dhcp_interfaces` setting opens UDP 67 on the named
  interfaces so a DHCP server on the host can answer clients there.

- **Public-address hosting: routed pools, 1:1 forwarding to customer VMs
  (off until a pool exists).** New `/api/hosting` API: pools (a routed
  block such as a /28, used as a class like `standard` or `ham`, with an
  optional private `vm_cidr` and `gateway`) and allocations (one public
  address forwarded to one VM). `POST /api/hosting/allocations` takes an
  explicit `public_ip` or just a `pool`/`class` for the next free address,
  assigns a free private VM address from the pool's `vm_cidr`, and returns
  a `provision` object (private IP, gateway, netmask, CIDR, hostname hint,
  Proxmox `ipconfig0`). `POST /api/hosting/allocations/:id/check` inspects
  the live host (address on `lo`, DNAT/SNAT loaded, VM answers ping) and
  `GET /api/hosting/status` reports applied state plus per-pool usage.
  Changes are stored in sqlite and applied by a sync loop (also resynced
  every 5 minutes): a `/32` on `lo` per active allocation, a blackhole
  route per pool, and a separate `ip rust_proxy_hosting` nftables table
  with 1:1 DNAT (all protocols or listed ports), SNAT of the VM's egress
  to its public address, a guard that drops non-ICMP traffic still
  addressed to a hosted IP, and isolation of VMs from private networks.
  It never touches `inet rust_proxy` or other tables, does nothing at all
  when no pools exist, is idempotent, and needs only the existing
  `CAP_NET_ADMIN`. Pools named in an optional `[[hosting.pools]]` config
  section are created on first start when the database has none.
  Forwarded traffic must still be admitted by the host's own forward
  policy.

- **Optional SIEM / syslog forwarding (off by default, vendor-neutral).**
  New `[siem]` config section (and a web UI panel plus
  `GET`/`PUT /api/siem`, `POST /api/siem/test`, stored in the DB and
  applied live; config.toml wins and makes the API read-only) forwards
  security events over syslog UDP, TCP or TLS (RFC 5424 or 3164, with a
  json, key=value or CEF body; host, port, facility, app name, hostname
  and categories configurable). Events: proxied requests (opt-in
  `access`), IP-ACL denials and protected-site login failures
  (`denied`), admin API auth failures, logins and configuration changes
  and protected-site logins (`admin`), certificate issued/failed
  (`cert`), and daemon start / test (`system`). Delivery uses a bounded
  queue that drops (and counts) rather than ever blocking the request
  path, reconnects with backoff, redacts secret-looking fields, strips
  control characters and never logs query strings. Admin routes now serve
  with connect-info so the client IP is known. Includes ready-made Wazuh
  decoder and rules in `deploy/wazuh/`. Kernel-level nftables drops are
  not forwarded.

- **Multi-IP readiness: dedicated addresses, listeners that coexist with
  wildcard ones, and same-port passthrough.** (1) Every listener now sets
  `SO_REUSEPORT`, so a listener bound to one specific address (for example
  a public IP added to give one site its own address) can run beside the
  wildcard `0.0.0.0:443` listeners; Linux otherwise refuses it with
  "Address already in use", and the kernel delivers to the exact-address
  socket first. (2) New `network.dedicated_ips`: an address listed there
  serves only hosts and port rules explicitly bound to it. The generated
  firewall emits those accepts first, then drops everything else addressed
  to the dedicated IP before the wildcard rules and the always-open
  22/80/443 can match, and wildcard HTTP(S) listeners refuse connections
  that arrived on it. (3) A port rule's `passthrough_target` may now be a
  bare host or IP with no port, meaning "forward to the same port the
  client connected to", so one range rule (for example UDP 20100-22100)
  maps each port to the same port on the backend.

- **Fixed a real production incident: the HTTPS/redirect accept loops
  could busy-spin for hours on a transient `accept()` error, pegging a
  CPU core and flooding the log.** Root-caused from a real 15G,
  126M-line `proxy.log` on one production instance: 125.9M of
  those lines were `https listener accept failed error=Too many open
  files (os error 24)`, continuously from 00:53 to 09:17 one day — the
  loop retried `accept()` immediately on every failure with no
  backoff, so once the process hit its file-descriptor limit (no
  `LimitNOFILE` was set, so it ran under systemd's own default,
  commonly 1024), every subsequent iteration failed immediately too,
  as fast as the runtime could spin. Two-part fix: `accept_error_backoff()`
  (a 100ms sleep before retrying on any accept error, both the HTTPS
  and plain-HTTP redirect listeners) caps a stuck condition at ~10
  retries/sec instead of a tight spin, and `LimitNOFILE=65536` in the
  systemd unit makes actually hitting the fd limit under real load
  much less likely in the first place.
- **Added `admin.log_dir` config option** to split `proxy.log`/
  `access.log`/`server.log` out from the state directory (previously
  hardcoded to the same directory as `admin.db_path`, e.g.
  `/var/lib/rust-proxy` on a systemd-packaged install, no way to
  change it without touching `db_path` too). `None` (the default,
  unset in config.toml) keeps the original behavior exactly, so an
  existing install with no config edit sees no change. Deployed on
  one production instance to relocate logs to a dedicated
  `/var/log/rust-proxy`, after noticing `/var/lib/rust-proxy` had
  grown to 15G from the incident above.

- **Fixed a real production bug: adding/editing/removing an IP entry
  on an `AclList` didn't take effect for a port rule enforcing it at
  the firewall until the 5-minute fallback resync caught up.** A
  host's HTTP-level access check resolves `acl_ids` live from the DB
  on every request, so that path updated instantly -- but a raw
  TCP/UDP port rule's IP allow list is enforced by the generated
  nftables ruleset, which only regenerates when `state.set_hosts`/
  `set_port_rules` fires (or the periodic fallback timer). Editing an
  ACL's IP entries does neither, so a port rule (e.g. SSH, gated by a
  "Default IP ACL") kept enforcing the *old* address list until the
  next fallback resync, up to 5 minutes later -- confirmed as a real
  incident: adding a new IP to an in-use ACL didn't grant access,
  requiring a fallback to an already-allowed address in the meantime.
  Added `AppState::notify_config_change`, called by the
  add/update/delete-IP-entry admin routes after a successful write, so
  `nftables::run_sync_loop` wakes and re-syncs immediately, the same
  way it already does for a host or port-rule edit.
- **An ACL's IP entries now list sorted by parsed address, not
  insertion order or raw CIDR text.** Plain text sort put e.g.
  `10.0.0.0/24` before `2.2.2.2/32` (`'1' < '2'` lexicographically),
  which read as broken to an operator scanning the list for a specific
  address. `db::list_acl_ip_entries` now sorts by the parsed
  `ipnet::IpNet` value (IPv4 before IPv6, ascending within each); a
  CIDR that somehow fails to parse sorts last instead of panicking.
- **Fixed a real production bug: HTTP/2-split `Cookie` headers were
  forwarded to the upstream as multiple separate `Cookie:` lines
  instead of being merged into one.** RFC 7540 §8.1.2.5 permits an
  HTTP/2 client to split its `Cookie` header into several HTTP/2
  header fields for better HPACK compression -- real Chromium and
  Firefox both do this; curl, httpx, and Node's `fetch` do not, which
  is why this went undetected by every scripted test. Rack/Rails (and
  most HTTP/1.1 server frameworks) only read the first `Cookie:` line
  off the wire, silently discarding the rest. Confirmed as a real
  production bug against a GitLab instance behind this proxy: every
  real browser hit a 100%-reproducible 422 `InvalidAuthenticityToken`
  on login, because the session cookie (which happened to land second
  of four split fields) was completely invisible to GitLab -- it saw
  no session at all and rejected the CSRF token issued for it. A raw
  TCP byte capture of this proxy's own forwarded request confirmed the
  four separate `cookie:` lines on the wire; bypassing this proxy with
  a minimal from-scratch HTTP/2 proxy that merges cookies correctly
  fixed the same request instantly. `forward_http` now merges all
  `cookie` header values into one `Cookie: a; b; c` line, per spec,
  before forwarding to any HTTP/1.1 upstream. See
  `proxy::http::merge_split_cookie_headers`.
- **Added a per-host `rewrite_samesite_none_cookies` option**,
  downgrading `SameSite=None` to `SameSite=Lax` on every `Set-Cookie`
  response header for hosts that opt in. Real incident this exists
  for: an upstream application set `SameSite=None` unconditionally on
  its session cookie (an obsolete Chrome-v80-era compatibility
  workaround baked into that application, not anything this proxy
  controls), which modern browsers can silently drop even in ordinary
  first-party use -- confirmed via server-side logging showing a valid
  session cookie in the response but completely absent from the
  client's next request. Deliberately a generic proxy-level feature
  rather than a patch to the specific upstream application, so any
  operator hitting the same issue with a different backend can use it
  too. See `config::ProxyHost::rewrite_samesite_none_cookies` and
  `proxy::http::rewrite_samesite_none_to_lax`.
- **The real client IP is now forwarded to every upstream** via
  `X-Forwarded-For` (appended to, never replacing, any existing chain,
  since this proxy's own hop is the only one it can vouch for),
  `X-Forwarded-Proto: https`, and `X-Forwarded-Host` (the client's
  original declared host, captured before any `preserve_host: false`
  rewriting). Previously upstream applications saw every request as
  coming from the proxy's own address, which broke per-client IP
  logging, rate limiting, and access control at the application layer.
  See `proxy::http::forward_http` and `UpstreamOptions::client_ip`.
- **Fixed a real production bug: an HTTP/2 request's absolute-form URI
  was forwarded verbatim to an HTTP/1.1 upstream.** A real HTTP/2
  client's request target is absolute-form (scheme + authority +
  path); forwarding that unchanged produces an HTTP/1.1 request line
  meant for a forward proxy, not an origin server. Confirmed as a real
  bug via a Proxmox upstream (`pveproxy`) correctly rejecting it with
  "invalid proxy uri", while nginx (a different upstream) silently
  tolerated the malformed request line -- meaning this had been
  quietly working by accident for every nginx-backed host and only
  surfaced once a stricter upstream was added. `forward_http` now
  downgrades any absolute-form request URI to origin-form (path +
  query only) before forwarding. New test drives a real h2 connection
  through a raw-TCP-listening mock upstream and confirms the exact
  wire-level request line.

- **Fixed a real production bug: a genuine HTTP/2 request forwarded to
  the upstream with no `Host` header at all.** Real HTTP/2 clients
  (every modern browser) declare their target host via the `:authority`
  pseudo-header, never a literal `Host:` header -- confirmed live via a
  real upstream that correctly rejected the resulting Host-less
  forwarded request with its own 400 "missing required Host header".
  The connection to the upstream is always plain HTTP/1.1, which
  requires a literal `Host` header on the wire; `preserve_host: true`
  (the default) now synthesizes one from the request's own declared
  authority when no literal header exists, instead of forwarding
  nothing. `preserve_host: false` (rewrite to the upstream's own
  host:port) is unaffected. New test drives a real h2 connection with
  no Host header through a real upstream and confirms it receives one.
  See `proxy::http::forward_http`.
- **`acme_challenge_type: auto` now prefers dns-01 over http-01.**
  http-01 depends on this daemon's own port 80 actually being publicly
  reachable for the exact domain being issued -- NAT, a firewall, or
  the domain's own DNS not routing here yet can all silently break it
  in ways invisible from this end. Confirmed live: a real host's
  http-01 authorization failed outright, fast, with nothing on this
  side to explain why. dns-01 only depends on a working DNS provider
  credential, already required for any wildcard host anyway. `auto`
  previously picked http-01 whenever `force_https` was already on;
  it's dns-01 unconditionally now. Explicit `http01` remains available
  for anyone who genuinely wants the old behavior. Also fixed a related
  gap this exposed: a host with ACME disabled was still being forced to
  have a DNS credential configured, since the validation only checked
  what challenge type `auto` would resolve to, not whether ACME was
  even enabled -- previously masked because `auto` often resolved to
  http-01, which needs no credential.
- **Per-standalone-cert Organization/Organizational Unit**, overriding
  the global `acme.organization`/`acme.organizational_unit` config.toml
  default for one specific standalone DNS-01 cert (new optional fields
  on `POST /api/dns01-certs` and the Certificates tab's issuance form).
  Whatever's actually used is persisted (not just the override) so a
  later automatic renewal requests the exact same Subject even if the
  global default changes afterward.
- **Fixed a real production routing bug: a request's own `Host` header
  now always wins over the TLS connection's SNI when they disagree.**
  `sni` is captured once per TLS connection at handshake time, but a
  single connection can carry requests for more than one domain -- HTTP/2
  connection coalescing (RFC 7540 §9.1.1) lets a browser reuse an
  existing connection for a *different* origin whenever the connection's
  certificate also covers it (exactly what a wildcard/SAN cert does),
  and each request on that connection still carries its own real
  `:authority`/`Host`. Routing by SNI first sent every request after the
  first to whichever host the connection originally happened to be for.
  Confirmed as a real production bug: visiting one site right after
  the admin host (both under the same wildcard cert, same
  bind_ip:port) served the admin login page instead of the
  requested site. `sni` is still what `proxy::tls::CertResolver` uses to pick the
  TLS certificate itself; this only changes which *host* a request
  routes to. New regression test reproduces the exact scenario (two
  hosts, one stale connection-level SNI, a `Host` header for the other)
  and confirms the fix. See `proxy::handle_https_request`.
- **A wildcard cert now also covers its own bare apex** (`*.example.com`
  automatically requests `example.com` too, as a second SAN in the same
  certificate) -- matching how certbot/acme.sh commonly issue combined
  wildcard+apex certs, and how most operators expect a wildcard cert to
  behave. A wildcard alone never covers its own apex (standard X.509
  semantics), so this used to require a second, separately-managed
  certificate. Applies to both per-host ACME issuance and the standalone
  DNS-01 feature. Both authorizations validate via dns-01 against the
  *same* TXT record name (`_acme-challenge.example.com` -- a wildcard
  authorization's identifier is already the bare apex per RFC 8555) but
  with different content per challenge token; real DNS "create record"
  APIs add rather than overwrite, so both coexist and are independently
  cleaned up by their own record ids, with whatever was already created
  cleaned up even if a later record's creation fails partway through.
  The issued cert is published under *both* domain keys -- publishing
  only under the wildcard would leave the apex SAN practically
  unreachable, since `proxy::tls::select_cert_for_sni`'s wildcard
  fallback deliberately never matches the bare parent either. See
  `acme::domains_for_issuance` and `acme::issue_via_dns01`.
- **Organization/Organizational Unit requested in every issued CSR's
  Subject**, via new `acme.organization`/`acme.organizational_unit`
  config.toml fields. Only ever a *request*, not a guarantee -- Let's
  Encrypt and virtually every public CA issue Domain Validated certs,
  which by definition can't vouch for organizational identity, so these
  fields are silently discarded by their CAs; they only actually land in
  the issued certificate against a private/enterprise ACME CA that
  performs real organization vetting. See `acme::cert::generate_csr`.
- **HTTPS upstreams, including self-signed ones.** A host's `upstream`
  was always plain HTTP, even when the internal service behind it spoke
  TLS itself. Three new per-host settings: `upstream_https` (default
  `false`, unchanged behavior) makes `forward_http` speak TLS to the
  upstream over a real `tokio-rustls` client connection instead of
  plain TCP; `upstream_tls_verify` (default `true`) verifies the
  upstream's certificate chain against the bundled Mozilla root store
  (`webpki-roots`, no OpenSSL/system cert store needed) -- set `false`
  to accept a self-signed or otherwise untrusted upstream cert (the
  connection is still encrypted, just not authenticated, so this only
  makes sense for an upstream already reached over a network this proxy
  otherwise trusts); `upstream_preserve_host` (default `true`) forwards
  the client's original `Host` header unmodified as before, or `false`
  rewrites it to the upstream's own `host:port` for a backend that
  expects to see its own hostname rather than the public-facing one.
  Verified with real TLS handshakes end-to-end: a real self-signed
  upstream is reached when verification is off, genuinely rejected when
  it's on, and the `Host` rewrite is confirmed against what the
  upstream actually receives -- not just that the code compiles. See
  `proxy::upstream_tls` and `proxy::http::UpstreamOptions`.
- **The admin UI now surfaces an existing certificate when adding or
  editing a host.** Certs are keyed purely by domain
  (`proxy::tls::select_cert_for_sni`), decoupled from hosts entirely --
  a cert issued/uploaded beforehand, or left over from a host that was
  deleted and is now being re-added, was already usable with ACME left
  off, but there was no way to know that from the host form. Typing a
  domain that already has a matching cert now shows its expiry and a
  hint that "Issue/renew a certificate automatically" can safely stay
  unchecked, instead of leaving the operator to guess or re-issue
  needlessly.
- **Split logging into `proxy.log`/`access.log`/`server.log`, plus a
  real per-request admin audit trail.** Everything used to go to one
  interleaved stdout/journald stream. `logging::init` now additionally
  writes three purpose-scoped files (daily-rotated, non-blocking) next
  to the sqlite DB (no new config field or packaging change --
  `/var/lib/rust-proxy` is already read-write for this daemon): `proxy.log`
  (the data plane -- listeners, TLS, forwarding, WebSocket/passthrough,
  plus ACME issuance/renewal) accepts `debug`-level events too, since
  real `tracing::debug!` calls already exist on the connection-handling
  hot paths and that's exactly the detail "especially for debugging"
  wants -- without changing stdout/journald's own default verbosity;
  `access.log` (new) is a dedicated admin API audit trail -- every
  request through method, path, status, latency, and how it
  authenticated (`session`/`token`/`unauthenticated`), which didn't
  exist in any form before; `server.log` catches everything else
  (startup/bootstrap, nftables sync, config loading). stdout/journald
  keeps behaving exactly as before, unified and `info`-level by
  default, still overridable via `RUST_LOG` -- these files are
  additive. See `logging.rs` and `api::routes::access_log`.
- **ACME contact email is now settable from the admin UI, not just
  config.toml.** Same "config.toml wins if set, else DB-backed and
  mutable via the API" precedence as the admin identity/setup wizard --
  set it in the setup wizard's new optional field, or later from the
  Certificates tab's new "ACME settings" section (`GET`/`PUT
  /api/acme-settings`), disabled with an explanatory note when
  config.toml already supplies it. A changed value takes effect the
  next time an `AcmeClient` is built (a restart, or the next init retry
  after an earlier failure) -- there's no RFC 8555 account-contact-update
  call here, so an already-running client keeps using whatever email it
  registered with until then; the UI's hint text says so.
  `acme.contact_email` is also no longer a required config.toml field
  (`toml::from_str` used to fail outright if it was missing) -- same
  "config.toml is only ever a seed, the DB-backed value takes over from
  there" precedence the admin identity fields already use, not a
  required setting. See
  `state::AppState::acme_contact_email`/`set_acme_contact_email` and
  `db::{load,set}_acme_contact_email`.
- **Standalone DNS-01 certificates, decoupled from any host.** Built
  for wildcards -- issuing `*.example.com` used to require creating a
  throwaway `ProxyHost` just to get ACME to issue against that domain.
  `POST /api/dns01-certs` (new "Standalone DNS-01 certificates" section
  on the Certificates tab) issues a cert for any domain with no host at
  all, synchronously within the request (the real ACME flow, DNS
  propagation wait included, so it can take up to a minute -- the UI
  disables the button and shows progress text meanwhile). Once issued,
  every subdomain host under that wildcard just uses it automatically
  with no separate "attach" step: `proxy::tls::select_cert_for_sni`
  already falls back from an exact-domain match to a covering wildcard
  cert, which this feature leans on rather than duplicating. The
  tracking row (`standalone_certs` table) is only persisted after a
  real successful issuance, so a failed one-off attempt doesn't linger
  being silently retried against a domain that never got a cert;
  `run_renewal_loop` renews every tracked standalone cert the same way
  it renews a host's own. Verified against a real Let's Encrypt staging
  round trip in a real browser (account registration reached, a real
  ACME error returned and displayed, form re-enabled correctly). See
  `acme::issue_standalone_dns01_certificate`, `db::StandaloneCert`, and
  `api::routes`'s `/api/dns01-certs` handlers.
- **Reusable, named ACLs replace per-host inline access control.** A
  host used to carry its own `access_allow_ips`/`access_login` fields
  directly -- sharing the same office IP range or login across five
  hosts meant retyping (and re-hashing) it five times, and there was no
  way to update one shared rule in one place. Access control is now a
  first-class resource: create a named **IP allow** list (one or more
  CIDRs/bare IPs) or **Login** list (one or more username/password
  pairs, argon2-hashed) once from the new ACLs tab, then select none,
  one, or several of them per host. A host with multiple selected lists
  of the same kind unions them -- any selected IP range is enough, any
  selected list's credentials work -- while the IP-gate and login-gate
  remain the same two independent sequential checks as before (an
  allowed IP still doesn't bypass a configured login). Resolution
  happens live from sqlite on every request (`db::resolve_acl_ids`),
  the same precedent already set by bearer-token auth's live DB lookup,
  rather than hot-reloaded state -- ACL definitions change rarely
  enough that this is the simpler design. Deleting an ACL still
  selected by a live host is refused, same guard already used for DNS
  credentials. Existing hosts' inline `access_allow_ips`/`access_login`
  data is migrated automatically and losslessly into an auto-created,
  per-host-named ACL the first time the daemon starts on the new schema
  (`db::migrate_legacy_host_access`) -- no manual re-entry needed on
  upgrade. See `config::{AclList,AclKind}`, `db::resolve_acl_ids`, and
  `api::routes`'s `/api/acls` handlers.
- **`main.rs` startup sequencing pulled into a new `bootstrap` module.**
  DB connect + seed/load hosts+port_rules+the default DNS credential +
  resolve the admin identity + load certs from disk used to all be
  inlined in `main()`; each step is now its own small, independently
  named, independently unit-tested function
  (`bootstrap::load_or_seed_hosts_and_port_rules`,
  `seed_default_dns_credential_if_configured`,
  `load_persisted_admin_identity`, `build_app_state`), so reviewing "did
  startup seed/load things correctly" means reading one focused
  function instead of tracing mutable state through `main()`'s whole
  body. `main()` itself is now purely: parse args, init logging, load
  config, call `bootstrap::build_app_state`, validate nftables, spawn
  the service tasks. Every DNS-01 provider was already its own module
  (`src/acme/dns01/{cloudflare,digitalocean,hetzner,duckdns,godaddy,namecheap,route53}.rs`)
  from earlier work this cycle -- confirmed, not something this change
  needed to add.
- **Per-provider DNS credential fields, not a hand-packed token
  string.** The DNS Credentials form (and the setup wizard's optional
  DNS step) used to have one generic "token" text box, with Namecheap
  (`api_user:api_key:client_ip`) and Route53
  (`access_key_id:secret_access_key`) requiring the operator to
  manually construct a correctly-ordered, colon-delimited string --
  explained only in the provider dropdown's option text. Both forms now
  render dedicated, labeled inputs per provider (2 for Route53, 3 for
  Namecheap, a single clearly-labeled token field for the other five)
  and pack them into the exact string `acme::dns01::{namecheap,route53}`
  expect entirely client-side -- no more error-prone manual construction.
- **Admin defaults to `0.0.0.0:8084`** (was a required field with no
  default; 8084 to cut down on port collisions with the many
  self-hosted tools defaulting to 8080), reachable from the network out
  of the box so the first-launch setup wizard doesn't need any
  config.toml edits to reach. nftables mirrors this: SSH (22), HTTP
  (80), and HTTPS (443) are now always accepted unconditionally,
  regardless of what hosts/port rules are (or aren't yet) configured --
  a default-DROP firewall that could lock an operator out of SSH, or
  out of the admin UI needed to fix the firewall itself, was a bricked
  box waiting to happen. The admin port itself is open to any source
  until `admin.allowed_ips` narrows it down. Fixed a real, previously
  latent bug this work surfaced: the generated ruleset started with
  `flush table inet rust_proxy`, which errors outright if that table
  has never been created -- meaning a genuinely fresh host (nftables
  has never seen this table before) would fail its very first sync
  forever, since `nft -f -` aborts the rest of the script on that first
  error and the `table { ... }` block that actually creates everything
  never got to run. Fixed by emitting an idempotent `add table` first.
  Verified against a real `nft` binary, not just the unit tests: the
  bug reproduces exactly as described, and the fix resolves it.
  `Config::load` also now writes a working default config.toml
  automatically if the given path doesn't exist at all (not just via
  `postinst`), and `nftables::validate_environment` checks `nft` is
  actually usable once at startup with one clear, actionable error
  message instead of that only surfacing buried in repeating sync
  failures.
- Admin UI redesign -- the single long scrolling page is now organized
  into tabs (Hosts, Firewall Rules, Certificates, DNS Credentials, API
  Tokens), and every form field gets a real `<label>` grouped into
  `<fieldset>`s (Basics/TLS-ACME/Access control/Redirect for the host
  form) instead of one dense row of placeholder-only inputs. Hosts can
  now be edited after creation (an "Edit" button per row prefills the
  form and switches it to `PUT /api/hosts/:id`) -- the backend endpoint
  already existed but the UI never used it. Fixed a real usability trap
  this surfaced: a host's login-gate password is never returned by the
  API (only the username), so an edit that touched any *other* field
  used to force re-entering the password too or fail outright; `PUT
  /api/hosts/:id` now treats an explicitly-blank password as "keep the
  existing one" (`api::routes::build_host_login_for_update`), same
  convention the placeholder text already promised.
- Multiple DNS-01 providers, DB-backed and multi-credential -- Namecheap
  and AWS Route53 (a from-scratch AWS SigV4 request signer, verified
  against AWS's own published test vectors) join the existing
  Cloudflare/DigitalOcean/Hetzner/DuckDNS/GoDaddy set, for seven total.
  `acme.dns_provider`/`acme.dns_api_token` in config.toml now only ever
  seed a single optional "default" credential; DNS credentials
  otherwise live in a new `dns_credentials` sqlite table, managed from
  the admin UI's "DNS credentials" section (create/list/delete, one
  named credential per row) or the first-launch setup wizard. Each
  proxy host picks a credential explicitly via `dns_credential_id`, or
  falls back to the sole configured credential when there's exactly
  one and no explicit choice was made -- ambiguous/dangling references
  are rejected at host-creation time rather than failing silently at
  the next renewal. See `acme::dns01::{namecheap,route53,sigv4}`,
  `acme::resolve_dns_credential`, and `api::routes`'s
  `*_dns_credential` handlers.
- Admin identity (username/password/session secret) is now optional in
  config.toml -- omitting all three (a partial set is rejected at
  startup) means the daemon serves a first-launch setup wizard from the
  admin UI instead (`GET /api/setup-status`, `POST /api/setup`), which
  creates the admin account -- and optionally an initial DNS
  credential -- through the browser and stores it in a new
  `admin_identity` sqlite table. config.toml's own identity fields, if
  set, always take precedence over the DB on every read, not just at
  first boot, so an operator who prefers managing this in the config
  file isn't affected. Existing single-provider/single-credential
  config.toml deployments keep working unchanged. See
  `state::AppState::admin_identity`, `db::create_admin_identity_if_absent`,
  and `web/index.html`'s setup wizard screen.
- `postinst` no longer interactively prompts for or randomly generates
  admin credentials -- the web setup wizard above covers that now, so a
  fresh install just gets a working default `config.toml` (loopback-only
  admin UI, no admin account or DNS credential yet) and a running
  service. Visit the admin UI once to finish setup.
- "Multiple SSL certificates" was already supported (per-domain
  `ArcSwap<HashMap<String, CertEntry>>` in `state.rs`) -- no change
  needed there, confirmed while scoping this release.

- HTTP/2 support -- ALPN now offers `h2` alongside `http/1.1`, and the
  HTTPS listener uses `hyper-util`'s auto h1/h2 connection builder.
  Deliberately doesn't enable HTTP/2 Extended CONNECT (RFC 8441), so
  WebSocket clients cleanly negotiate HTTP/1.1 instead (same split
  Nginx makes) -- see `proxy/mod.rs`'s `build_https_server_config`.
- http-01 ACME challenges as an alternative to dns-01 -- no DNS provider
  credentials needed for a plain (non-wildcard) domain. New per-host
  `acme_challenge_type` setting (`auto`/`http01`/`dns01`; `auto` uses
  http-01 whenever `force_https` already has port 80 open, dns-01
  otherwise). Wildcard domains always use dns-01 regardless of this
  setting, since no CA offers http-01 for them. See `acme::http01` and
  `acme::resolve_challenge_type`.
- Per-host access lists -- an IP allow list and/or a login gate,
  enforced at the application layer before a request reaches the
  upstream, independent of `network.bind_ranges` and the nftables
  firewall. The most-cited real-world use of Nginx Proxy Manager's raw
  config-injection escape hatch, covered here as a structured feature
  instead. (Originally per-host inline fields; superseded by the
  reusable ACL system above -- this bullet describes the underlying
  mechanism, which the ACL rewrite kept, not the now-removed inline
  fields.) The login gate serves a real HTML login page (`proxy::login`)
  and a signed, `HttpOnly`/`Secure` session cookie scoped to that one
  host, rather than an HTTP Basic Auth prompt -- password managers
  reliably recognize and offer to save a real login form, unlike Basic
  Auth's browser-native dialog. Passwords are argon2-hashed server-side
  and never stored or returned in plaintext. See
  `proxy::access`/`proxy::login`.
- Redirection hosts -- a host can now be a pure redirect (`redirect`:
  `{"target", "preserve_path", "status"}`) instead of a reverse proxy;
  `upstream` becomes ignored/optional. `preserve_path` (default `true`)
  appends the visited path/query onto `target`; `status` is
  `"permanent"` (301, default) or `"temporary"` (302). Same as Nginx
  Proxy Manager's Redirection Hosts, it still gets its own ACME cert and
  its own ACL selection -- only the final response
  differs from a normal proxy host. See `config::RedirectTarget` and
  `proxy::http::redirect_target_response`.
- Custom/uploaded certificates -- `POST /api/certs` publishes a
  manually-provided cert/key pair for a domain, bypassing ACME entirely
  (an internal CA's cert, a wildcard bought elsewhere). Rejected if a
  host for that domain still has `acme_enabled = true`, since the next
  renewal check would otherwise overwrite it. Also fixes a real gap this
  surfaced: certs previously lived only in memory, so a restart forgot
  every uploaded cert permanently and needlessly re-issued every
  ACME-issued one against Let's Encrypt's rate limits; every cert is now
  reloaded from `acme.cert_dir` at startup. See `acme::load_certs_from_disk`
  and `api::routes::upload_cert`/`delete_cert`.

## [0.1.0] - 2026-07-26

First public release. A lightweight L7 reverse proxy daemon in Rust,
built as an open, self-hostable alternative to Nginx Proxy Manager.

- HTTP/WebSocket reverse proxying with SNI-based TLS dispatch, and
  arbitrary TCP/UDP port passthrough (e.g. RustDesk). A host's domain
  may be a single leading wildcard label (`*.example.com`) to cover
  every subdomain under one route/cert.
- Native RFC 8555 ACME v2 client (its own JWS framing and HTTP state
  machine, no `instant-acme`/`lego`) -- dns-01 validation via a
  pluggable DNS provider: Cloudflare, DigitalOcean, or Hetzner today,
  one new file plus one enum variant to add another.
- Dynamic default-DROP nftables firewall orchestration -- only the
  proxy hosts/port rules actually configured get an explicit ACCEPT,
  everything else is dropped by default.
- Axum admin REST API plus a small embedded single-page web UI, behind
  dual auth: argon2/HMAC session cookies for the UI, or bearer API
  tokens (SHA-256-hashed at rest, `rpx_`-prefixed) for scripts, CI, or
  any other tooling -- everything the UI can do, the API can do too.
- sqlite persistence (hosts, port rules, API tokens) via `sqlx`.
- Flexible network binding (`network.bind_ranges`) -- a single
  dedicated IP, a full subnet block, or several disjoint ranges; no
  assumption of a dedicated `/29`.
- MIT licensed.
