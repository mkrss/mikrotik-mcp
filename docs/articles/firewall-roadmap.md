# RouterOS 7.25 Firewall implementation roadmap

This roadmap tracks the gap between the RouterOS 7.25 Firewall manual and the
firewall tools in this repository. The official reference is the [RouterOS 7.25
Firewall chapter](https://manual.mikrotik.com/docs/7.25/firewall-and-quality-of-service/firewall/).
The API coverage manifest remains the source of truth for command coverage;
this page records cross-cutting priorities and delivery progress.

## Current coverage

The project provides IPv4 and IPv6 filter and raw rule management, IPv4 NAT
rule management, IPv4/IPv6 address-list management, IPv4 mangle rules,
connection tracking views, and Layer7 pattern management. Filter and NAT expose
their high-priority matchers and action parameters; less common and legacy
fields remain itemized in the API coverage manifest. Raw has broad matcher
coverage and supports counter display.

IPv6 NAT is not listed as an implementation gap: RouterOS 7.25 documents NAT
as IPv4-only. Bridge firewall and bridge NAT are outside this IP Firewall
chapter assessment.

## Prioritized work

| Priority | Work item | Scope | Status |
|---|---|---|---|
| P0 | Mangle rule management | Add, list, get, update, remove, move, enable and disable `/ip/firewall/mangle` rules; support marking and header-modification actions and their parameters. | Complete |
| P1 | Firewall counters | Add IPv4/IPv6 filter, NAT and mangle stats reads and explicit per-rule/all-rule counter reset operations. | Complete |
| P1 | High-priority filter matchers and actions | Add common IPv4/IPv6 matchers and action parameters; prioritize connection/packet marks, address types, time, DSCP, packet size, traffic distribution and reject options. | Complete |
| P1 | High-priority IPv4 NAT | Support RouterOS 7 `input`/`output` chains and commonly used address-list/interface-list matchers, connection/rate matchers and action parameters. | Complete |
| P1 | Connection tracking visibility and configuration | Add IPv4/IPv6 connection table reads and expose tracking settings with safe, verified updates. | Complete |
| P2 | Layer7 definitions | Manage `/ip/firewall/layer7-protocol` and expose its matcher where supported; document the resource cost of Layer7 inspection. | Complete |
| P2 | Helper management | Manage supported built-in `/ip/firewall/service-port` helpers; determine whether `/ip/firewall/helper` exists in RouterOS 7.25. | Complete |

### Filter matcher progress

The current tranche adds connection/packet marks, address types, DSCP, packet
size, time, TCP MSS, payload/TLS matchers, connection byte/rate/limit matchers,
IPv4 jump targets and reject options, plus address-list actions to IPv4 and IPv6
filter tools. Less common selectors remain tracked as accepted gaps in the API
coverage manifest.

The latest matcher tranche adds ICMP options, IPsec policy, IPv4 options,
fragment, connection type and both priority matchers to IPv4 filter add/set.
IPv6 already exposes the overlapping ICMP, IPsec and priority fields; its
family-specific remaining gaps are listed in the manifest.

Traffic distribution support now includes the `port`, `per-connection-classifier`,
`nth` and `random` matchers for IPv4 rule creation and updates.

### NAT progress

NAT rule creation and updates now accept the RouterOS 7 `input` and `output`
chains alongside `srcnat` and `dstnat`. Address-list and interface-list
matchers, common connection matchers, list-writing/jump actions, randomized
ports, same-address behavior and SOCKSify options are exposed. Advanced
matchers remain in the manifest as accepted gaps.

The current NAT matcher tranche adds connection byte/rate, DSCP, destination
limit, Layer7 name, generic rate limit, packet size, source MAC, TCP MSS, time,
TOS and TTL fields to rule creation and updates.

### Connection tracking progress

IPv4 and IPv6 connection tables now support common address, port, protocol,
TCP state, connection mark, NAT state and status filters. Global connection
tracking settings are readable and can be updated through a dangerous tool that
validates timeout values and verifies the resulting configuration. Capacity
fields remain read-only in RouterOS.

### Service helper progress

RouterOS 7.25 documents the built-in helpers under `/ip/firewall/service-port`
with read-only names, configurable ports and SIP settings, plus enable/disable
state. This stage manages those entries by exact name. The separate
`/ip/firewall/helper` path is documented as out of scope because RouterOS 7.25
does not define it as a menu.

### Layer7 progress

Layer7 patterns now support create, list, get, update and remove operations.
The reference page warns that matching is case-insensitive and resource
intensive, and explains the need to observe both traffic directions.

## Acceptance criteria

Each implementation stage must update the relevant tool module, its unit tests,
the firewall reference page, and `docs/api-coverage.yml`; regenerate
`docs/api-coverage.md`; and pass the API coverage check and non-integration unit
suite. Changes are delivered in focused commits and kept separate from the
container-management pull request.

## Remaining gap backlog

The high-priority roadmap items above are complete. The following lower-priority
gaps remain in `docs/api-coverage.yml` and should be handled in separate stages:

| Priority | Remaining scope | Notes |
|---|---|---|
| P2 | Less common IPv4/IPv6 filter and NAT matchers | HotSpot, bridge-port selectors, realm/routing-mark, PSD/P2P and other family-specific matchers remain accepted gaps. Check each field against the corresponding menu in the API coverage manifest before implementation. |
| P2 | Connection table fields and filters | Reply tuple fields, GRE details, helper/type fields, per-direction counters and rates remain unfiltered or unexposed by the connection list tool. |
| Out of scope | Bridge firewall/NAT and user-created service helpers | Bridge firewall menus are outside the assessed IP Firewall chapter. RouterOS 7.25 service-port helpers are built-in entries; helper names are read-only and separate `/ip/firewall/helper` is not documented. |

When taking the next matcher tranche, prioritize fields with a supported 7.25
CLI definition and a clear use case; keep deprecated or hardware/context-specific
matchers documented as gaps until they can be validated on a matching device.

## P0 details: Mangle

RouterOS 7.25 defines five built-in mangle chains (`prerouting`, `input`,
`forward`, `output`, `postrouting`) and supports packet/connection/routing
marks, MSS/DSCP/TTL changes, and other actions. The implementation exposes the
rule lifecycle plus match/action parameters needed for common policy routing,
queue classification, and MSS adjustment workflows. The
official manual warns that packet marks have a limit of 4096 unique values.

Reference: [Mangle](https://manual.mikrotik.com/docs/7.25/firewall-and-quality-of-service/firewall/mangle/)
and [Mangle CLI reference](https://manual.mikrotik.com/docs/7.25/cli-reference/ip/firewall/mangle/).
