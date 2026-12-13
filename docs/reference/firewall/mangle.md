# Mangle rules

The mangle tools manage IPv4 packet processing rules under `/ip firewall mangle`.
RouterOS evaluates rules in the five built-in chains `prerouting`, `input`,
`forward`, `output` and `postrouting`. Mangle marks can be consumed by routing,
NAT and queues; selected actions can also change packet header fields.

## Tools

| Tool | Purpose |
|---|---|
| `create_mangle_rule` | Add a rule, including common address/port/interface/connection matchers, packet and connection marks, policy routing marks, MSS/DSCP/TTL changes, address-list actions, logging and rule placement. |
| `list_mangle_rules` | List rules with optional chain/action/comment and state filters; `stats=true` includes packet and byte counters. |
| `get_mangle_rule` | Read a rule's details by internal ID or current list position. |
| `update_mangle_rule` | Change supported rule fields; pass an empty string to clear an optional field. |
| `remove_mangle_rule` | Remove a rule. |
| `move_mangle_rule` | Move a rule to a zero-based list position. |
| `enable_mangle_rule`, `disable_mangle_rule` | Enable or disable a rule. |
| `reset_mangle_rule_counters` | Reset the counters for one rule. |
| `reset_all_mangle_counters` | Reset counters for every mangle rule. |

### Examples

Mark a new connection, then mark its packets for queue classification:

```text
create_mangle_rule(chain="prerouting", action="mark-connection", connection_state="new", new_connection_mark="client_conn")
create_mangle_rule(chain="prerouting", action="mark-packet", connection_mark="client_conn", new_packet_mark="client_packets")
```

Clamp TCP MSS on forwarded traffic:

```text
create_mangle_rule(chain="forward", action="change-mss", protocol="tcp", tcp_flags="syn", new_mss="clamp-to-pmtu")
```

## Current parameter coverage

The first implementation stage covers common matchers and the common marking,
MSS, DSCP, TTL, priority, address-list, sniffing and route actions. Some
RouterOS 7.25 matchers and action fields remain outside the tools; see
[`docs/api-coverage.yml`](../../api-coverage.yml) for the machine-checked gap
list. In particular, check the manifest before using less common matchers such
as bridge-port selectors, Layer7, HotSpot, IPsec policy, connection-rate,
PCC, `nth`, `random`, `dst-limit`, `psd` and IPv4 header options.

Counter resets are destructive operations. `list_mangle_rules(stats=true)`
shows packet and byte counters.

RouterOS limits packet marks to 4096 unique values. Use a bounded set of mark
names and reuse them across rules. A `new_routing_mark` must name a routing
table that already exists. The `route` action is supported only in
`prerouting`. The rule API validates bare matcher values before building
commands and quotes free-text match content, comments and log prefixes.

Official reference: [RouterOS 7.25 Mangle](https://manual.mikrotik.com/docs/7.25/firewall-and-quality-of-service/firewall/mangle/)
and [Mangle CLI reference](https://manual.mikrotik.com/docs/7.25/cli-reference/ip/firewall/mangle/).
