# Connection tracking

RouterOS connection tracking keeps related packets associated with one logical
session. NAT and stateful firewall rules depend on it. These tools expose a
read-only view of both `/ip firewall connection` and `/ipv6 firewall connection`.

## `list_firewall_connections`

List tracked sessions. The `family` argument selects `ipv4` (default) or
`ipv6`. Optional filters cover protocol, source/destination address and port,
TCP state, connection mark, NAT state and common status flags such as
`seen_reply`, `assured`, `fasttrack`, `hw_offload` and `uses_helper`.

```text
list_firewall_connections(family="ipv4", protocol="tcp", dst_port=443, tcp_state="established")
list_firewall_connections(family="ipv6", src_address="2001:db8::1")
```

## `get_connection_tracking_settings`

Read the global connection tracking state, configured protocol timeouts and
table usage/capacity. This tool does not change the settings.

## `update_connection_tracking_settings`

Changes the enabled mode (`auto`, `yes` or `no`), protocol timeouts, and loose
or liberal TCP tracking flags. Pass only the settings to change; timeout values
use RouterOS durations such as `30s` or `1h`. The tool is marked dangerous and
reads back the configuration to verify the update. Disabling connection
tracking affects stateful firewall and NAT behavior.

Official references: [RouterOS 7.25 Connection tracking](https://manual.mikrotik.com/docs/7.25/firewall-and-quality-of-service/connection-tracking/),
[connection list CLI reference](https://manual.mikrotik.com/docs/7.25/cli-reference/ip/firewall/connection/)
and [tracking settings CLI reference](https://manual.mikrotik.com/docs/7.25/cli-reference/ip/firewall/connection/tracking/).
