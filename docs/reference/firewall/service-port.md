# Firewall service helpers

RouterOS service helpers inspect selected protocols for connection tracking.
The official RouterOS 7.25 menu exposes built-in entries with a read-only name,
editable ports, and SIP-specific settings; it does not define a separate
`/ip/firewall/helper` menu or user-created helper entries.

## Tools

- `list_firewall_service_ports()` lists built-in helpers.
- `get_firewall_service_port(name)` reads one exact helper name.
- `update_firewall_service_port(name, ports?, sip_direct_media?, sip_timeout?)`
  updates the supported settings. `ports` is a list of port numbers from 0 to
  65535.
- `enable_firewall_service_port(name)` and `disable_firewall_service_port(name)`
  change the helper state and verify the result.

These helpers supply the `connection_type` matcher in IPv4 firewall filters.
Enable only the helpers needed by the network.

Official reference: [RouterOS 7.25 service-port CLI reference](https://manual.mikrotik.com/docs/7.25/cli-reference/ip/firewall/service-port/).
