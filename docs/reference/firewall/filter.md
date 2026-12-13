### Firewall Filter Rules Management

#### `create_filter_rule`
Creates a firewall filter rule on MikroTik device.
- Parameters:
  - `chain` (required): Chain type ("input", "forward", "output")
  - `action` (required): `accept`, `drop`, `reject`, `jump`, `log`, `passthrough`,
    `return`, `tarpit`, `fasttrack-connection`, `add-src-to-address-list` or `add-dst-to-address-list`
  - `src_address` (optional): Source address
  - `dst_address` (optional): Destination address
  - `src_port` (optional): Source port
  - `dst_port` (optional): Destination port
  - `protocol` (optional): Protocol
  - `in_interface` (optional): Input interface
  - `out_interface` (optional): Output interface
  - `in_interface_list` (optional): Input interface list
  - `out_interface_list` (optional): Output interface list
  - `connection_state` (optional): Connection state
  - `connection_nat_state` (optional): Connection NAT state
  - `connection_mark` / `packet_mark` (optional): Existing RouterOS marks to match
  - `src_address_type` / `dst_address_type` (optional): Address type matcher
  - `dscp`, `packet_size`, `time`, `tcp_mss`, `ttl`, `tos` (optional): Common packet/header matchers
  - `content`, `layer7_protocol`, `tls_host`, `src_mac_address` (optional): Payload and host matchers
  - `connection_bytes`, `connection_limit`, `connection_rate`, `dst_limit` (optional): Connection and rate matchers
  - `connection_type`, `icmp_options`, `ipsec_policy`, `ipv4_options` (optional): Connection helper, ICMP, IPsec policy, and IPv4 header matchers
  - `fragment` (optional): Match fragmented IPv4 packets
  - `ingress_priority`, `priority` (optional): Packet priority matchers, each from 0 to 63
  - `port` (optional): Match either source or destination port
  - `per_connection_classifier`, `nth`, `random` (optional): Traffic distribution matchers
  - `src_address_list` (optional): Source address list
  - `dst_address_list` (optional): Destination address list
  - `jump_target` (optional): Required for `action="jump"`
  - `reject_with` (optional): Reject response mode
  - `address_list` / `address_list_timeout` (optional): Parameters for address-list actions
  - `hw_offload` (optional): FastTrack hardware offload setting
  - `limit` (optional): Rate limit
  - `tcp_flags` (optional): TCP flags
  - `comment` (optional): Description
  - `disabled` (optional): Disable rule
  - `log` (optional): Enable logging
  - `log_prefix` (optional): Log prefix
  - `place_before` (optional): Rule placement
- Example:
  ```
  create_filter_rule(chain="input", action="accept", protocol="tcp", dst_port="22", src_address="192.168.1.0/24")
  ```

#### `list_filter_rules`
Lists firewall filter rules on MikroTik device.
- Parameters:
  - `chain_filter` (optional): Filter by chain
  - `action_filter` (optional): Filter by action
  - `src_address_filter` (optional): Filter by source address
  - `dst_address_filter` (optional): Filter by destination address
  - `protocol_filter` (optional): Filter by protocol
  - `interface_filter` (optional): Filter by interface
  - `disabled_only` (optional): Show only disabled rules
  - `invalid_only` (optional): Show only invalid rules
  - `dynamic_only` (optional): Show only dynamic rules
  - `stats` (optional): Include packet and byte counters
- Example:
  ```
  list_filter_rules(chain_filter="input")
  ```

#### `get_filter_rule`
Gets detailed information about a specific firewall filter rule.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  get_filter_rule(rule_id="*1")
  ```

#### `update_filter_rule`
Updates an existing firewall filter rule.
- Parameters:
  - `rule_id` (required): Rule ID
  - All parameters from `create_filter_rule` except `place_before` (optional); use `move_filter_rule` to change the position
- Example:
  ```
  update_filter_rule(rule_id="*1", comment="Updated rule")
  ```

#### `remove_filter_rule`
Removes a firewall filter rule from MikroTik device.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  remove_filter_rule(rule_id="*1")
  ```

#### `move_filter_rule`
Moves a firewall filter rule to a different position.
- Parameters:
  - `rule_id` (required): Rule ID
  - `destination` (required): New position
- Example:
  ```
  move_filter_rule(rule_id="*1", destination=0)
  ```

#### `enable_filter_rule`
Enables a firewall filter rule.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  enable_filter_rule(rule_id="*1")
  ```

#### `disable_filter_rule`
Disables a firewall filter rule.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  disable_filter_rule(rule_id="*1")
  ```

#### Counter tools

- `reset_filter_rule_counters(rule_id)` resets one rule's counters.
- `reset_all_filter_counters()` resets counters for every rule in the IPv4 filter table.

Both reset tools are destructive operations. Use `list_filter_rules(stats=true)` to inspect packet and byte counters.

#### `create_basic_firewall_setup`
Creates a basic firewall setup with common security rules.
- Parameters: None
- Example:
  ```
  create_basic_firewall_setup()
  ```

