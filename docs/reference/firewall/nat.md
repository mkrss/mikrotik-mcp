# NAT Rules Management

## `create_nat_rule`
Creates a NAT rule on MikroTik device.
- Parameters:
  - `chain` (required): `srcnat`, `dstnat`, `input` or `output`
  - `action` (required): RouterOS NAT action, including `src-nat`, `dst-nat`,
    `masquerade`, `redirect`, `netmap`, `same`, `endpoint-independent-nat` and `socksify`
  - `src_address` (optional): Source address
  - `dst_address` (optional): Destination address
  - `src_port` (optional): Source port
  - `dst_port` (optional): Destination port
  - `protocol` (optional): Protocol
  - `in_interface` (optional): Input interface
  - `out_interface` (optional): Output interface
  - `in_interface_list` / `out_interface_list` (optional): Interface-list matchers
  - `src_address_list` / `dst_address_list` (optional): Address-list matchers
  - `src_address_type` / `dst_address_type` (optional): Address type matchers
  - `connection_mark`, `connection_state`, `connection_nat_state`, `connection_limit`, `packet_mark` (optional): Connection/packet matchers
  - `connection_bytes`, `connection_rate`, `dscp`, `dst_limit`, `layer7_protocol`, `limit`, `packet_size`, `src_mac_address`, `tcp_mss`, `time`, `tos`, `ttl` (optional): Additional packet and connection matchers
  - `jump_target` (optional): Required for `action="jump"`
  - `address_list` / `address_list_timeout` (optional): Parameters for address-list actions
  - `to_addresses` (optional): Translation addresses
  - `to_ports` (optional): Translation ports
  - `randomise_ports`, `same_not_by_dst` (optional): NAT action flags
  - `socks5_server`, `socks5_port`, `socksify_service` (optional): `socksify` action settings
  - `comment` (optional): Description
  - `disabled` (optional): Disable rule
  - `log` (optional): Enable logging
  - `log_prefix` (optional): Log prefix
  - `place_before` (optional): Rule placement
- Example:
  ```
  create_nat_rule(chain="srcnat", action="masquerade", out_interface="ether1")
  create_nat_rule(chain="input", action="dst-nat", protocol="tcp", dst_port="443", to_addresses="192.0.2.10")
  ```

## `list_nat_rules`
Lists NAT rules on MikroTik device.
- Parameters:
  - `chain_filter` (optional): Filter by chain
  - `action_filter` (optional): Filter by action
  - `src_address_filter` (optional): Filter by source address
  - `dst_address_filter` (optional): Filter by destination address
  - `protocol_filter` (optional): Filter by protocol
  - `interface_filter` (optional): Filter by interface
  - `disabled_only` (optional): Show only disabled rules
  - `invalid_only` (optional): Show only invalid rules
  - `stats` (optional): Include packet and byte counters
- Example:
  ```
  list_nat_rules(chain_filter="srcnat")
  ```

## `get_nat_rule`
Gets detailed information about a specific NAT rule.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  get_nat_rule(rule_id="*1")
  ```

## `update_nat_rule`
Updates an existing NAT rule.
- Parameters:
  - `rule_id` (required): Rule ID
  - All parameters from `create_nat_rule` except `place_before` (optional); use `move_nat_rule` to change the position
- Example:
  ```
  update_nat_rule(rule_id="*1", comment="Updated NAT rule")
  ```

## `remove_nat_rule`
Removes a NAT rule from MikroTik device.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  remove_nat_rule(rule_id="*1")
  ```

## `move_nat_rule`
Moves a NAT rule to a different position.
- Parameters:
  - `rule_id` (required): Rule ID
  - `destination` (required): New position
- Example:
  ```
  move_nat_rule(rule_id="*1", destination=0)
  ```

## `enable_nat_rule`
Enables a NAT rule.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  enable_nat_rule(rule_id="*1")
  ```

## `disable_nat_rule`
Disables a NAT rule.
- Parameters:
  - `rule_id` (required): Rule ID
- Example:
  ```
  disable_nat_rule(rule_id="*1")
  ```

`reset_nat_rule_counters(rule_id)` resets one rule's counters;
`reset_all_nat_counters()` resets counters for every rule in the NAT table.
Both are destructive operations. Use `list_nat_rules(stats=true)` to inspect
the counters.
