# Firewall Layer7 patterns

Layer7 patterns are named POSIX regular expressions used by IPv4 firewall
rules through the `layer7_protocol` matcher.

## Tools

- `create_layer7_pattern(name, regexp)` creates a pattern.
- `list_layer7_patterns(name_filter?)` lists configured patterns.
- `get_layer7_pattern(pattern_id)` reads one pattern by internal ID or position.
- `update_layer7_pattern(pattern_id, name?, regexp?)` updates a pattern. Pass
  an empty `regexp` to clear it.
- `remove_layer7_pattern(pattern_id)` removes a pattern.

RouterOS evaluates Layer7 expressions case-insensitively. Matching is
resource-intensive: constrain traffic with regular protocol, port, address and
connection-state matchers first. The matcher needs to observe both traffic
directions; rules outside `forward` may need a corresponding rule in the
opposite direction.

Official references: [RouterOS 7.25 Layer7 guide](https://manual.mikrotik.com/docs/7.25/firewall-and-quality-of-service/firewall/layer7/)
and [Layer7 CLI reference](https://manual.mikrotik.com/docs/7.25/cli-reference/ip/firewall/layer7-protocol/).
