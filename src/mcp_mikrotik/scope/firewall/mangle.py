"""Manage RouterOS IPv4 firewall mangle rules."""

import re
from typing import Literal, Optional

from mcp.server.mcpserver import Context

from ...app import DESTRUCTIVE, READ, WRITE, WRITE_IDEMPOTENT, annotate, mcp
from ...connector import execute_mikrotik_command
from .._shared.quoting import ros_quoted
from .._shared.results import refused
from .._shared.selectors import _ID_RE, item_at_position, move_to_position, resolve_item_id
from ._counters import reset_all_counters, reset_rule_counters

MangleAction = Literal[
    "accept", "jump", "return", "log", "passthrough", "add-src-to-address-list",
    "add-dst-to-address-list", "sniff-tzsp", "sniff-pc", "drop", "mark-packet",
    "mark-connection", "change-mss", "change-dscp", "strip-ipv4-options", "change-ttl",
    "mark-routing", "set-priority", "clear-df", "fasttrack-connection", "route",
]
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.*:/,!+%=-]+$")
_CHAIN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

_MATCHERS = (
    "src-address", "dst-address", "src-port", "dst-port", "port", "protocol",
    "in-interface", "out-interface", "in-interface-list", "out-interface-list",
    "in-bridge-port", "out-bridge-port", "in-bridge-port-list", "out-bridge-port-list",
    "src-address-list", "dst-address-list", "src-address-type", "dst-address-type",
    "connection-state", "connection-nat-state", "connection-mark", "connection-type",
    "connection-bytes", "connection-limit", "connection-rate", "packet-mark",
    "routing-mark", "tcp-flags", "tcp-mss", "icmp-options", "ipv4-options", "fragment",
    "dscp", "tos", "ttl", "packet-size", "content", "layer7-protocol", "p2p", "hotspot",
    "psd", "limit", "dst-limit", "time", "random", "nth", "per-connection-classifier",
    "src-mac-address", "ingress-priority", "priority", "ipsec-policy", "realm", "tls-host",
)
_ACTION_FIELDS = (
    "jump-target", "new-packet-mark", "new-connection-mark", "new-routing-mark", "new-mss",
    "new-dscp", "new-priority", "new-ttl", "address-list", "address-list-timeout",
    "sniff-target", "sniff-target-port", "sniff-id", "route-dst", "passthrough",
)
_QUOTED_FIELDS = {
    "in-interface", "out-interface", "in-interface-list", "out-interface-list",
    "in-bridge-port", "out-bridge-port", "in-bridge-port-list", "out-bridge-port-list",
    "src-address-list", "dst-address-list", "connection-mark", "packet-mark", "routing-mark",
    "layer7-protocol", "new-packet-mark", "new-connection-mark", "new-routing-mark",
    "jump-target", "address-list", "tls-host", "content",
}


def _valid_value(value: str) -> bool:
    return bool(_TOKEN_RE.fullmatch(value))


def _format_fields(values: dict[str, Optional[str | bool]]) -> tuple[list[str], Optional[str]]:
    result = []
    for key, value in values.items():
        if value is None:
            continue
        if isinstance(value, bool):
            result.append(f"{key}={'yes' if value else 'no'}")
            continue
        if not value:
            result.append(f"!{key}")
            continue
        if key in _QUOTED_FIELDS:
            result.append(f'{key}="{ros_quoted(value)}"')
            continue
        if not _valid_value(value):
            return [], f"Invalid value for {key}. Use RouterOS tokens without spaces or command separators."
        result.append(f"{key}={value}")
    return result, None


async def _resolve(rule_id: str, ctx: Context, device: Optional[str]) -> Optional[str]:
    return await resolve_item_id("/ip firewall mangle", rule_id, ctx, device, execute_mikrotik_command)


@mcp.tool(name="create_mangle_rule", annotations=annotate(WRITE, "Create Mangle Rule"))
async def mikrotik_create_mangle_rule(
    ctx: Context,
    chain: str,
    action: MangleAction,
    src_address: Optional[str] = None,
    dst_address: Optional[str] = None,
    src_port: Optional[str] = None,
    dst_port: Optional[str] = None,
    port: Optional[str] = None,
    protocol: Optional[str] = None,
    in_interface: Optional[str] = None,
    out_interface: Optional[str] = None,
    in_interface_list: Optional[str] = None,
    out_interface_list: Optional[str] = None,
    connection_state: Optional[str] = None,
    connection_nat_state: Optional[str] = None,
    connection_mark: Optional[str] = None,
    connection_type: Optional[str] = None,
    connection_bytes: Optional[str] = None,
    connection_limit: Optional[str] = None,
    connection_rate: Optional[str] = None,
    packet_mark: Optional[str] = None,
    routing_mark: Optional[str] = None,
    in_bridge_port: Optional[str] = None,
    out_bridge_port: Optional[str] = None,
    in_bridge_port_list: Optional[str] = None,
    out_bridge_port_list: Optional[str] = None,
    src_address_type: Optional[str] = None,
    dst_address_type: Optional[str] = None,
    tcp_flags: Optional[str] = None,
    tcp_mss: Optional[str] = None,
    icmp_options: Optional[str] = None,
    ipv4_options: Optional[str] = None,
    fragment: Optional[bool] = None,
    dscp: Optional[str] = None,
    ttl: Optional[str] = None,
    tos: Optional[str] = None,
    packet_size: Optional[str] = None,
    content: Optional[str] = None,
    layer7_protocol: Optional[str] = None,
    p2p: Optional[str] = None,
    hotspot: Optional[str] = None,
    psd: Optional[str] = None,
    limit: Optional[str] = None,
    dst_limit: Optional[str] = None,
    time: Optional[str] = None,
    random: Optional[str] = None,
    nth: Optional[str] = None,
    per_connection_classifier: Optional[str] = None,
    src_mac_address: Optional[str] = None,
    ingress_priority: Optional[str] = None,
    priority: Optional[str] = None,
    ipsec_policy: Optional[str] = None,
    realm: Optional[str] = None,
    tls_host: Optional[str] = None,
    src_address_list: Optional[str] = None,
    dst_address_list: Optional[str] = None,
    jump_target: Optional[str] = None,
    new_packet_mark: Optional[str] = None,
    new_connection_mark: Optional[str] = None,
    new_routing_mark: Optional[str] = None,
    new_mss: Optional[str] = None,
    new_dscp: Optional[str] = None,
    new_priority: Optional[str] = None,
    new_ttl: Optional[str] = None,
    address_list: Optional[str] = None,
    address_list_timeout: Optional[str] = None,
    sniff_target: Optional[str] = None,
    sniff_target_port: Optional[str] = None,
    sniff_id: Optional[str] = None,
    route_dst: Optional[str] = None,
    passthrough: Optional[bool] = None,
    comment: Optional[str] = None,
    disabled: bool = False,
    log: bool = False,
    log_prefix: Optional[str] = None,
    place_before: Optional[str] = None,
    device: Optional[str] = None,
) -> str:
    """Creates an IPv4 firewall mangle rule."""
    await ctx.info(f"Creating mangle rule: chain={chain}, action={action}")
    if not _CHAIN_RE.fullmatch(chain):
        return "Invalid chain name. Use letters, numbers, dot, underscore or hyphen (up to 64 characters)."
    current = locals()
    values = {name: current[name.replace("-", "_")] for name in _MATCHERS if name.replace("-", "_") in current}
    values.update({name: current[name.replace("-", "_")] for name in _ACTION_FIELDS if name.replace("-", "_") in current})
    fields, error = _format_fields(values)
    if error:
        return error
    if action == "jump" and not jump_target:
        return "jump_target is required when action='jump'."
    if action == "mark-packet" and not new_packet_mark:
        return "new_packet_mark is required when action='mark-packet'."
    if action == "mark-connection" and not new_connection_mark:
        return "new_connection_mark is required when action='mark-connection'."
    if action == "mark-routing" and not new_routing_mark:
        return "new_routing_mark is required when action='mark-routing'."
    if action == "change-mss" and not new_mss:
        return "new_mss is required when action='change-mss'."
    if action == "change-dscp" and not new_dscp:
        return "new_dscp is required when action='change-dscp'."
    if action == "change-ttl" and not new_ttl:
        return "new_ttl is required when action='change-ttl'."
    if action == "set-priority" and not new_priority:
        return "new_priority is required when action='set-priority'."
    if action == "route" and not route_dst:
        return "route_dst is required when action='route'."
    if action == "route" and chain != "prerouting":
        return "The route action is only supported in the prerouting chain."
    if action == "sniff-tzsp" and not sniff_target:
        return "sniff_target is required when action='sniff-tzsp'."
    if action in ("add-src-to-address-list", "add-dst-to-address-list") and not address_list:
        return "address_list is required when adding an address to a list."
    if comment:
        fields.append(f'comment="{ros_quoted(comment)}"')
    if disabled:
        fields.append("disabled=yes")
    if log:
        fields.append("log=yes")
        if log_prefix:
            fields.append(f'log-prefix="{ros_quoted(log_prefix)}"')
    if place_before:
        if place_before.isdigit():
            place_before = await item_at_position("/ip firewall mangle", int(place_before), ctx, device, execute_mikrotik_command)
        if not _ID_RE.fullmatch(place_before):
            return "place_before must be a rule position or internal ID (for example 0 or *1A)."
        fields.append(f"place-before={place_before}")
    command = f"/ip firewall mangle add chain={chain} action={action} " + " ".join(fields)
    result = await execute_mikrotik_command(f":put [{command}]", ctx, device=device)
    rule_id = result.strip()
    if not _ID_RE.fullmatch(rule_id):
        return f"Failed to create mangle rule: {rule_id or 'no rule ID returned'}"
    details = await execute_mikrotik_command(f"/ip firewall mangle print detail where .id={rule_id}", ctx, device=device)
    return f"Mangle rule created successfully (ID {rule_id}):\n\n{details}" if details.strip() else f"Mangle rule created successfully with ID {rule_id}."


@mcp.tool(name="list_mangle_rules", annotations=annotate(READ, "List Mangle Rules"))
async def mikrotik_list_mangle_rules(
    ctx: Context, chain_filter: Optional[str] = None, action_filter: Optional[str] = None,
    comment_filter: Optional[str] = None, disabled_only: bool = False,
    invalid_only: bool = False, dynamic_only: bool = False, stats: bool = False,
    device: Optional[str] = None,
) -> str:
    """Lists IPv4 firewall mangle rules."""
    await ctx.info(f"Listing mangle rules: chain={chain_filter}, action={action_filter}")
    filters = []
    for key, value in (("chain", chain_filter), ("action", action_filter)):
        if value:
            if not _valid_value(value):
                return f"Invalid {key} filter."
            filters.append(f'{key}="{value}"')
    if comment_filter:
        filters.append(f'comment~"{ros_quoted(comment_filter)}"')
    if disabled_only:
        filters.append("disabled=yes")
    if invalid_only:
        filters.append("invalid=yes")
    if dynamic_only:
        filters.append("dynamic=yes")
    command = "/ip firewall mangle print" + (" stats" if stats else "")
    if filters:
        command += " where " + " ".join(filters)
    result = await execute_mikrotik_command(command, ctx, device=device)
    return f"MANGLE RULES{' (STATS)' if stats else ''}:\n\n{result}" if result.strip() else "No mangle rules found matching the criteria."


@mcp.tool(name="get_mangle_rule", annotations=annotate(READ, "Get Mangle Rule"))
async def mikrotik_get_mangle_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Gets detailed information about one IPv4 firewall mangle rule."""
    await ctx.info(f"Getting mangle rule: rule_id={rule_id}")
    resolved = await _resolve(rule_id, ctx, device)
    if resolved is None:
        return f"Mangle rule '{rule_id}' not found."
    result = await execute_mikrotik_command(f"/ip firewall mangle print detail where .id={resolved}", ctx, device=device)
    if "chain=" not in result:
        return f"Mangle rule '{rule_id}' not found."
    return f"MANGLE RULE DETAILS:\n\n{result}"


@mcp.tool(name="update_mangle_rule", annotations=annotate(WRITE_IDEMPOTENT, "Update Mangle Rule"))
async def mikrotik_update_mangle_rule(
    ctx: Context, rule_id: str, chain: Optional[str] = None, action: Optional[MangleAction] = None,
    src_address: Optional[str] = None, dst_address: Optional[str] = None,
    src_port: Optional[str] = None, dst_port: Optional[str] = None, port: Optional[str] = None,
    protocol: Optional[str] = None, in_interface: Optional[str] = None, out_interface: Optional[str] = None,
    in_interface_list: Optional[str] = None, out_interface_list: Optional[str] = None,
    connection_state: Optional[str] = None, connection_mark: Optional[str] = None,
    connection_nat_state: Optional[str] = None, connection_type: Optional[str] = None,
    connection_bytes: Optional[str] = None, connection_limit: Optional[str] = None,
    connection_rate: Optional[str] = None,
    packet_mark: Optional[str] = None, routing_mark: Optional[str] = None,
    in_bridge_port: Optional[str] = None, out_bridge_port: Optional[str] = None,
    in_bridge_port_list: Optional[str] = None, out_bridge_port_list: Optional[str] = None,
    src_address_type: Optional[str] = None, dst_address_type: Optional[str] = None,
    tcp_flags: Optional[str] = None, tcp_mss: Optional[str] = None, dscp: Optional[str] = None,
    icmp_options: Optional[str] = None, ipv4_options: Optional[str] = None,
    fragment: Optional[bool] = None, ttl: Optional[str] = None, tos: Optional[str] = None,
    packet_size: Optional[str] = None, content: Optional[str] = None,
    layer7_protocol: Optional[str] = None, p2p: Optional[str] = None, hotspot: Optional[str] = None,
    psd: Optional[str] = None, limit: Optional[str] = None, dst_limit: Optional[str] = None,
    time: Optional[str] = None, random: Optional[str] = None, nth: Optional[str] = None,
    per_connection_classifier: Optional[str] = None, src_mac_address: Optional[str] = None,
    ingress_priority: Optional[str] = None, priority: Optional[str] = None,
    ipsec_policy: Optional[str] = None, realm: Optional[str] = None, tls_host: Optional[str] = None,
    src_address_list: Optional[str] = None, dst_address_list: Optional[str] = None,
    jump_target: Optional[str] = None, new_packet_mark: Optional[str] = None,
    new_connection_mark: Optional[str] = None, new_routing_mark: Optional[str] = None,
    new_mss: Optional[str] = None, new_dscp: Optional[str] = None, new_priority: Optional[str] = None,
    new_ttl: Optional[str] = None, address_list: Optional[str] = None,
    address_list_timeout: Optional[str] = None, sniff_target: Optional[str] = None,
    sniff_target_port: Optional[str] = None, sniff_id: Optional[str] = None,
    route_dst: Optional[str] = None, comment: Optional[str] = None,
    passthrough: Optional[bool] = None,
    disabled: Optional[bool] = None, log: Optional[bool] = None, log_prefix: Optional[str] = None,
    device: Optional[str] = None,
) -> str:
    """Updates an IPv4 firewall mangle rule."""
    await ctx.info(f"Updating mangle rule: rule_id={rule_id}")
    resolved = await _resolve(rule_id, ctx, device)
    if resolved is None:
        return f"Mangle rule '{rule_id}' not found."
    if chain is not None and not _CHAIN_RE.fullmatch(chain):
        return "Invalid chain name."
    current = locals()
    values = {name: current[name.replace("-", "_")] for name in _MATCHERS if name.replace("-", "_") in current}
    values.update({name: current[name.replace("-", "_")] for name in _ACTION_FIELDS if name.replace("-", "_") in current})
    fields, error = _format_fields(values)
    if error:
        return error
    if chain is not None:
        fields.append(f"chain={chain}")
    if action is not None:
        fields.append(f"action={action}")
    if comment is not None:
        fields.append(f'comment="{ros_quoted(comment)}"' if comment else "!comment")
    if disabled is not None:
        fields.append(f"disabled={'yes' if disabled else 'no'}")
    if log is not None:
        fields.append(f"log={'yes' if log else 'no'}")
    if log_prefix is not None:
        fields.append(f'log-prefix="{ros_quoted(log_prefix)}"' if log_prefix else "!log-prefix")
    if not fields:
        return "No mangle rule fields were provided to update."
    command = f"/ip firewall mangle set {resolved} " + " ".join(fields)
    result = await execute_mikrotik_command(command, ctx, device=device)
    if refused(result):
        return f"Failed to update mangle rule: {result}"
    return f"Mangle rule '{resolved}' updated successfully."


@mcp.tool(name="remove_mangle_rule", annotations=annotate(DESTRUCTIVE, "Remove Mangle Rule"))
async def mikrotik_remove_mangle_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Removes an IPv4 firewall mangle rule."""
    await ctx.info(f"Removing mangle rule: rule_id={rule_id}")
    resolved = await _resolve(rule_id, ctx, device)
    if resolved is None:
        return f"Mangle rule '{rule_id}' not found."
    result = await execute_mikrotik_command(f"/ip firewall mangle remove {resolved}", ctx, device=device)
    return f"Failed to remove mangle rule: {result}" if refused(result) else f"Mangle rule '{resolved}' removed."


@mcp.tool(name="move_mangle_rule", annotations=annotate(WRITE_IDEMPOTENT, "Move Mangle Rule"))
async def mikrotik_move_mangle_rule(ctx: Context, rule_id: str, destination: int, device: Optional[str] = None) -> str:
    """Moves an IPv4 firewall mangle rule to another position."""
    await ctx.info(f"Moving mangle rule: rule_id={rule_id}, destination={destination}")
    resolved = await _resolve(rule_id, ctx, device)
    if resolved is None:
        return f"Mangle rule '{rule_id}' not found."
    result = await move_to_position("/ip firewall mangle", resolved, destination, ctx, device, execute_mikrotik_command)
    if result.strip():
        return f"Failed to move mangle rule: {result}"
    return f"Mangle rule '{resolved}' moved to position {destination}."


async def _set_rule_enabled(ctx: Context, rule_id: str, enabled: bool, device: Optional[str]) -> str:
    resolved = await _resolve(rule_id, ctx, device)
    if resolved is None:
        return f"Mangle rule '{rule_id}' not found."
    operation = "enable" if enabled else "disable"
    result = await execute_mikrotik_command(f"/ip firewall mangle {operation} {resolved}", ctx, device=device)
    return f"Failed to {operation} mangle rule: {result}" if refused(result) else f"Mangle rule '{resolved}' {operation}d."


@mcp.tool(name="enable_mangle_rule", annotations=annotate(WRITE_IDEMPOTENT, "Enable Mangle Rule"))
async def mikrotik_enable_mangle_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Enables an IPv4 firewall mangle rule."""
    await ctx.info(f"Enabling mangle rule: rule_id={rule_id}")
    return await _set_rule_enabled(ctx, rule_id, True, device)


@mcp.tool(name="disable_mangle_rule", annotations=annotate(WRITE_IDEMPOTENT, "Disable Mangle Rule"))
async def mikrotik_disable_mangle_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Disables an IPv4 firewall mangle rule."""
    await ctx.info(f"Disabling mangle rule: rule_id={rule_id}")
    return await _set_rule_enabled(ctx, rule_id, False, device)


@mcp.tool(name="reset_mangle_rule_counters", annotations=annotate(DESTRUCTIVE, "Reset Mangle Rule Counters"))
async def mikrotik_reset_mangle_rule_counters(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Resets packet and byte counters for one mangle rule."""
    await ctx.info(f"Resetting mangle rule counters: rule_id={rule_id}")
    return await reset_rule_counters("/ip firewall mangle", "mangle", rule_id, ctx, device, execute_mikrotik_command)


@mcp.tool(name="reset_all_mangle_counters", annotations=annotate(DESTRUCTIVE, "Reset All Mangle Counters"))
async def mikrotik_reset_all_mangle_counters(ctx: Context, device: Optional[str] = None) -> str:
    """Resets packet and byte counters for every mangle rule."""
    await ctx.info("Resetting all mangle rule counters")
    return await reset_all_counters("/ip firewall mangle", "mangle", ctx, device, execute_mikrotik_command)
