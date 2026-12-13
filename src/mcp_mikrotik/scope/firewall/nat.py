import re
from typing import Literal, Optional
from mcp.server.mcpserver import Context
from ...connector import execute_mikrotik_command
from .._shared.quoting import ros_quoted
from ...app import mcp, READ, WRITE, WRITE_IDEMPOTENT, DESTRUCTIVE, annotate
from .._shared.selectors import _ID_RE, resolve_item_id, item_count, item_at_position, move_to_position, has_item_rows
from .._shared.results import refused, no_such_item
from ._counters import reset_all_counters, reset_rule_counters

NatChain = Literal["srcnat", "dstnat", "input", "output"]
NatAction = Literal[
    "accept", "jump", "return", "log", "passthrough", "add-src-to-address-list",
    "add-dst-to-address-list", "src-nat", "masquerade", "dst-nat", "redirect", "same",
    "netmap", "endpoint-independent-nat", "socksify",
]
_NAT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.*:/,!+%=-]+$")


def _nat_option(field: str, value: str, quoted: bool = False) -> str:
    if quoted:
        return f'{field}="{ros_quoted(value)}"'
    if not _NAT_TOKEN_RE.fullmatch(value):
        raise ValueError(f"Invalid value for {field}.")
    return f"{field}={value}"

@mcp.tool(name="create_nat_rule", annotations=annotate(WRITE, "Create NAT Rule"))
async def mikrotik_create_nat_rule(
    ctx: Context,
    chain: NatChain,
    action: NatAction,
    src_address: Optional[str] = None,
    dst_address: Optional[str] = None,
    src_port: Optional[str] = None,
    dst_port: Optional[str] = None,
    protocol: Optional[str] = None,
    in_interface: Optional[str] = None,
    out_interface: Optional[str] = None,
    in_interface_list: Optional[str] = None,
    out_interface_list: Optional[str] = None,
    src_address_list: Optional[str] = None,
    dst_address_list: Optional[str] = None,
    src_address_type: Optional[str] = None,
    dst_address_type: Optional[str] = None,
    connection_mark: Optional[str] = None,
    connection_state: Optional[str] = None,
    connection_nat_state: Optional[str] = None,
    connection_limit: Optional[str] = None,
    connection_bytes: Optional[str] = None,
    connection_rate: Optional[str] = None,
    dscp: Optional[str] = None,
    dst_limit: Optional[str] = None,
    layer7_protocol: Optional[str] = None,
    limit: Optional[str] = None,
    packet_size: Optional[str] = None,
    packet_mark: Optional[str] = None,
    src_mac_address: Optional[str] = None,
    tcp_mss: Optional[str] = None,
    time: Optional[str] = None,
    tos: Optional[str] = None,
    ttl: Optional[str] = None,
    jump_target: Optional[str] = None,
    address_list: Optional[str] = None,
    address_list_timeout: Optional[str] = None,
    to_addresses: Optional[str] = None,
    to_ports: Optional[str] = None,
    randomise_ports: Optional[bool] = None,
    same_not_by_dst: Optional[bool] = None,
    socks5_server: Optional[str] = None,
    socks5_port: Optional[str] = None,
    socksify_service: Optional[str] = None,
    comment: Optional[str] = None,
    disabled: bool = False,
    log: bool = False,
    log_prefix: Optional[str] = None,
    place_before: Optional[str] = None,
    device: Optional[str] = None
) -> str:
    """Creates a NAT rule in one of the four RouterOS v7 chains on the MikroTik device.

    Notes:
        to_addresses: single IP or range e.g. "10.0.0.1" or "10.0.0.1-10.0.0.10"
        to_ports: single port or range e.g. "8080" or "8080-8090"
        place_before: rule number or ID (*N) to insert before e.g. "0" or "*3"
    """
    await ctx.info(f"Creating NAT rule: chain={chain}, action={action}")

    srcnat_actions = {
        "accept", "jump", "return", "log", "passthrough", "add-src-to-address-list",
        "add-dst-to-address-list", "src-nat", "masquerade", "same", "netmap",
        "endpoint-independent-nat", "socksify",
    }
    dstnat_actions = {
        "accept", "jump", "return", "log", "passthrough", "add-src-to-address-list",
        "add-dst-to-address-list", "dst-nat", "redirect", "same", "netmap",
        "endpoint-independent-nat", "socksify",
    }
    if chain == "srcnat" and action not in srcnat_actions:
        return f"Error: Invalid action '{action}' for srcnat."
    if chain == "dstnat" and action not in dstnat_actions:
        return f"Error: Invalid action '{action}' for dstnat."

    if action == "jump" and not jump_target:
        return "jump_target is required when action='jump'."
    if action in ("add-src-to-address-list", "add-dst-to-address-list") and not address_list:
        return "address_list is required for an address-list action."
    if action == "socksify" and not (socksify_service or (socks5_server and socks5_port)):
        return "socksify requires socksify_service or both socks5_server and socks5_port."

    # Build the command
    cmd = f"/ip firewall nat add chain={chain} action={action}"

    options = {
        "in-interface-list": (in_interface_list, True), "out-interface-list": (out_interface_list, True),
        "src-address-list": (src_address_list, True), "dst-address-list": (dst_address_list, True),
        "src-address-type": (src_address_type, False), "dst-address-type": (dst_address_type, False),
        "connection-mark": (connection_mark, True), "connection-state": (connection_state, False),
        "connection-nat-state": (connection_nat_state, False), "connection-limit": (connection_limit, False),
        "connection-bytes": (connection_bytes, False), "connection-rate": (connection_rate, False),
        "dscp": (dscp, False), "dst-limit": (dst_limit, False),
        "layer7-protocol": (layer7_protocol, True), "limit": (limit, False),
        "packet-size": (packet_size, False), "src-mac-address": (src_mac_address, False),
        "tcp-mss": (tcp_mss, False), "time": (time, False), "tos": (tos, False),
        "ttl": (ttl, False),
        "packet-mark": (packet_mark, True), "jump-target": (jump_target, True),
        "address-list": (address_list, True), "address-list-timeout": (address_list_timeout, False),
        "socks5-server": (socks5_server, False), "socks5-port": (socks5_port, False),
        "socksify-service": (socksify_service, True),
    }
    try:
        for field, (value, quoted) in options.items():
            if value:
                cmd += " " + _nat_option(field, value, quoted)
    except ValueError as exc:
        return str(exc)
    if randomise_ports is not None:
        cmd += f" randomise-ports={'yes' if randomise_ports else 'no'}"
    if same_not_by_dst is not None:
        cmd += f" same-not-by-dst={'yes' if same_not_by_dst else 'no'}"

    # Add optional parameters
    if src_address:
        cmd += f" src-address={src_address}"

    if dst_address:
        cmd += f" dst-address={dst_address}"

    if src_port:
        cmd += f" src-port={src_port}"

    if dst_port:
        cmd += f" dst-port={dst_port}"

    if protocol:
        cmd += f" protocol={protocol}"

    if in_interface:
        cmd += f' in-interface="{ros_quoted(in_interface)}"'

    if out_interface:
        cmd += f' out-interface="{ros_quoted(out_interface)}"'

    if to_addresses:
        cmd += f" to-addresses={to_addresses}"

    if to_ports:
        cmd += f" to-ports={to_ports}"

    if comment:
        cmd += f' comment="{ros_quoted(comment)}"'

    if disabled:
        cmd += " disabled=yes"

    if log:
        cmd += " log=yes"
        if log_prefix:
            cmd += f' log-prefix="{ros_quoted(log_prefix)}"'

    if place_before:
        cmd += f" place-before={place_before}"

    # Wrapping the add in `:put [...]` makes RouterOS echo the new internal id. A plain add prints nothing, and the old
    # fallback (`print from=<last>`) read item numbers that only exist after a print in the same session, but every command
    # here has its own connection: the reply ended in "no such item" even though the rule had been created. The id also
    # is the positive evidence of success, because a refused add prints an error and no id.
    result = await execute_mikrotik_command(f":put [{cmd}]", ctx, device=device)

    new_id = result.strip()
    if not _ID_RE.fullmatch(new_id):
        return f"Failed to create NAT rule: {new_id or 'no rule ID returned'}"

    details = await execute_mikrotik_command(f"/ip firewall nat print detail where .id={new_id}", ctx, device=device)
    if details.strip():
        return f"NAT rule created successfully (ID {new_id}):\n\n{details}"
    return f"NAT rule created successfully with ID: {new_id}"

@mcp.tool(name="list_nat_rules", annotations=annotate(READ, "List NAT Rules"))
async def mikrotik_list_nat_rules(
    ctx: Context,
    chain_filter: Optional[str] = None,
    action_filter: Optional[str] = None,
    src_address_filter: Optional[str] = None,
    dst_address_filter: Optional[str] = None,
    protocol_filter: Optional[str] = None,
    interface_filter: Optional[str] = None,
    disabled_only: bool = False,
    invalid_only: bool = False,
    stats: bool = False,
    device: Optional[str] = None
) -> str:
    """Lists NAT rules on the MikroTik device."""
    await ctx.info(f"Listing NAT rules with filters: chain={chain_filter}, action={action_filter}")

    # Build the command
    cmd = "/ip firewall nat print" + (" stats" if stats else "")

    # Add filters
    filters = []
    if chain_filter:
        filters.append(f'chain="{chain_filter}"')
    if action_filter:
        filters.append(f'action="{action_filter}"')
    if src_address_filter:
        filters.append(f'src-address~"{src_address_filter}"')
    if dst_address_filter:
        filters.append(f'dst-address~"{dst_address_filter}"')
    if protocol_filter:
        filters.append(f'protocol="{protocol_filter}"')
    if interface_filter:
        filters.append(f'(in-interface~"{interface_filter}" or out-interface~"{interface_filter}")')
    if disabled_only:
        filters.append("disabled=yes")
    if invalid_only:
        filters.append("invalid=yes")

    if filters:
        cmd += " where " + " ".join(filters)

    result = await execute_mikrotik_command(cmd, ctx, device=device)

    # Check for empty result
    if not result or result.strip() == "" or result.strip() == "no such item":
        return "No NAT rules found matching the criteria."

    return f"NAT RULES{' (STATS)' if stats else ''}:\n\n{result}"

@mcp.tool(name="get_nat_rule", annotations=annotate(READ, "Get NAT Rule"))
async def mikrotik_get_nat_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Gets detailed information about a specific NAT rule.

    Notes:
        rule_id: use the ID from list output e.g. "*1" or "0"
    """
    await ctx.info(f"Getting NAT rule details: rule_id={rule_id}")

    cmd = f"/ip firewall nat print detail where .id={rule_id}"
    result = await execute_mikrotik_command(cmd, ctx, device=device)

    if not has_item_rows(result):
        return f"NAT rule with ID '{rule_id}' not found."

    return f"NAT RULE DETAILS:\n\n{result}"

@mcp.tool(name="update_nat_rule", annotations=annotate(WRITE_IDEMPOTENT, "Update NAT Rule"))
async def mikrotik_update_nat_rule(
    ctx: Context,
    rule_id: str,
    chain: Optional[NatChain] = None,
    action: Optional[NatAction] = None,
    src_address: Optional[str] = None,
    dst_address: Optional[str] = None,
    src_port: Optional[str] = None,
    dst_port: Optional[str] = None,
    protocol: Optional[str] = None,
    in_interface: Optional[str] = None,
    out_interface: Optional[str] = None,
    in_interface_list: Optional[str] = None,
    out_interface_list: Optional[str] = None,
    src_address_list: Optional[str] = None,
    dst_address_list: Optional[str] = None,
    src_address_type: Optional[str] = None,
    dst_address_type: Optional[str] = None,
    connection_mark: Optional[str] = None,
    connection_state: Optional[str] = None,
    connection_nat_state: Optional[str] = None,
    connection_limit: Optional[str] = None,
    connection_bytes: Optional[str] = None,
    connection_rate: Optional[str] = None,
    dscp: Optional[str] = None,
    dst_limit: Optional[str] = None,
    layer7_protocol: Optional[str] = None,
    limit: Optional[str] = None,
    packet_size: Optional[str] = None,
    packet_mark: Optional[str] = None,
    src_mac_address: Optional[str] = None,
    tcp_mss: Optional[str] = None,
    time: Optional[str] = None,
    tos: Optional[str] = None,
    ttl: Optional[str] = None,
    jump_target: Optional[str] = None,
    address_list: Optional[str] = None,
    address_list_timeout: Optional[str] = None,
    to_addresses: Optional[str] = None,
    to_ports: Optional[str] = None,
    randomise_ports: Optional[bool] = None,
    same_not_by_dst: Optional[bool] = None,
    socks5_server: Optional[str] = None,
    socks5_port: Optional[str] = None,
    socksify_service: Optional[str] = None,
    comment: Optional[str] = None,
    disabled: Optional[bool] = None,
    log: Optional[bool] = None,
    log_prefix: Optional[str] = None,
    device: Optional[str] = None
) -> str:
    """Updates an existing NAT rule on the MikroTik device.

    Notes:
        rule_id: use the ID from list output e.g. "*1" or "0"
        to_addresses: single IP or range e.g. "10.0.0.1" or "10.0.0.1-10.0.0.10"
        to_ports: single port or range e.g. "8080" or "8080-8090"
        Pass "" to clear an optional field.
    """
    await ctx.info(f"Updating NAT rule: rule_id={rule_id}")

    if action == "jump" and not jump_target:
        return "jump_target is required when action='jump'."
    if action in ("add-src-to-address-list", "add-dst-to-address-list") and not address_list:
        return "address_list is required for an address-list action."
    if action == "socksify" and not (socksify_service or (socks5_server and socks5_port)):
        return "socksify requires socksify_service or both socks5_server and socks5_port."

    # Build the command
    cmd = f"/ip firewall nat set {rule_id}"

    # Add parameters to update
    updates = []
    if chain:
        updates.append(f"chain={chain}")
    if action:
        updates.append(f"action={action}")
    if src_address is not None:
        if src_address == "":
            updates.append("!src-address")
        else:
            updates.append(f"src-address={src_address}")
    if dst_address is not None:
        if dst_address == "":
            updates.append("!dst-address")
        else:
            updates.append(f"dst-address={dst_address}")
    if src_port is not None:
        if src_port == "":
            updates.append("!src-port")
        else:
            updates.append(f"src-port={src_port}")
    if dst_port is not None:
        if dst_port == "":
            updates.append("!dst-port")
        else:
            updates.append(f"dst-port={dst_port}")
    if protocol is not None:
        if protocol == "":
            updates.append("!protocol")
        else:
            updates.append(f"protocol={protocol}")
    if in_interface is not None:
        if in_interface == "":
            updates.append("!in-interface")
        else:
            updates.append(f'in-interface="{ros_quoted(in_interface)}"')
    if out_interface is not None:
        if out_interface == "":
            updates.append("!out-interface")
        else:
            updates.append(f'out-interface="{ros_quoted(out_interface)}"')
    optional_fields = {
        "in-interface-list": (in_interface_list, True), "out-interface-list": (out_interface_list, True),
        "src-address-list": (src_address_list, True), "dst-address-list": (dst_address_list, True),
        "src-address-type": (src_address_type, False), "dst-address-type": (dst_address_type, False),
        "connection-mark": (connection_mark, True), "connection-state": (connection_state, False),
        "connection-nat-state": (connection_nat_state, False), "connection-limit": (connection_limit, False),
        "connection-bytes": (connection_bytes, False), "connection-rate": (connection_rate, False),
        "dscp": (dscp, False), "dst-limit": (dst_limit, False),
        "layer7-protocol": (layer7_protocol, True), "limit": (limit, False),
        "packet-size": (packet_size, False), "src-mac-address": (src_mac_address, False),
        "tcp-mss": (tcp_mss, False), "time": (time, False), "tos": (tos, False),
        "ttl": (ttl, False),
        "packet-mark": (packet_mark, True), "jump-target": (jump_target, True),
        "address-list": (address_list, True), "address-list-timeout": (address_list_timeout, False),
        "socks5-server": (socks5_server, False), "socks5-port": (socks5_port, False),
        "socksify-service": (socksify_service, True),
    }
    try:
        for field, (value, quoted) in optional_fields.items():
            if value is None:
                continue
            if value == "":
                updates.append(f"!{field}")
            else:
                updates.append(_nat_option(field, value, quoted))
    except ValueError as exc:
        return str(exc)
    if to_addresses is not None:
        if to_addresses == "":
            updates.append("!to-addresses")
        else:
            updates.append(f"to-addresses={to_addresses}")
    if to_ports is not None:
        if to_ports == "":
            updates.append("!to-ports")
        else:
            updates.append(f"to-ports={to_ports}")
    if randomise_ports is not None:
        updates.append(f"randomise-ports={'yes' if randomise_ports else 'no'}")
    if same_not_by_dst is not None:
        updates.append(f"same-not-by-dst={'yes' if same_not_by_dst else 'no'}")
    if comment is not None:
        updates.append(f'comment="{ros_quoted(comment)}"')
    if disabled is not None:
        updates.append(f'disabled={"yes" if disabled else "no"}')
    if log is not None:
        updates.append(f'log={"yes" if log else "no"}')
        if log and log_prefix:
            updates.append(f'log-prefix="{ros_quoted(log_prefix)}"')

    if not updates:
        return "No updates specified."

    cmd += " " + " ".join(updates)

    result = await execute_mikrotik_command(cmd, ctx, device=device)

    # Check if update was successful
    if no_such_item(result):
        return f"NAT rule '{rule_id}' not found."
    if refused(result):
        return f"Failed to update NAT rule: {result.strip()}"

    # Get the updated rule details
    details_cmd = f"/ip firewall nat print detail where .id={rule_id}"
    details = await execute_mikrotik_command(details_cmd, ctx, device=device)

    return f"NAT rule updated successfully:\n\n{details}"

@mcp.tool(name="remove_nat_rule", annotations=annotate(DESTRUCTIVE, "Remove NAT Rule"))
async def mikrotik_remove_nat_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Removes a NAT rule from the MikroTik device.

    Notes:
        rule_id: use the ID from list output e.g. "*1" or "0"
    """
    await ctx.info(f"Removing NAT rule: rule_id={rule_id}")

    menu = "/ip firewall nat"
    resolved = await resolve_item_id(menu, rule_id, ctx, device, execute_mikrotik_command)
    if resolved is None:
        return f"NAT rule with ID '{rule_id}' not found."
    if await item_count(menu, resolved, ctx, device, execute_mikrotik_command) != "1":
        return f"NAT rule with ID '{rule_id}' not found."
    cmd = f"{menu} remove {resolved}"
    result = await execute_mikrotik_command(cmd, ctx, device=device)

    if "no such item" in result.lower():
        return f"NAT rule with ID '{rule_id}' not found."
    if result.strip():
        return f"Failed to remove NAT rule: {result}"
    if await item_count(menu, resolved, ctx, device, execute_mikrotik_command) != "0":
        return f"Failed to remove NAT rule: rule '{rule_id}' is still present."

    return f"NAT rule with ID '{rule_id}' removed successfully."

@mcp.tool(name="move_nat_rule", annotations=annotate(WRITE_IDEMPOTENT, "Move NAT Rule"))
async def mikrotik_move_nat_rule(ctx: Context, rule_id: str, destination: int, device: Optional[str] = None) -> str:
    """Moves a NAT rule to a different position in the chain.

    Notes:
        rule_id: use the ID from list output e.g. "*1" or "0"
        destination: 0-based target position index
    """
    await ctx.info(f"Moving NAT rule: rule_id={rule_id} to position {destination}")

    menu = "/ip firewall nat"
    resolved = await resolve_item_id(menu, rule_id, ctx, device, execute_mikrotik_command)
    if resolved is None:
        return f"NAT rule with ID '{rule_id}' not found."
    if await item_count(menu, resolved, ctx, device, execute_mikrotik_command) != "1":
        return f"NAT rule with ID '{rule_id}' not found."
    result = await move_to_position(menu, resolved, destination, ctx, device, execute_mikrotik_command)

    if "no such item" in result.lower():
        return f"NAT rule with ID '{rule_id}' not found."
    if result.strip():
        return f"Failed to move NAT rule: {result}"
    if await item_at_position(menu, destination, ctx, device, execute_mikrotik_command) != resolved:
        return f"Failed to move NAT rule: rule '{rule_id}' is not at position {destination}."

    return f"NAT rule with ID '{rule_id}' moved to position {destination}."

@mcp.tool(name="enable_nat_rule", annotations=annotate(WRITE_IDEMPOTENT, "Enable NAT Rule"))
async def mikrotik_enable_nat_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Enables a NAT rule."""
    return await mikrotik_update_nat_rule(ctx, rule_id, disabled=False, device=device)

@mcp.tool(name="disable_nat_rule", annotations=annotate(WRITE_IDEMPOTENT, "Disable NAT Rule"))
async def mikrotik_disable_nat_rule(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Disables a NAT rule."""
    return await mikrotik_update_nat_rule(ctx, rule_id, disabled=True, device=device)


@mcp.tool(name="reset_nat_rule_counters", annotations=annotate(DESTRUCTIVE, "Reset NAT Rule Counters"))
async def mikrotik_reset_nat_rule_counters(ctx: Context, rule_id: str, device: Optional[str] = None) -> str:
    """Resets packet and byte counters for one NAT rule."""
    await ctx.info(f"Resetting NAT rule counters: rule_id={rule_id}")
    return await reset_rule_counters("/ip firewall nat", "NAT", rule_id, ctx, device, execute_mikrotik_command)


@mcp.tool(name="reset_all_nat_counters", annotations=annotate(DESTRUCTIVE, "Reset All NAT Counters"))
async def mikrotik_reset_all_nat_counters(ctx: Context, device: Optional[str] = None) -> str:
    """Resets packet and byte counters for every NAT rule."""
    await ctx.info("Resetting all NAT rule counters")
    return await reset_all_counters("/ip firewall nat", "NAT", ctx, device, execute_mikrotik_command)
