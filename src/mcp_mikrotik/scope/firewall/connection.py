"""Read connection tracking tables and global tracking settings."""

import re
from typing import Annotated, Literal, Optional

from mcp.server.mcpserver import Context
from pydantic import Field

from ...app import DANGEROUS, READ, annotate, mcp
from ...connector import execute_mikrotik_command
from .._shared.quoting import ros_quoted
from .._shared.selectors import has_item_rows

ConnectionFamily = Literal["ipv4", "ipv6"]
TcpState = Literal[
    "none", "syn-sent", "syn-recv", "established", "fin-wait", "close-wait",
    "last-ack", "time-wait", "close", "listen",
]
_PROTOCOL_RE = re.compile(r"^[A-Za-z0-9-]{1,32}$")
_DURATION_RE = re.compile(r"^(?:\d+w)?(?:\d+d)?(?:\d+h)?(?:\d+m)?(?:\d+s)?$")
_FAMILY_MENU = {"ipv4": "/ip firewall connection", "ipv6": "/ipv6 firewall connection"}


@mcp.tool(name="list_firewall_connections", annotations=annotate(READ, "List Tracked Connections"))
async def mikrotik_list_firewall_connections(
    ctx: Context,
    family: ConnectionFamily = "ipv4",
    protocol: Optional[str] = None,
    src_address: Optional[str] = None,
    src_port: Optional[Annotated[int, Field(ge=0, le=65535)]] = None,
    dst_address: Optional[str] = None,
    dst_port: Optional[Annotated[int, Field(ge=0, le=65535)]] = None,
    tcp_state: Optional[TcpState] = None,
    connection_mark: Optional[str] = None,
    srcnat: Optional[bool] = None,
    dstnat: Optional[bool] = None,
    seen_reply: Optional[bool] = None,
    assured: Optional[bool] = None,
    fasttrack: Optional[bool] = None,
    hw_offload: Optional[bool] = None,
    uses_helper: Optional[bool] = None,
    device: Optional[str] = None,
) -> str:
    """Lists IPv4 or IPv6 tracked connections with optional exact filters."""
    await ctx.info(f"Listing {family} firewall tracked connections")
    if protocol is not None and not _PROTOCOL_RE.fullmatch(protocol):
        return "Invalid protocol filter."
    menu = _FAMILY_MENU[family]
    command = f"{menu} print detail"
    filters = []
    for field, value in (
        ("protocol", protocol), ("src-address", src_address), ("dst-address", dst_address),
        ("tcp-state", tcp_state), ("connection-mark", connection_mark),
    ):
        if value is not None:
            filters.append(f'{field}="{ros_quoted(str(value))}"')
    for field, value in (
        ("src-port", src_port), ("dst-port", dst_port), ("srcnat", srcnat), ("dstnat", dstnat),
        ("seen-reply", seen_reply), ("assured", assured), ("fasttrack", fasttrack),
        ("hw-offload", hw_offload), ("uses-helper", uses_helper),
    ):
        if value is not None:
            rendered = ("yes" if value else "no") if isinstance(value, bool) else str(value)
            filters.append(f"{field}={rendered}")
    if filters:
        command += " where " + " ".join(filters)
    result = await execute_mikrotik_command(command, ctx, device=device)
    if not has_item_rows(result):
        return f"No {family} firewall connections found matching the criteria."
    return f"{family.upper()} FIREWALL CONNECTIONS:\n\n{result}"


@mcp.tool(name="get_connection_tracking_settings", annotations=annotate(READ, "Get Connection Tracking Settings"))
async def mikrotik_get_connection_tracking_settings(
    ctx: Context, device: Optional[str] = None
) -> str:
    """Reads connection tracking state, timeouts and table capacity."""
    await ctx.info("Reading connection tracking settings")
    result = await execute_mikrotik_command(
        "/ip firewall connection tracking print detail", ctx, device=device
    )
    return f"CONNECTION TRACKING SETTINGS:\n\n{result}" if result.strip() else "No connection tracking settings returned."


@mcp.tool(
    name="update_connection_tracking_settings",
    annotations=annotate(DANGEROUS, "Update Connection Tracking Settings"),
)
async def mikrotik_update_connection_tracking_settings(
    ctx: Context,
    enabled: Optional[Literal["auto", "yes", "no"]] = None,
    tcp_syn_sent_timeout: Optional[str] = None,
    tcp_syn_received_timeout: Optional[str] = None,
    tcp_established_timeout: Optional[str] = None,
    tcp_fin_wait_timeout: Optional[str] = None,
    tcp_close_wait_timeout: Optional[str] = None,
    tcp_last_ack_timeout: Optional[str] = None,
    tcp_time_wait_timeout: Optional[str] = None,
    tcp_close_timeout: Optional[str] = None,
    tcp_max_retrans_timeout: Optional[str] = None,
    tcp_unacked_timeout: Optional[str] = None,
    loose_tcp_tracking: Optional[bool] = None,
    liberal_tcp_tracking: Optional[bool] = None,
    udp_timeout: Optional[str] = None,
    udp_stream_timeout: Optional[str] = None,
    icmp_timeout: Optional[str] = None,
    generic_timeout: Optional[str] = None,
    device: Optional[str] = None,
) -> str:
    """Updates connection tracking behavior and timeouts on the router."""
    await ctx.info("Updating connection tracking settings")
    values = {
        "enabled": enabled,
        "tcp-syn-sent-timeout": tcp_syn_sent_timeout,
        "tcp-syn-received-timeout": tcp_syn_received_timeout,
        "tcp-established-timeout": tcp_established_timeout,
        "tcp-fin-wait-timeout": tcp_fin_wait_timeout,
        "tcp-close-wait-timeout": tcp_close_wait_timeout,
        "tcp-last-ack-timeout": tcp_last_ack_timeout,
        "tcp-time-wait-timeout": tcp_time_wait_timeout,
        "tcp-close-timeout": tcp_close_timeout,
        "tcp-max-retrans-timeout": tcp_max_retrans_timeout,
        "tcp-unacked-timeout": tcp_unacked_timeout,
        "loose-tcp-tracking": loose_tcp_tracking,
        "liberal-tcp-tracking": liberal_tcp_tracking,
        "udp-timeout": udp_timeout,
        "udp-stream-timeout": udp_stream_timeout,
        "icmp-timeout": icmp_timeout,
        "generic-timeout": generic_timeout,
    }
    parts = []
    for field, value in values.items():
        if value is None:
            continue
        if field.endswith("timeout") and (
            not isinstance(value, str)
            or not _DURATION_RE.fullmatch(value)
            or not any(char.isdigit() for char in value)
        ):
            return f"Invalid value for {field}; use a duration such as 30s or 1h."
        rendered = ("yes" if value else "no") if isinstance(value, bool) else str(value)
        parts.append(f"{field}={rendered}")
    if not parts:
        return "No updates specified."
    result = await execute_mikrotik_command(
        "/ip firewall connection tracking set " + " ".join(parts), ctx, device=device
    )
    if result.strip():
        return f"Failed to update connection tracking settings: {result.strip()}"
    details = await execute_mikrotik_command(
        "/ip firewall connection tracking print detail", ctx, device=device
    )
    missing = []
    for part in parts:
        field, value = part.split("=", 1)
        if part not in details and f"{field}: {value}" not in details:
            missing.append(part)
    if missing:
        return "Failed to verify connection tracking settings: " + ", ".join(missing)
    return f"Connection tracking settings updated successfully:\n\n{details}"
