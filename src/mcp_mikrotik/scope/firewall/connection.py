"""Read connection tracking tables and global tracking settings."""

import re
from typing import Annotated, Literal, Optional

from mcp.server.mcpserver import Context
from pydantic import Field

from ...app import READ, annotate, mcp
from ...connector import execute_mikrotik_command
from .._shared.quoting import ros_quoted
from .._shared.selectors import has_item_rows

ConnectionFamily = Literal["ipv4", "ipv6"]
TcpState = Literal[
    "none", "syn-sent", "syn-recv", "established", "fin-wait", "close-wait",
    "last-ack", "time-wait", "close", "listen",
]
_PROTOCOL_RE = re.compile(r"^[A-Za-z0-9-]{1,32}$")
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
