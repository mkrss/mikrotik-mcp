"""Read and configure RouterOS firewall service helpers."""

import re
from typing import Annotated, List, Optional

from mcp.server.mcpserver import Context
from pydantic import Field

from ...app import DESTRUCTIVE, READ, WRITE_IDEMPOTENT, annotate, mcp
from ...connector import execute_mikrotik_command
from .._shared.quoting import ros_quoted
from .._shared.selectors import _ID_RE, has_item_rows

_MENU = "/ip firewall service-port"
_DURATION_RE = re.compile(r"^(?:\d+w)?(?:\d+d)?(?:\d+h)?(?:\d+m)?(?:\d+s)?$")


async def _service_port_id(name: str, ctx: Context, device: Optional[str]) -> Optional[str]:
    quoted_name = ros_quoted(name)
    count = await execute_mikrotik_command(
        f'{_MENU} print count-only where name="{quoted_name}"', ctx, device=device
    )
    if count.strip() != "1":
        return None
    item_id = await execute_mikrotik_command(
        f':put [:pick [{_MENU} find where name="{quoted_name}"] 0]', ctx, device=device
    )
    resolved = item_id.strip()
    return resolved if _ID_RE.fullmatch(resolved) else None


@mcp.tool(name="list_firewall_service_ports", annotations=annotate(READ, "List Firewall Service Helpers"))
async def mikrotik_list_firewall_service_ports(ctx: Context, device: Optional[str] = None) -> str:
    """Lists built-in connection-tracking service helpers and their settings."""
    await ctx.info("Listing firewall service-port helpers")
    result = await execute_mikrotik_command(f"{_MENU} print detail", ctx, device=device)
    if not has_item_rows(result):
        return "No firewall service-port helpers found."
    return f"FIREWALL SERVICE-PORT HELPERS:\n\n{result}"


@mcp.tool(name="get_firewall_service_port", annotations=annotate(READ, "Get Firewall Service Helper"))
async def mikrotik_get_firewall_service_port(ctx: Context, name: str, device: Optional[str] = None) -> str:
    """Reads one built-in firewall service helper by its exact name."""
    await ctx.info(f"Reading firewall service-port helper {name}")
    item_id = await _service_port_id(name, ctx, device)
    if item_id is None:
        return f"Firewall service-port helper '{name}' not found or name is ambiguous."
    result = await execute_mikrotik_command(
        f"{_MENU} print detail where .id={item_id}", ctx, device=device
    )
    return f"FIREWALL SERVICE-PORT HELPER:\n\n{result}"


@mcp.tool(name="update_firewall_service_port", annotations=annotate(WRITE_IDEMPOTENT, "Update Firewall Service Helper"))
async def mikrotik_update_firewall_service_port(
    ctx: Context,
    name: str,
    ports: Optional[List[Annotated[int, Field(ge=0, le=65535)]]] = None,
    sip_direct_media: Optional[bool] = None,
    sip_timeout: Optional[str] = None,
    device: Optional[str] = None,
) -> str:
    """Updates service helper ports or SIP-specific settings."""
    await ctx.info(f"Updating firewall service-port helper {name}")
    item_id = await _service_port_id(name, ctx, device)
    if item_id is None:
        return f"Firewall service-port helper '{name}' not found or name is ambiguous."
    updates = []
    if ports is not None:
        updates.append("!ports" if not ports else "ports=" + ",".join(str(port) for port in ports))
    if sip_direct_media is not None:
        updates.append(f"sip-direct-media={'yes' if sip_direct_media else 'no'}")
    if sip_timeout is not None:
        if not sip_timeout.isascii() or not _DURATION_RE.fullmatch(sip_timeout) or not any(c.isdigit() for c in sip_timeout):
            return "Invalid sip_timeout; use a RouterOS duration such as 1m or 30s."
        updates.append(f"sip-timeout={sip_timeout}")
    if not updates:
        return "No updates specified."
    result = await execute_mikrotik_command(
        f"{_MENU} set {item_id} " + " ".join(updates), ctx, device=device
    )
    if result.strip():
        return f"Failed to update firewall service-port helper: {result.strip()}"
    details = await execute_mikrotik_command(
        f"{_MENU} print detail where .id={item_id}", ctx, device=device
    )
    return f"Firewall service-port helper updated successfully:\n\n{details}"


async def _set_service_port_disabled(name: str, disabled: bool, ctx: Context, device: Optional[str]) -> str:
    action = "disable" if disabled else "enable"
    await ctx.info(f"{action.title()} firewall service-port helper {name}")
    item_id = await _service_port_id(name, ctx, device)
    if item_id is None:
        return f"Firewall service-port helper '{name}' not found or name is ambiguous."
    result = await execute_mikrotik_command(f"{_MENU} {action} {item_id}", ctx, device=device)
    if result.strip():
        return f"Failed to {action} firewall service-port helper: {result.strip()}"
    details = await execute_mikrotik_command(
        f"{_MENU} print detail where .id={item_id}", ctx, device=device
    )
    expected = "disabled=yes" if disabled else "disabled=no"
    if expected not in details:
        return f"Failed to verify firewall service-port helper {action}: {details.strip() or 'no item details'}"
    return f"Firewall service-port helper '{name}' {action}d successfully."


@mcp.tool(name="disable_firewall_service_port", annotations=annotate(DESTRUCTIVE, "Disable Firewall Service Helper"))
async def mikrotik_disable_firewall_service_port(ctx: Context, name: str, device: Optional[str] = None) -> str:
    """Disables a built-in firewall service helper."""
    return await _set_service_port_disabled(name, True, ctx, device)


@mcp.tool(name="enable_firewall_service_port", annotations=annotate(WRITE_IDEMPOTENT, "Enable Firewall Service Helper"))
async def mikrotik_enable_firewall_service_port(ctx: Context, name: str, device: Optional[str] = None) -> str:
    """Enables a built-in firewall service helper."""
    return await _set_service_port_disabled(name, False, ctx, device)
