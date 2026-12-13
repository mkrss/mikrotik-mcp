"""Manage Layer7 firewall protocol patterns."""

from typing import Optional

from mcp.server.mcpserver import Context

from ...app import DESTRUCTIVE, READ, WRITE, WRITE_IDEMPOTENT, annotate, mcp
from ...connector import execute_mikrotik_command
from .._shared.quoting import ros_quoted
from .._shared.results import no_such_item, refused
from .._shared.selectors import _ID_RE, has_item_rows, item_count, resolve_item_id

_MENU = "/ip firewall layer7-protocol"


@mcp.tool(name="create_layer7_pattern", annotations=annotate(WRITE, "Create Layer7 Pattern"))
async def mikrotik_create_layer7_pattern(
    ctx: Context,
    name: str,
    regexp: str,
    device: Optional[str] = None,
) -> str:
    """Creates a named POSIX regular expression for firewall Layer7 matching."""
    await ctx.info("Creating firewall Layer7 pattern")
    if not name.strip():
        return "name is required."
    result = await execute_mikrotik_command(
        f':put [{_MENU} add name="{ros_quoted(name)}" regexp="{ros_quoted(regexp)}"]',
        ctx,
        device=device,
    )
    new_id = result.strip()
    if not _ID_RE.fullmatch(new_id):
        return f"Failed to create Layer7 pattern: {new_id or 'no item ID returned'}"
    return f"Layer7 pattern created successfully (ID {new_id})."


@mcp.tool(name="list_layer7_patterns", annotations=annotate(READ, "List Layer7 Patterns"))
async def mikrotik_list_layer7_patterns(ctx: Context, name_filter: Optional[str] = None, device: Optional[str] = None) -> str:
    """Lists configured firewall Layer7 patterns."""
    await ctx.info("Listing firewall Layer7 patterns")
    command = f"{_MENU} print detail"
    if name_filter:
        command += f' where name="{ros_quoted(name_filter)}"'
    result = await execute_mikrotik_command(command, ctx, device=device)
    if not has_item_rows(result):
        return "No firewall Layer7 patterns found."
    return f"FIREWALL LAYER7 PATTERNS:\n\n{result}"


@mcp.tool(name="get_layer7_pattern", annotations=annotate(READ, "Get Layer7 Pattern"))
async def mikrotik_get_layer7_pattern(ctx: Context, pattern_id: str, device: Optional[str] = None) -> str:
    """Reads one firewall Layer7 pattern by internal ID or list position."""
    await ctx.info(f"Reading firewall Layer7 pattern {pattern_id}")
    resolved = await resolve_item_id(_MENU, pattern_id, ctx, device, execute_mikrotik_command)
    if resolved is None or await item_count(_MENU, resolved, ctx, device, execute_mikrotik_command) != "1":
        return f"Firewall Layer7 pattern '{pattern_id}' not found."
    result = await execute_mikrotik_command(f"{_MENU} print detail where .id={resolved}", ctx, device=device)
    return f"FIREWALL LAYER7 PATTERN:\n\n{result}"


@mcp.tool(name="update_layer7_pattern", annotations=annotate(WRITE_IDEMPOTENT, "Update Layer7 Pattern"))
async def mikrotik_update_layer7_pattern(
    ctx: Context,
    pattern_id: str,
    name: Optional[str] = None,
    regexp: Optional[str] = None,
    device: Optional[str] = None,
) -> str:
    """Updates the name or regular expression of a firewall Layer7 pattern."""
    await ctx.info(f"Updating firewall Layer7 pattern {pattern_id}")
    resolved = await resolve_item_id(_MENU, pattern_id, ctx, device, execute_mikrotik_command)
    if resolved is None or await item_count(_MENU, resolved, ctx, device, execute_mikrotik_command) != "1":
        return f"Firewall Layer7 pattern '{pattern_id}' not found."
    updates = []
    if name is not None:
        if not name.strip():
            return "name cannot be empty."
        updates.append(f'name="{ros_quoted(name)}"')
    if regexp is not None:
        updates.append(f'regexp="{ros_quoted(regexp)}"' if regexp else "!regexp")
    if not updates:
        return "No updates specified."
    result = await execute_mikrotik_command(
        f"{_MENU} set {resolved} " + " ".join(updates), ctx, device=device
    )
    if no_such_item(result):
        return f"Firewall Layer7 pattern '{pattern_id}' not found."
    if refused(result):
        return f"Failed to update Layer7 pattern: {result.strip()}"
    details = await execute_mikrotik_command(f"{_MENU} print detail where .id={resolved}", ctx, device=device)
    return f"Layer7 pattern updated successfully:\n\n{details}"


@mcp.tool(name="remove_layer7_pattern", annotations=annotate(DESTRUCTIVE, "Remove Layer7 Pattern"))
async def mikrotik_remove_layer7_pattern(ctx: Context, pattern_id: str, device: Optional[str] = None) -> str:
    """Removes a firewall Layer7 pattern."""
    await ctx.info(f"Removing firewall Layer7 pattern {pattern_id}")
    resolved = await resolve_item_id(_MENU, pattern_id, ctx, device, execute_mikrotik_command)
    if resolved is None or await item_count(_MENU, resolved, ctx, device, execute_mikrotik_command) != "1":
        return f"Firewall Layer7 pattern '{pattern_id}' not found."
    result = await execute_mikrotik_command(f"{_MENU} remove {resolved}", ctx, device=device)
    if no_such_item(result):
        return f"Firewall Layer7 pattern '{pattern_id}' not found."
    if refused(result):
        return f"Failed to remove Layer7 pattern: {result.strip()}"
    return f"Firewall Layer7 pattern '{pattern_id}' removed successfully."
