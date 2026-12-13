"""Shared counter operations for RouterOS firewall rule tables."""

from typing import Optional

from mcp.server.mcpserver import Context

from .._shared.results import refused
from .._shared.selectors import item_count, resolve_item_id


async def reset_rule_counters(menu, label, rule_id, ctx, device, execute):
    resolved = await resolve_item_id(menu, rule_id, ctx, device, execute)
    if resolved is None or await item_count(menu, resolved, ctx, device, execute) != "1":
        return f"{label} rule '{rule_id}' not found."
    result = await execute(f"{menu} reset-counters [find where .id={resolved}]", ctx, device=device)
    if refused(result):
        return f"Failed to reset {label} rule counters: {result}"
    return f"Counters for {label} rule '{resolved}' reset."


async def reset_all_counters(menu, label, ctx, device, execute):
    result = await execute(f"{menu} reset-counters-all", ctx, device=device)
    if refused(result):
        return f"Failed to reset all {label} rule counters: {result}"
    return f"All {label} rule counters reset."
