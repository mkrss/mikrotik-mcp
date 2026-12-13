"""Tests for firewall Layer7 pattern management."""

import asyncio

from tests.conftest import FakeExecutor
from mcp_mikrotik.scope._shared.quoting import ros_quoted


def run(coro):
    return asyncio.run(coro)


class Replies(FakeExecutor):
    def __init__(self, replies):
        super().__init__()
        self.replies = replies

    async def __call__(self, command, ctx, device=None):
        self.commands.append(command)
        self.devices.append(device)
        for key, reply in self.replies.items():
            if key in command:
                return reply
        return ""


def test_create_quotes_name_and_posix_pattern(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import layer7

    fake = Replies({":put [": "*1A"})
    monkeypatch.setattr(layer7, "execute_mikrotik_command", fake)
    pattern = r"^\\xff[\\xfb-\\xfe]"
    result = run(layer7.mikrotik_create_layer7_pattern(ctx, name="rdp", regexp=pattern, device="edge"))

    assert fake.commands == [
        f':put [/ip firewall layer7-protocol add name="rdp" regexp="{ros_quoted(pattern)}"]'
    ]
    assert fake.devices == ["edge"]
    assert "created successfully (ID *1A)" in result


def test_create_requires_nonempty_name_and_reports_router_refusal(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import layer7

    fake = Replies({":put [": "expected end of command"})
    monkeypatch.setattr(layer7, "execute_mikrotik_command", fake)
    result = run(layer7.mikrotik_create_layer7_pattern(ctx, name="  ", regexp=".*"))
    assert result == "name is required."
    assert fake.commands == []

    result = run(layer7.mikrotik_create_layer7_pattern(ctx, name="broken", regexp="("))
    assert "Failed to create Layer7 pattern: expected end of command" in result


def test_list_uses_exact_name_filter_and_ignores_flags_legend(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import layer7

    fake = Replies({"print detail": "Flags: X - disabled\n"})
    monkeypatch.setattr(layer7, "execute_mikrotik_command", fake)
    result = run(layer7.mikrotik_list_layer7_patterns(ctx, name_filter='rdp"test'))

    assert fake.commands == [
        '/ip firewall layer7-protocol print detail where name="rdp\\"test"'
    ]
    assert result == "No firewall Layer7 patterns found."


def test_update_sets_regex_and_checks_readback(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import layer7

    fake = Replies({"count-only": "1", "print detail": "0 name=rdp regexp=.*rdp.*\n"})
    monkeypatch.setattr(layer7, "execute_mikrotik_command", fake)
    result = run(layer7.mikrotik_update_layer7_pattern(ctx, "*B", regexp=".*rdp.*"))

    assert fake.commands == [
        "/ip firewall layer7-protocol print count-only where .id=*B",
        '/ip firewall layer7-protocol set *B regexp=".*rdp.*"',
        "/ip firewall layer7-protocol print detail where .id=*B",
    ]
    assert "updated successfully" in result


def test_remove_checks_item_exists_before_removing(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import layer7

    fake = Replies({"count-only": "0"})
    monkeypatch.setattr(layer7, "execute_mikrotik_command", fake)
    result = run(layer7.mikrotik_remove_layer7_pattern(ctx, "*C"))

    assert result == "Firewall Layer7 pattern '*C' not found."
    assert fake.commands == ["/ip firewall layer7-protocol print count-only where .id=*C"]
