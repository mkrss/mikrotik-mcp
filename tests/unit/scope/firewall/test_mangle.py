"""Tests for IPv4 firewall mangle tools."""

import asyncio

from tests.conftest import FakeExecutor
from mcp_mikrotik.scope._shared.quoting import ros_quoted


def run(coro):
    return asyncio.run(coro)


class ScriptedExecutor(FakeExecutor):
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


def test_create_marking_rule_echoes_id_and_quotes_marks(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = ScriptedExecutor({":put [": "*1A", "print detail": " 0 chain=prerouting action=mark-connection\n"})
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    result = run(mangle.mikrotik_create_mangle_rule(
        ctx, chain="prerouting", action="mark-connection", connection_state="new",
        new_connection_mark="client_conn", comment='client say "hi" $5',
    ))

    expected = (
        ':put [/ip firewall mangle add chain=prerouting action=mark-connection '
        'connection-state=new new-connection-mark="client_conn" comment="'
        + ros_quoted('client say "hi" $5')
        + '"]'
    )
    assert fake.commands[0] == expected
    assert "created successfully (ID *1A)" in result


def test_create_requires_action_parameter(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = FakeExecutor()
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    result = run(mangle.mikrotik_create_mangle_rule(ctx, chain="prerouting", action="mark-packet"))

    assert "new_packet_mark is required" in result
    assert fake.commands == []


def test_create_rejects_command_injection(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = FakeExecutor()
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    result = run(mangle.mikrotik_create_mangle_rule(
        ctx, chain="prerouting", action="drop", src_address="192.0.2.1; /system reset-configuration",
    ))

    assert result.startswith("Invalid value for src-address")
    assert fake.commands == []


def test_create_resolves_place_before_position(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = ScriptedExecutor({":pick [": "*5", ":put [": "*9"})
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    run(mangle.mikrotik_create_mangle_rule(
        ctx, chain="forward", action="change-mss", protocol="tcp", new_mss="clamp-to-pmtu", place_before="0",
    ))

    assert fake.commands[0] == ":put [:pick [/ip firewall mangle find] 0]"
    assert fake.commands[1].endswith("place-before=*5]")


def test_list_filters_and_stats(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = ScriptedExecutor({"print": "0 chain=forward action=mark-packet\n"})
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    result = run(mangle.mikrotik_list_mangle_rules(ctx, chain_filter="forward", action_filter="mark-packet", stats=True))

    assert fake.commands == ['/ip firewall mangle print stats where chain="forward" action="mark-packet"']
    assert "(STATS)" in result


def test_update_quotes_and_clears_fields(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = FakeExecutor()
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    result = run(mangle.mikrotik_update_mangle_rule(
        ctx, rule_id="*A", connection_mark="", new_packet_mark="web", comment="updated $rule",
    ))

    assert fake.commands == [
        '/ip firewall mangle set *A !connection-mark new-packet-mark="web" comment="updated \\$rule"'
    ]
    assert "updated successfully" in result


def test_remove_reports_refusal(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import mangle

    fake = ScriptedExecutor({"print count-only": "1", "remove": "not enough permissions (9)"})
    monkeypatch.setattr(mangle, "execute_mikrotik_command", fake)
    result = run(mangle.mikrotik_remove_mangle_rule(ctx, rule_id="*A"))

    assert result.startswith("Failed to remove")
    assert "not enough permissions" in result

