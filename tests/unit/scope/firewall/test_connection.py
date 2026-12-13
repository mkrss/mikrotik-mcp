"""Tests for firewall connection tracking views."""

import asyncio

from tests.conftest import FakeExecutor


def run(coro):
    return asyncio.run(coro)


class ScriptedExecutor(FakeExecutor):
    def __init__(self, reply=""):
        super().__init__()
        self.reply = reply

    async def __call__(self, command, ctx, device=None):
        self.commands.append(command)
        self.devices.append(device)
        return self.reply


def test_list_ipv4_connections_with_exact_filters(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor(" 0  S  protocol=tcp dst-port=443 tcp-state=established\n")
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_list_firewall_connections(
        ctx, protocol="tcp", dst_port=443, tcp_state="established", seen_reply=True, device="lab",
    ))

    assert fake.commands == [
        "/ip firewall connection print detail where protocol=\"tcp\" tcp-state=\"established\" dst-port=443 seen-reply=yes"
    ]
    assert fake.devices == ["lab"]
    assert "IPV4 FIREWALL CONNECTIONS" in result


def test_list_ipv6_connections_uses_ipv6_menu_and_quotes_filter(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor(" 0  protocol=icmpv6 src-address=2001:db8::1\n")
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    run(connection.mikrotik_list_firewall_connections(
        ctx, family="ipv6", src_address="2001:db8::1",
    ))

    assert fake.commands == [
        '/ipv6 firewall connection print detail where src-address="2001:db8::1"'
    ]


def test_connection_list_reports_no_rows_when_only_flags_legend(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor("Flags: S - seen-reply, A - assured\n")
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_list_firewall_connections(ctx))

    assert result == "No ipv4 firewall connections found matching the criteria."


def test_invalid_protocol_is_rejected_before_command(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor()
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_list_firewall_connections(
        ctx, protocol='tcp; /system reset-configuration',
    ))

    assert result == "Invalid protocol filter."
    assert fake.commands == []


def test_tracking_settings_read_command(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor("enabled: auto\n")
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_get_connection_tracking_settings(ctx))

    assert fake.commands == ["/ip firewall connection tracking print detail"]
    assert "enabled: auto" in result


def test_tracking_settings_update_is_dangerous_and_verifies_values(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    class ConfigReplies(FakeExecutor):
        async def __call__(self, command, ctx, device=None):
            self.commands.append(command)
            self.devices.append(device)
            return "enabled: yes\ntcp-established-timeout: 1d\nloose-tcp-tracking: no\n" if "print detail" in command else ""

    fake = ConfigReplies()
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_update_connection_tracking_settings(
        ctx, enabled="yes", tcp_established_timeout="1d", loose_tcp_tracking=False,
    ))

    assert fake.commands == [
        "/ip firewall connection tracking set enabled=yes tcp-established-timeout=1d loose-tcp-tracking=no",
        "/ip firewall connection tracking print detail",
    ]
    assert "updated successfully" in result


def test_tracking_settings_reject_invalid_timeout_before_write(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor()
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_update_connection_tracking_settings(
        ctx, tcp_established_timeout="1d; /system reset-configuration",
    ))

    assert result.startswith("Invalid value for tcp-established-timeout")
    assert fake.commands == []


def test_tracking_settings_refusal_is_not_reported_as_success(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import connection

    fake = ScriptedExecutor("not enough permissions (9)")
    monkeypatch.setattr(connection, "execute_mikrotik_command", fake)
    result = run(connection.mikrotik_update_connection_tracking_settings(ctx, enabled="no"))

    assert "Failed to update connection tracking settings" in result
    assert len(fake.commands) == 1


