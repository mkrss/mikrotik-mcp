"""Tests for RouterOS firewall service-port helper management."""

import asyncio

from tests.conftest import FakeExecutor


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


def test_list_ignores_flags_only_output(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import service_port

    fake = Replies({"print detail": "Flags: X - disabled\n"})
    monkeypatch.setattr(service_port, "execute_mikrotik_command", fake)
    assert run(service_port.mikrotik_list_firewall_service_ports(ctx)) == "No firewall service-port helpers found."


def test_update_resolves_exact_name_and_sets_supported_options(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import service_port

    fake = Replies({
        "count-only": "1", ":pick [": "*1A", "print detail where .id": "0 name=sip ports=5060,5061\n",
    })
    monkeypatch.setattr(service_port, "execute_mikrotik_command", fake)
    result = run(service_port.mikrotik_update_firewall_service_port(
        ctx, name='sip"helper', ports=[5060, 5061], sip_direct_media=False, sip_timeout="30s",
    ))

    assert fake.commands == [
        '/ip firewall service-port print count-only where name="sip\\"helper"',
        ':put [:pick [/ip firewall service-port find where name="sip\\"helper"] 0]',
        "/ip firewall service-port set *1A ports=5060,5061 sip-direct-media=no sip-timeout=30s",
        "/ip firewall service-port print detail where .id=*1A",
    ]
    assert "updated successfully" in result


def test_update_refuses_ambiguous_service_name(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import service_port

    fake = Replies({"count-only": "2"})
    monkeypatch.setattr(service_port, "execute_mikrotik_command", fake)
    result = run(service_port.mikrotik_update_firewall_service_port(ctx, name="sip", ports=[5060]))

    assert "not found or name is ambiguous" in result
    assert len(fake.commands) == 1


def test_update_rejects_invalid_sip_timeout(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import service_port

    fake = Replies({"count-only": "1", ":pick [": "*2"})
    monkeypatch.setattr(service_port, "execute_mikrotik_command", fake)
    result = run(service_port.mikrotik_update_firewall_service_port(ctx, name="sip", sip_timeout="1m;reset"))

    assert result.startswith("Invalid sip_timeout")
    assert all(" set " not in command for command in fake.commands)


def test_enable_verifies_updated_flag(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import service_port

    fake = Replies({"count-only": "1", ":pick [": "*3", "print detail where .id": "0 name=ftp disabled=no\n"})
    monkeypatch.setattr(service_port, "execute_mikrotik_command", fake)
    result = run(service_port.mikrotik_enable_firewall_service_port(ctx, name="ftp"))

    assert fake.commands[2] == "/ip firewall service-port enable *3"
    assert "enabled successfully" in result

