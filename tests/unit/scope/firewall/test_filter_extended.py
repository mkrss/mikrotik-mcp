"""Tests for the high-priority advanced IPv4 and IPv6 filter arguments."""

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


def test_ipv4_create_supports_jump_marks_and_advanced_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({":put [": "*A", "print detail": "0 chain=input action=jump\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_create_filter_rule(
        ctx, chain="input", action="jump", jump_target="trusted", connection_mark="known",
        packet_mark="voice", src_address_type="local", dscp="46", packet_size="100-1500",
        time="09:00:00-17:00:00,mon-fri", reject_with=None, content='say "hi" $5',
    ))

    command = fake.commands[0]
    assert 'jump-target="trusted"' in command
    assert 'connection-mark="known"' in command and 'packet-mark="voice"' in command
    assert "src-address-type=local dscp=46 packet-size=100-1500" in command
    assert "time=09:00:00-17:00:00,mon-fri" in command
    assert 'content="say \\"hi\\" \\$5"' in command
    assert "created successfully (ID *A)" in result


def test_ipv4_advanced_matcher_rejects_command_injection(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = FakeExecutor()
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_create_filter_rule(
        ctx, chain="input", action="drop", dscp="46; /system reset-configuration",
    ))

    assert result.startswith("Invalid value for dscp")
    assert fake.commands == []


def test_ipv4_create_supports_remaining_common_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({":put [": "*B", "print detail": "0 chain=input action=drop\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    run(module.mikrotik_create_filter_rule(
        ctx, chain="input", action="drop", icmp_options="3:4", ipsec_policy="in,ipsec",
        ipv4_options="router-alert", ingress_priority="4", priority="5",
        connection_type="ftp", fragment=False,
    ))

    command = fake.commands[0]
    assert "icmp-options=3:4" in command
    assert "ipsec-policy=in,ipsec" in command
    assert "ipv4-options=router-alert" in command
    assert "ingress-priority=4" in command and "priority=5" in command
    assert "connection-type=ftp" in command and "fragment=no" in command


def test_ipv4_update_sets_and_clears_remaining_common_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({"print detail": "0 chain=input action=drop icmp-options=3:4\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    run(module.mikrotik_update_filter_rule(
        ctx, rule_id="*5", icmp_options="", ipsec_policy="out,none", fragment=True,
    ))

    assert fake.commands[0] == "/ip firewall filter set *5 !icmp-options ipsec-policy=out,none fragment=yes"


def test_ipv4_create_supports_traffic_distribution_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({":put [": "*C", "print detail": "0 chain=prerouting action=accept\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    run(module.mikrotik_create_filter_rule(
        ctx, chain="forward", action="accept", port="80,443,8000-8080",
        per_connection_classifier="both-addresses:4/1", nth="2,1", random="25",
    ))

    command = fake.commands[0]
    assert "port=80,443,8000-8080" in command
    assert "per-connection-classifier=both-addresses:4/1" in command
    assert "nth=2,1" in command and "random=25" in command


def test_ipv4_update_clears_traffic_distribution_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({"print detail": "0 chain=forward action=accept\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    run(module.mikrotik_update_filter_rule(
        ctx, rule_id="*6", per_connection_classifier="", nth="2,1", random="",
    ))

    assert fake.commands[0] == "/ip firewall filter set *6 !per-connection-classifier nth=2,1 !random"


def test_ipv4_traffic_matchers_reject_command_injection(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = FakeExecutor()
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_create_filter_rule(
        ctx, chain="forward", action="accept", random="25; /system reset-configuration",
    ))

    assert result.startswith("Invalid value for random")
    assert fake.commands == []


def test_ipv4_update_sets_and_clears_new_fields(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({"print detail": "0 chain=forward action=accept connection-mark=wan\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_update_filter_rule(
        ctx, rule_id="*4", connection_mark="", packet_mark="voice", hw_offload=False,
    ))

    assert fake.commands[0] == "/ip firewall filter set *4 !connection-mark packet-mark=\"voice\" hw-offload=no"
    assert "updated successfully" in result


def test_ipv6_create_supports_interface_lists_address_list_action_and_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import ipv6_filter as module

    fake = Replies({"count-only": "1", "from=0": "0 chain=input action=add-src-to-address-list\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    run(module.mikrotik_create_ipv6_filter_rule(
        ctx, chain="input", action="add-src-to-address-list", address_list="blocked_v6",
        address_list_timeout="1d", in_interface_list="WAN", connection_mark="new_conn",
        packet_mark="voice", dscp="46", packet_size="80-1500", time="00:00:00-23:59:59",
        content='probe "x" $1',
    ))

    command = fake.commands[0]
    assert 'address-list="blocked_v6" address-list-timeout=1d' in command
    assert 'in-interface-list="WAN"' in command
    assert 'connection-mark="new_conn" packet-mark="voice"' in command
    assert "dscp=46 packet-size=80-1500" in command
    assert 'content="probe \\"x\\" \\$1"' in command


def test_ipv6_update_quotes_free_text_and_supports_reject_parameters(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import ipv6_filter as module

    fake = Replies({"print detail": "0 chain=input action=reject comment=updated\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_update_ipv6_filter_rule(
        ctx, rule_id="*8", action="reject", reject_with="icmp6-no-route", content='say "no"',
    ))

    assert "reject-with=icmp6-no-route" in fake.commands[0]
    assert 'content="say \\"no\\""' in fake.commands[0]
    assert "updated successfully" in result
