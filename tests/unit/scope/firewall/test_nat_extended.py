"""Tests for RouterOS v7 NAT chains and match/action extensions."""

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


def test_create_supports_routeros_v7_input_chain_and_interface_lists(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = Replies({":put [": "*A", "print detail": "0 chain=input action=dst-nat\n"})
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    result = run(nat.mikrotik_create_nat_rule(
        ctx, chain="input", action="dst-nat", in_interface_list="WAN",
        src_address_list="trusted_sources", to_addresses="192.0.2.10", to_ports="8443",
    ))

    command = fake.commands[0]
    assert command.startswith(":put [/ip firewall nat add chain=input action=dst-nat")
    assert 'in-interface-list="WAN" src-address-list="trusted_sources"' in command
    assert "to-addresses=192.0.2.10 to-ports=8443" in command
    assert "created successfully (ID *A)" in result


def test_create_supports_address_list_and_socksify_action_parameters(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = Replies({":put [": "*B"})
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    result = run(nat.mikrotik_create_nat_rule(
        ctx, chain="output", action="socksify", out_interface_list="WAN",
        socks5_server="192.0.2.2", socks5_port="1080", randomise_ports=True,
    ))

    assert 'out-interface-list="WAN"' in fake.commands[0]
    assert "socks5-server=192.0.2.2 socks5-port=1080" in fake.commands[0]
    assert "randomise-ports=yes" in fake.commands[0]
    assert "created successfully" in result


def test_address_list_action_requires_list_name(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = FakeExecutor()
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    result = run(nat.mikrotik_create_nat_rule(ctx, chain="srcnat", action="add-src-to-address-list"))

    assert "address_list is required" in result
    assert fake.commands == []


def test_update_sets_and_clears_nat_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = Replies({"print detail": "0 chain=dstnat action=dst-nat\n"})
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    result = run(nat.mikrotik_update_nat_rule(
        ctx, rule_id="*C", in_interface_list="", dst_address_list="public_services",
        same_not_by_dst=True, action="dst-nat",
    ))

    assert fake.commands[0] == (
        '/ip firewall nat set *C action=dst-nat !in-interface-list '
        'dst-address-list="public_services" same-not-by-dst=yes'
    )
    assert "updated successfully" in result


def test_nat_matcher_tokens_reject_command_injection(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = FakeExecutor()
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    result = run(nat.mikrotik_create_nat_rule(
        ctx, chain="srcnat", action="masquerade", connection_state="new; /system reset-configuration",
    ))

    assert result.startswith("Invalid value for connection-state")
    assert fake.commands == []


def test_create_supports_packet_and_connection_rate_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = Replies({":put [": "*D"})
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    run(nat.mikrotik_create_nat_rule(
        ctx, chain="dstnat", action="dst-nat", connection_bytes="1000-0",
        connection_rate="100000-1000000", dscp="46", dst_limit="10,20,src-address/1m",
        layer7_protocol="web", limit="10,5:packet", packet_size="64-1500",
        src_mac_address="00:11:22:33:44:55", tcp_mss="1360-1460",
        time="09:00:00-17:00:00,mon-fri", tos="16/255", ttl="equal:64",
    ))

    command = fake.commands[0]
    for option in (
        "connection-bytes=1000-0", "connection-rate=100000-1000000", "dscp=46",
        "dst-limit=10,20,src-address/1m", 'layer7-protocol="web"', "limit=10,5:packet",
        "packet-size=64-1500", "src-mac-address=00:11:22:33:44:55", "tcp-mss=1360-1460",
        "time=09:00:00-17:00:00,mon-fri", "tos=16/255", "ttl=equal:64",
    ):
        assert option in command


def test_update_sets_and_clears_packet_and_connection_rate_matchers(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat

    fake = Replies({"print detail": "0 chain=srcnat action=masquerade\n"})
    monkeypatch.setattr(nat, "execute_mikrotik_command", fake)
    run(nat.mikrotik_update_nat_rule(
        ctx, rule_id="*D", connection_bytes="", dscp="46", layer7_protocol="web",
    ))

    assert fake.commands[0] == (
        '/ip firewall nat set *D !connection-bytes dscp=46 layer7-protocol="web"'
    )
