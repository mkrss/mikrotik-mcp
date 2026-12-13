"""Stats reads and counter reset operations for firewall tables."""

import asyncio

import pytest

from tests.conftest import FakeExecutor


def run(coro):
    return asyncio.run(coro)


class Replies(FakeExecutor):
    def __init__(self, replies):
        super().__init__()
        self.replies = replies

    async def __call__(self, command, _ctx, device=None):
        self.commands.append(command)
        self.devices.append(device)
        for key, reply in self.replies.items():
            if key in command:
                return reply
        return ""


TABLES = [
    ("firewall.filter", "/ip firewall filter", "mikrotik_list_filter_rules", "mikrotik_reset_filter_rule_counters", "mikrotik_reset_all_filter_counters"),
    ("firewall.ipv6_filter", "/ipv6 firewall filter", "mikrotik_list_ipv6_filter_rules", "mikrotik_reset_ipv6_filter_rule_counters", "mikrotik_reset_all_ipv6_filter_counters"),
    ("firewall.nat", "/ip firewall nat", "mikrotik_list_nat_rules", "mikrotik_reset_nat_rule_counters", "mikrotik_reset_all_nat_counters"),
    ("firewall.mangle", "/ip firewall mangle", "mikrotik_list_mangle_rules", "mikrotik_reset_mangle_rule_counters", "mikrotik_reset_all_mangle_counters"),
]


@pytest.mark.parametrize("module_name,menu,list_name,_,__", TABLES)
def test_stats_uses_print_stats(module_name, menu, list_name, _, __, ctx, monkeypatch):
    module = __import__(f"mcp_mikrotik.scope.{module_name}", fromlist=["*"])
    fake = Replies({"print": "0 chain=input action=drop packets=2 bytes=128\n"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)

    result = run(getattr(module, list_name)(ctx, stats=True))

    assert fake.commands == [f"{menu} print stats"]
    assert "STATS" in result


@pytest.mark.parametrize("module_name,menu,_,reset_name,__", TABLES)
def test_reset_one_rule_checks_id_and_targets_only_that_rule(module_name, menu, _, reset_name, __, ctx, monkeypatch):
    module = __import__(f"mcp_mikrotik.scope.{module_name}", fromlist=["*"])
    fake = Replies({"count-only": "1"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)

    result = run(getattr(module, reset_name)(ctx, rule_id="*A"))

    assert fake.commands == [
        f"{menu} print count-only where .id=*A",
        f"{menu} reset-counters [find where .id=*A]",
    ]
    assert "reset" in result


@pytest.mark.parametrize("module_name,menu,_,__,reset_all_name", TABLES)
def test_reset_all_targets_only_its_table(module_name, menu, _, __, reset_all_name, ctx, monkeypatch):
    module = __import__(f"mcp_mikrotik.scope.{module_name}", fromlist=["*"])
    fake = FakeExecutor()
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)

    result = run(getattr(module, reset_all_name)(ctx))

    assert fake.commands == [f"{menu} reset-counters-all"]
    assert "All" in result


def test_reset_missing_rule_does_not_issue_reset_command(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import filter as module

    fake = Replies({"count-only": "0"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_reset_filter_rule_counters(ctx, rule_id="*BEEF"))

    assert "not found" in result
    assert fake.commands == ["/ip firewall filter print count-only where .id=*BEEF"]


def test_reset_refusal_is_not_reported_as_success(ctx, monkeypatch):
    from mcp_mikrotik.scope.firewall import nat as module

    fake = Replies({"count-only": "1", "reset-counters": "not enough permissions (9)"})
    monkeypatch.setattr(module, "execute_mikrotik_command", fake)
    result = run(module.mikrotik_reset_nat_rule_counters(ctx, rule_id="*A"))

    assert result.startswith("Failed to reset")
    assert "not enough permissions" in result
