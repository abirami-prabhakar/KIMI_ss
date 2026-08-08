from kimi.domain import AttackPath
from kimi.services.simulation import MonteCarloAttackSimulator, SupplyChainScenarioCatalog


def test_simulation_is_reproducible_and_labeled() -> None:
    paths = [
        AttackPath(
            name="public API to database",
            steps=["public API", "vulnerable service", "database"],
            base_probability=0.6,
            impact=0.9,
            controls={"authentication": 0.2},
        )
    ]
    first = MonteCarloAttackSimulator(runs=1000, seed=42).simulate(paths)
    second = MonteCarloAttackSimulator(runs=1000, seed=42).simulate(paths)
    assert first.modeled_success_rate == second.modeled_success_rate
    assert first.confidence_interval == second.confidence_interval
    assert "not the probability" in first.assumptions[0]


def test_supply_chain_scenario_catalog_covers_bonus_scope() -> None:
    scenarios = SupplyChainScenarioCatalog().catalog()
    assert {
        "malicious_install_script",
        "dependency_confusion",
        "typosquatting",
        "compromised_maintainer",
        "mcp_tool_poisoning",
    }.issubset(scenarios)
