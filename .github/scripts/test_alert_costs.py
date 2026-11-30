import importlib.util
import sys
from copy import deepcopy
from pathlib import Path

import pytest
from bluefire_lab.range.spec import WAZUH_AGENT, WAZUH_RULES, Defense

SCRIPT = Path(__file__).with_name("build_alert_costs.py")
SPEC = importlib.util.spec_from_file_location("build_alert_costs", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
alert_costs = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = alert_costs
SPEC.loader.exec_module(alert_costs)


def wazuh_document(level: int) -> dict:
    return {
        "event": {"severity": level},
        "wazuh": {"rule": {"level": level}},
        "rule": {"id": "1002"},
        "agent": {"name": "web"},
        "labels": {"origin": "ordinary", "step_id": None, "tied_by": None},
    }


def test_exporter_requires_the_exact_native_wazuh_level() -> None:
    document = wazuh_document(2)
    assert alert_costs._native_match(document, "pinned", "wazuh") == {
        "detector": "pinned",
        "rule": "1002",
        "sensor": "wazuh-agent-web",
        "origin": "ordinary",
        "job": None,
        "step": None,
        "tied_by": None,
        "level": 2,
    }

    inconsistent = deepcopy(document)
    inconsistent["wazuh"]["rule"]["level"] = 3
    with pytest.raises(alert_costs.AlertCostError, match="inconsistent native level"):
        alert_costs._native_match(inconsistent, "pinned", "wazuh")


def test_published_result_refuses_a_missing_or_empty_archive_scale() -> None:
    defense = Defense("wazuh-stock", "Wazuh", (WAZUH_AGENT,), (WAZUH_RULES,))
    missing = {
        "ordinary": {"status": "scored", "not_scored": None, "scales": []},
        "steps": [],
    }
    with pytest.raises(alert_costs.AlertCostError, match="missing a native scale"):
        alert_costs._checked_cost(defense, missing, ("s01",))

    empty_archive = {
        "ordinary": {
            "status": "scored",
            "not_scored": None,
            "scales": [
                {
                    "id": "wazuh",
                    "rule_matches": [
                        {"severity": level, "match_occurrences": 0, "distinct_rules": 0}
                        for level in range(17)
                    ],
                    "emitted_alerts": {"floor": 3, "buckets": []},
                }
            ],
        },
        "steps": [
            {
                "id": "s01",
                "scales": [{"id": "wazuh", "status": "no_match", "strictest_native_cutoff": None}],
            }
        ],
    }
    with pytest.raises(
        alert_costs.AlertCostError, match="archive scale has no retained rule match"
    ):
        alert_costs._checked_cost(defense, empty_archive, ("s01",))
