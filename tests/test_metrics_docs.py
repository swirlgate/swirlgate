"""The guide says what the exporters say: a metric or a collector added to one of them has to be written down."""
import re
from pathlib import Path

from swirlgate import metrics
from swirlgate.modules import metrics as module
from tests.metrics_util import BASE

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs/guides/metrics.md").read_text()


def rows(heading: str) -> list[list[str]]:
    part = GUIDE.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    return [[c.strip() for c in line.strip("|").split("|")] for line in part.splitlines() if line.startswith("| `")]


def test_the_table_of_metrics_is_the_exporters_own_list():
    want = [[f"`{name}`", ", ".join(f"`{x}`" for x in labels), about] for name, (_, labels, about) in metrics.METRICS.items()]
    assert rows("What the firewall's exporter says") == want


def test_the_table_of_collectors_is_the_list_the_node_exporter_is_given():
    assert [r[0].strip("`") for r in rows("What the node exporter says")] == list(metrics.NODE_COLLECTORS)


def test_every_metric_the_text_and_the_alerts_name_exists():
    named = set(re.findall(r"\bswirlgate_[a-z_]+", GUIDE))
    assert named == set(metrics.METRICS)


def test_the_ports_and_the_example_are_right():
    from swirlgate import config
    for port in module.PORTS:
        assert f"| {port} |" in GUIDE and f'"192.0.2.1:{port}"' in GUIDE
    example = GUIDE.split("```toml\n", 1)[1].split("```", 1)[0]
    cfg, errors = config.loads(BASE + "\n" + example)
    assert errors == [] and module.MODULE.validate(cfg) == [] and module.settings(cfg)
