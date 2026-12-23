"""Sensitivity to one metric at a time. All substitutions are artificial."""

import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from relay.aivss import VALUES
from relay.report import pretty
from relay.review import compare

EX = Path(__file__).resolve().parents[1] / "examples"


def run():
    source = EX / "site.json"
    data = json.loads(source.read_bytes())
    rows, rejected = [], []
    examples = {}
    with TemporaryDirectory() as tmp:
        other = Path(tmp) / "changed.json"
        for finding in data["findings"]:
            for path in finding["paths"]:
                if not (agent := path.get("agentic")):
                    continue
                metrics = agent["metrics"]
                for key, values in VALUES.items():
                    current = metrics[key]
                    for alt in values:
                        if alt == current:
                            continue
                        label = f"{finding['id']}/{path['id']}/{key}/{current}-{alt}"
                        metrics[key] = alt
                        other.write_text(pretty(data), encoding="utf8")
                        metrics[key] = current
                        try:
                            result = compare(
                                source, other, kev=EX / "kev.json", epss=EX / "epss.csv"
                            )
                        except ValueError as e:
                            if key != "RH" or "RH " not in str(e):
                                raise
                            rejected.append({"edit": label, "reason": str(e)})
                            continue
                        top = result["top_three"]
                        rows.append(
                            {
                                "edit": label,
                                "top_order_changed": top["left"] != top["right"],
                                "membership_changed": top["in_common"] != 3,
                                "changed_budgets": [
                                    r["budget"] for r in result["changed_control_sets"]
                                ],
                            }
                        )
                        if label in {"R-01/retained/CP/C-S", "R-09/main/CP/C-S"}:
                            examples[label] = result
    return {
        "exercise": "Synthetic sensitivity, one deliberate label change at a time",
        "accepted": len(rows),
        "rejected": rejected,
        "top_order_changed": sum(r["top_order_changed"] for r in rows),
        "membership_changed": sum(r["membership_changed"] for r in rows),
        "plan_changes_by_budget": dict(Counter(b for r in rows for b in r["changed_budgets"])),
        "rows": rows,
        "examples": examples,
    }


if __name__ == "__main__":
    print(pretty(run()), end="")
