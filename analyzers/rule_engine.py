import re
from pathlib import Path
from typing import Any, Dict, List
import yaml


class RuleEngine:
    def __init__(self, rules_path: str = "rules/patterns.yaml"):
        self.rules_path = Path(rules_path).resolve()
        if not self.rules_path.exists():
            raise FileNotFoundError(f"Rules file not found: {self.rules_path}")

        with open(self.rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        self.rules: List[Dict[str, Any]] = []
        for rule in data.get("rules", []):
            compiled = dict(rule)
            compiled["regex"] = re.compile(rule["pattern"], re.IGNORECASE)
            compiled["extensions"] = set(rule.get("extensions", [".java", ".xml"]))
            self.rules.append(compiled)

    def scan_directory(self, target_dir: str, max_per_rule: int = 50) -> List[Dict[str, Any]]:
        """Walk target_dir, scan .java/.xml files line-by-line, and return matches."""
        root = Path(target_dir).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Target directory not found: {root}")

        matches: List[Dict[str, Any]] = []
        counts: Dict[str, int] = {r["id"]: 0 for r in self.rules}

        for file_path in root.rglob("*"):
            if not file_path.is_file():
                continue

            ext = file_path.suffix.lower()
            active_rules = [
                r for r in self.rules
                if ext in r["extensions"] and counts[r["id"]] < max_per_rule
            ]
            if not active_rules:
                continue

            try:
                text = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for line_num, line in enumerate(text.splitlines(), start=1):
                for rule in active_rules:
                    if counts[rule["id"]] >= max_per_rule:
                        continue
                    if rule["regex"].search(line):
                        counts[rule["id"]] += 1
                        matches.append(
                            {
                                "rule_id": rule["id"],
                                "title": rule["title"],
                                "severity": rule["severity"],
                                "owasp": rule["owasp"],
                                "file": str(file_path),
                                "line": line_num,
                                "snippet": line.strip()[:200],
                                "remediation": rule["remediation"],
                            }
                        )

        return matches


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python analyzers/rule_engine.py <path_to_sources_or_apktool_dir>")
        sys.exit(1)

    engine = RuleEngine()
    findings = engine.scan_directory(sys.argv[1])
    print(f"\n[+] Total matches: {len(findings)}\n")
    print(json.dumps(findings[:10], indent=2))