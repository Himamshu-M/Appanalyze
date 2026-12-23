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

        raw_rules = data if isinstance(data, list) else data.get("rules", [])

        self.rules: List[Dict[str, Any]] = []
        for rule in raw_rules:
            scope = rule.get("match_scope", "line").lower()
            flags = re.IGNORECASE | (re.MULTILINE | re.DOTALL if scope == "file" else 0)

            compiled = dict(rule)
            compiled["match_scope"] = scope
            compiled["regex"] = re.compile(rule["pattern"], flags)
            compiled["extensions"] = {ext.lower() for ext in rule.get("extensions", [".java", ".xml"])}
            compiled["confidence"] = rule.get("confidence", "Medium")
            compiled["description"] = (rule.get("description") or "").strip()
            compiled["remediation"] = (rule.get("remediation") or "").strip()
            compiled["false_positive_note"] = (rule.get("false_positive_note") or "").strip()
            self.rules.append(compiled)

    def _build_finding(
        self,
        rule: Dict[str, Any],
        file_path: Path,
        line_num: int,
        snippet: str,
    ) -> Dict[str, Any]:
        return {
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "confidence": rule["confidence"],
            "owasp": rule["owasp"],
            "file": str(file_path),
            "line": line_num,
            "snippet": snippet.strip()[:200],
            "description": rule["description"],
            "remediation": rule["remediation"],
            "false_positive_note": rule["false_positive_note"],
        }

    def scan_directory(self, target_dir: str, max_per_rule: int = 50) -> List[Dict[str, Any]]:
        """Walk target_dir, run line-level and file-level YAML rules, and return matches."""
        root = Path(target_dir).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Target directory not found: {root}")

        findings: List[Dict[str, Any]] = []
        counts: Dict[str, int] = {r["id"]: 0 for r in self.rules}

        for file_path in root.rglob("*"):
            if not file_path.is_file():
                continue

            ext = file_path.suffix.lower()
            active_rules = [
                r
                for r in self.rules
                if ext in r["extensions"] and counts[r["id"]] < max_per_rule
            ]
            if not active_rules:
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            file_rules = [r for r in active_rules if r["match_scope"] == "file"]
            line_rules = [r for r in active_rules if r["match_scope"] == "line"]

            # 1. File-level rules (supports multi-line matches)
            for rule in file_rules:
                for match in rule["regex"].finditer(content):
                    if counts[rule["id"]] >= max_per_rule:
                        break
                    counts[rule["id"]] += 1
                    line_num = content.count("\n", 0, match.start()) + 1
                    snippet = " ".join(match.group(0).splitlines())
                    findings.append(self._build_finding(rule, file_path, line_num, snippet))

            # 2. Line-level rules
            if line_rules:
                for line_num, line in enumerate(content.splitlines(), start=1):
                    for rule in line_rules:
                        if counts[rule["id"]] >= max_per_rule:
                            continue
                        if rule["regex"].search(line):
                            counts[rule["id"]] += 1
                            findings.append(self._build_finding(rule, file_path, line_num, line))

        return findings


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python analyzers/rule_engine.py <path_to_sources_or_apktool_dir>")
        sys.exit(1)

    engine = RuleEngine()
    results = engine.scan_directory(sys.argv[1])
    print(f"\n[+] Total matches: {len(results)}\n")
    #print(json.dumps(results[:10], indent=2))#for only first 10 results
    print(json.dumps(results, indent=2))#for complete results