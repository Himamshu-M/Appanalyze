import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from analyzers.ios_plist_analyzer import IOSPlistAnalyzer
from analyzers.manifest_analyzer import ManifestAnalyzer
from analyzers.rule_engine import RuleEngine

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def find_first(root: Path, filename: str) -> Path | None:
    """Recursively locate the first matching file under root."""
    for match in root.rglob(filename):
        if match.is_file():
            return match
    return None


def summarize_findings(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Count findings by severity and OWASP Mobile Top 10 (2024) category."""
    sev_counts = Counter(f.get("severity", "Info") for f in findings)
    owasp_counts = Counter(f.get("owasp", "Unmapped") for f in findings)

    ordered_severity = {sev: sev_counts.get(sev, 0) for sev in SEVERITY_ORDER}
    for sev, count in sev_counts.items():
        if sev not in ordered_severity:
            ordered_severity[sev] = count

    return {
        "total_findings": len(findings),
        "by_severity": ordered_severity,
        "by_owasp": dict(sorted(owasp_counts.items())),
    }


def scan_android(target_dir: Path, rules_path: str, max_per_rule: int) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    metadata: Dict[str, Any] = {}

    manifest = find_first(target_dir, "AndroidManifest.xml")
    if manifest:
        print(f"[*] Analyzing manifest: {manifest}")
        m_analyzer = ManifestAnalyzer(str(manifest))
        m_results = m_analyzer.analyze()
        metadata = m_results.get("metadata", {})
        findings.extend(m_results.get("findings", []))
    else:
        print("[!] Warning: AndroidManifest.xml not found under target directory.")

    engine = RuleEngine(rules_path)
    scan_dirs: List[Path] = []
    for candidate in ("jadx_out/sources", "apktool_out/res"):
        p = target_dir / candidate
        if p.exists():
            scan_dirs.append(p)

    if not scan_dirs:
        scan_dirs.append(target_dir)

    for sdir in scan_dirs:
        print(f"[*] Running rule engine on: {sdir}")
        findings.extend(engine.scan_directory(str(sdir), max_per_rule=max_per_rule))

    return {"metadata": metadata, "findings": findings}


def scan_ios(target_dir: Path, rules_path: str, max_per_rule: int) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    metadata: Dict[str, Any] = {}

    plist = find_first(target_dir, "Info.plist")
    if plist:
        print(f"[*] Analyzing Info.plist: {plist}")
        p_results = IOSPlistAnalyzer(str(plist)).analyze()
        metadata = {
            "bundle_id": p_results.get("bundle_id", "Unknown"),
            "version": p_results.get("version", "Unknown"),
        }
        findings.extend(p_results.get("findings", []))
    else:
        print("[!] Warning: Info.plist not found under target directory.")

    print(f"[*] Running rule engine on: {target_dir}")
    engine = RuleEngine(rules_path)
    findings.extend(engine.scan_directory(str(target_dir), max_per_rule=max_per_rule))

    return {"metadata": metadata, "findings": findings}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Mobile App Security Analyzer (Android & iOS) mapped to OWASP Mobile Top 10 (2024)"
    )
    parser.add_argument(
        "--platform",
        choices=["android", "ios"],
        required=True,
        help="Target mobile platform to scan",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to extracted workspace directory (e.g. workspace/android)",
    )
    parser.add_argument(
        "--rules",
        default="rules/patterns.yaml",
        help="Path to YAML rules file (default: rules/patterns.yaml)",
    )
    parser.add_argument(
        "--out",
        default="reports/scan_report.json",
        help="Path to output JSON report (default: reports/scan_report.json)",
    )
    parser.add_argument(
        "--max-per-rule",
        type=int,
        default=50,
        help="Maximum findings to record per rule ID (default: 50)",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    target_dir = Path(args.target).resolve()
    if not target_dir.exists():
        raise SystemExit(f"[!] Target directory not found: {target_dir}")

    print(f"\n=== Appanalyze Scan ({args.platform.upper()}) ===")
    if args.platform == "android":
        result = scan_android(target_dir, args.rules, args.max_per_rule)
    else:
        result = scan_ios(target_dir, args.rules, args.max_per_rule)

    findings = result["findings"]
    summary = summarize_findings(findings)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": args.platform,
        "target": str(target_dir),
        "metadata": result["metadata"],
        "summary": summary,
        "findings": findings,
    }

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n--- Scan Summary ---")
    print(f"Total Findings : {summary['total_findings']}")
    for sev, count in summary["by_severity"].items():
        if count > 0:
            print(f"  {sev:<10}: {count}")
    print("\nBy OWASP Mobile Top 10 (2024):")
    for owasp, count in summary["by_owasp"].items():
        print(f"  {owasp:<45}: {count}")
    print(f"\n[+] Report saved to: {out_path}\n")


if __name__ == "__main__":
    main()