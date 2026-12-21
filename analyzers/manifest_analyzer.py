from pathlib import Path
from typing import Any, Dict, List
from lxml import etree

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

DANGEROUS_PERMISSIONS = {
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_STATE",
    "android.permission.BODY_SENSORS",
}


class ManifestAnalyzer:
    def __init__(self, manifest_path: str):
        self.manifest_path = Path(manifest_path).resolve()
        if not self.manifest_path.exists():
            raise FileNotFoundError(f"AndroidManifest.xml not found: {self.manifest_path}")

        self.tree = etree.parse(str(self.manifest_path))
        self.root = self.tree.getroot()
        self.findings: List[Dict[str, Any]] = []

    def _add_finding(
        self,
        rule_id: str,
        title: str,
        severity: str,
        owasp: str,
        description: str,
        evidence: str,
        remediation: str,
    ) -> None:
        self.findings.append(
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "owasp": owasp,
                "file": str(self.manifest_path),
                "description": description,
                "evidence": evidence,
                "remediation": remediation,
            }
        )

    def get_app_metadata(self) -> Dict[str, Any]:
        """Extract package name, version info, and SDK versions."""
        uses_sdk = self.root.find("uses-sdk")
        return {
            "package_name": self.root.get("package", "Unknown"),
            "version_name": self.root.get(f"{ANDROID_NS}versionName", "Unknown"),
            "version_code": self.root.get(f"{ANDROID_NS}versionCode", "Unknown"),
            "min_sdk": uses_sdk.get(f"{ANDROID_NS}minSdkVersion", "Unknown")
            if uses_sdk is not None
            else "Unknown",
            "target_sdk": uses_sdk.get(f"{ANDROID_NS}targetSdkVersion", "Unknown")
            if uses_sdk is not None
            else "Unknown",
        }

    def check_application_flags(self) -> None:
        """Audit <application> security attributes."""
        app = self.root.find("application")
        if app is None:
            return

        if app.get(f"{ANDROID_NS}debuggable") == "true":
            self._add_finding(
                rule_id="MANIFEST_DEBUGGABLE",
                title="Application Is Debuggable",
                severity="High",
                owasp="M8: Security Misconfiguration",
                description="The app has android:debuggable set to true, allowing runtime debugging and inspection.",
                evidence='android:debuggable="true"',
                remediation="Set android:debuggable=\"false\" (or omit it) in release builds.",
            )

        if app.get(f"{ANDROID_NS}allowBackup", "true") == "true":
            self._add_finding(
                rule_id="MANIFEST_ALLOW_BACKUP",
                title="Application Backup Enabled",
                severity="Medium",
                owasp="M9: Insecure Data Storage",
                description="android:allowBackup is enabled, which may allow app data extraction via ADB backups.",
                evidence='android:allowBackup="true" (or default)',
                remediation="Set android:allowBackup=\"false\" or configure strict backup extraction rules.",
            )

        if app.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            self._add_finding(
                rule_id="MANIFEST_CLEARTEXT_TRAFFIC",
                title="Cleartext HTTP Traffic Allowed",
                severity="High",
                owasp="M5: Insecure Communication",
                description="The app explicitly allows unencrypted HTTP traffic.",
                evidence='android:usesCleartextTraffic="true"',
                remediation="Set android:usesCleartextTraffic=\"false\" and enforce HTTPS via Network Security Config.",
            )

    def check_exported_components(self) -> List[Dict[str, str]]:
        """Identify activities, services, receivers, and providers exposed to other apps."""
        app = self.root.find("application")
        if app is None:
            return []

        component_types = ["activity", "service", "receiver", "provider"]
        exported_components: List[Dict[str, str]] = []

        for comp_type in component_types:
            for comp in app.findall(comp_type):
                name = comp.get(f"{ANDROID_NS}name", "Unknown")
                exported_attr = comp.get(f"{ANDROID_NS}exported")
                permission = comp.get(f"{ANDROID_NS}permission")
                has_intent_filter = comp.find("intent-filter") is not None

                is_exported = (exported_attr == "true") or (
                    exported_attr is None and has_intent_filter
                )

                if is_exported:
                    exported_components.append(
                        {"type": comp_type, "name": name, "permission": permission or "None"}
                    )
                    if not permission:
                        self._add_finding(
                            rule_id=f"MANIFEST_EXPORTED_{comp_type.upper()}",
                            title=f"Exported {comp_type.capitalize()} Without Permission",
                            severity="Medium" if comp_type == "activity" else "High",
                            owasp="M8: Security Misconfiguration",
                            description=(
                                f"The {comp_type} '{name}' is exported and lacks an android:permission "
                                "attribute, making it accessible to other apps on the device."
                            ),
                            evidence=f'<{comp_type} android:name="{name}" exported="{exported_attr}">',
                            remediation="Set android:exported=\"false\" if internal, or enforce a signature-level permission.",
                        )

        return exported_components

    def analyze_permissions(self) -> Dict[str, List[str]]:
        """Extract all declared permissions and highlight dangerous ones."""
        all_perms: List[str] = []
        dangerous: List[str] = []

        for perm_tag in self.root.findall("uses-permission"):
            perm_name = perm_tag.get(f"{ANDROID_NS}name")
            if not perm_name:
                continue
            all_perms.append(perm_name)
            if perm_name in DANGEROUS_PERMISSIONS:
                dangerous.append(perm_name)
                self._add_finding(
                    rule_id="MANIFEST_DANGEROUS_PERMISSION",
                    title=f"Dangerous Permission Requested: {perm_name.split('.')[-1]}",
                    severity="Low",
                    owasp="M8: Security Misconfiguration",
                    description=f"The app requests sensitive permission '{perm_name}'. Verify it is strictly necessary.",
                    evidence=f'<uses-permission android:name="{perm_name}" />',
                    remediation="Follow least-privilege principles and remove any unused permissions.",
                )

        return {"all": all_perms, "dangerous": dangerous}

    def analyze(self) -> Dict[str, Any]:
        """Run all manifest checks and return structured results."""
        metadata = self.get_app_metadata()
        self.check_application_flags()
        exported = self.check_exported_components()
        permissions = self.analyze_permissions()

        return {
            "metadata": metadata,
            "permissions": permissions,
            "exported_components": exported,
            "findings": self.findings,
        }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python analyzers/manifest_analyzer.py <path_to_AndroidManifest.xml>")
        sys.exit(1)

    analyzer = ManifestAnalyzer(sys.argv[1])
    results = analyzer.analyze()

    print(f"\nPackage: {results['metadata']['package_name']} (v{results['metadata']['version_name']})")
    print(f"Permissions: {len(results['permissions']['all'])} total ({len(results['permissions']['dangerous'])} dangerous)")
    print(f"Exported components: {len(results['exported_components'])}")
    print(f"Findings: {len(results['findings'])}\n")
    print(json.dumps(results["findings"], indent=2))