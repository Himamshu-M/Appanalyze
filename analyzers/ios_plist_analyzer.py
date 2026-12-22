import plistlib
from pathlib import Path
from typing import Any, Dict, List

PRIVACY_KEYS = {
    "NSCameraUsageDescription": "Camera",
    "NSMicrophoneUsageDescription": "Microphone",
    "NSLocationWhenInUseUsageDescription": "Location (When In Use)",
    "NSLocationAlwaysAndWhenInUseUsageDescription": "Location (Always)",
    "NSContactsUsageDescription": "Contacts",
    "NSPhotoLibraryUsageDescription": "Photo Library",
    "NSFaceIDUsageDescription": "Face ID",
    "NSBluetoothAlwaysUsageDescription": "Bluetooth",
    "NSCalendarsUsageDescription": "Calendars",
    "NSUserTrackingUsageDescription": "App Tracking Transparency",
}


class IOSPlistAnalyzer:
    def __init__(self, plist_path: str):
        self.plist_path = Path(plist_path).resolve()
        if not self.plist_path.exists():
            raise FileNotFoundError(f"Info.plist not found: {self.plist_path}")

        with open(self.plist_path, "rb") as f:
            self.plist: Dict[str, Any] = plistlib.load(f)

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
                "file": str(self.plist_path),
                "description": description,
                "evidence": evidence,
                "remediation": remediation,
            }
        )

    def check_ats(self) -> None:
        """Check App Transport Security (ATS) for cleartext HTTP exceptions."""
        ats = self.plist.get("NSAppTransportSecurity", {})
        if not isinstance(ats, dict):
            return

        if ats.get("NSAllowsArbitraryLoads") is True:
            self._add_finding(
                rule_id="IOS_ATS_ARBITRARY_LOADS",
                title="App Transport Security Disabled (NSAllowsArbitraryLoads)",
                severity="High",
                owasp="M5: Insecure Communication",
                description="NSAllowsArbitraryLoads is set to true, disabling HTTPS enforcement globally.",
                evidence="NSAppTransportSecurity -> NSAllowsArbitraryLoads = true",
                remediation="Remove NSAllowsArbitraryLoads or set it to false, and enforce HTTPS.",
            )

        exceptions = ats.get("NSExceptionDomains", {})
        if isinstance(exceptions, dict):
            for domain, cfg in exceptions.items():
                if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                    self._add_finding(
                        rule_id="IOS_ATS_DOMAIN_EXCEPTION",
                        title=f"ATS Exception Allows HTTP for '{domain}'",
                        severity="Medium",
                        owasp="M5: Insecure Communication",
                        description=f"Domain '{domain}' is permitted to load over insecure HTTP.",
                        evidence=f"NSExceptionDomains -> {domain} -> NSExceptionAllowsInsecureHTTPLoads = true",
                        remediation="Migrate the endpoint to HTTPS and remove the exception domain.",
                    )

    def check_privacy_descriptions(self) -> None:
        """Flag empty or missing privacy usage description keys."""
        missing_keys: List[str] = []

        for key, label in PRIVACY_KEYS.items():
            if key not in self.plist:
                missing_keys.append(key)
            else:
                value = str(self.plist.get(key, "")).strip()
                if not value:
                    self._add_finding(
                        rule_id="IOS_EMPTY_PRIVACY_DESCRIPTION",
                        title=f"Empty Privacy Usage Description: {label}",
                        severity="Low",
                        owasp="M8: Security Misconfiguration",
                        description=f"The key '{key}' is present in Info.plist but its value is empty.",
                        evidence=f"{key} = ''",
                        remediation=f"Provide a clear user-facing explanation for why {label} access is needed.",
                    )

        if missing_keys:
            self._add_finding(
                rule_id="IOS_MISSING_PRIVACY_DESCRIPTIONS",
                title="Privacy Usage Description Keys Not Declared",
                severity="Info",
                owasp="M8: Security Misconfiguration",
                description=(
                    "The following privacy keys are not present in Info.plist. "
                    "If the app accesses these APIs at runtime, iOS will terminate the app."
                ),
                evidence=", ".join(missing_keys),
                remediation="Add only the usage description keys corresponding to permissions the app actually uses.",
            )

    def check_file_sharing(self) -> None:
        """Check if iTunes/Finder file sharing is enabled."""
        if self.plist.get("UIFileSharingEnabled") is True:
            self._add_finding(
                rule_id="IOS_FILE_SHARING_ENABLED",
                title="UIFileSharingEnabled Is True",
                severity="Medium",
                owasp="M9: Insecure Data Storage",
                description="The app's Documents directory is exposed via Finder/iTunes file sharing.",
                evidence="UIFileSharingEnabled = true",
                remediation="Disable UIFileSharingEnabled unless strictly required.",
            )

    def analyze(self) -> Dict[str, Any]:
        self.check_ats()
        self.check_privacy_descriptions()
        self.check_file_sharing()
        return {
            "bundle_id": self.plist.get("CFBundleIdentifier", "Unknown"),
            "version": self.plist.get("CFBundleShortVersionString", "Unknown"),
            "findings": self.findings,
        }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python analyzers/ios_plist_analyzer.py <path_to_Info.plist>")
        sys.exit(1)

    print(json.dumps(IOSPlistAnalyzer(sys.argv[1]).analyze(), indent=2))