import plistlib
import shutil
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional


class IOSExtractor:
    def __init__(self, ipa_path: str, output_dir: str = "workspace/ios"):
        self.ipa_path = Path(ipa_path).resolve()
        self.output_dir = Path(output_dir).resolve()

        if not self.ipa_path.exists():
            raise FileNotFoundError(f"IPA file not found: {self.ipa_path}")

        self.unzipped_dir = self.output_dir / "unzipped"

    def prepare_workspace(self) -> None:
        """Clean and recreate output directory for a fresh scan."""
        if self.output_dir.exists():
            shutil.rmtree(self.output_dir)
        self.unzipped_dir.mkdir(parents=True, exist_ok=True)

    def unzip_ipa(self) -> None:
        """Extract raw IPA contents."""
        with zipfile.ZipFile(self.ipa_path, "r") as zf:
            zf.extractall(self.unzipped_dir)

    def find_app_bundle(self) -> Path:
        """Locate Payload/<AppName>.app directory."""
        payload_dir = self.unzipped_dir / "Payload"
        if not payload_dir.exists():
            raise RuntimeError("Invalid IPA: 'Payload/' directory not found.")

        app_bundles = list(payload_dir.glob("*.app"))
        if not app_bundles:
            raise RuntimeError("Invalid IPA: No '.app' bundle found inside Payload/.")

        return app_bundles[0]

    def parse_info_plist(self, app_bundle: Path) -> Dict[str, Any]:
        """Parse Info.plist (handles both binary and XML plist formats)."""
        plist_path = app_bundle / "Info.plist"
        if not plist_path.exists():
            raise RuntimeError(f"Info.plist not found in {app_bundle}")

        with open(plist_path, "rb") as f:
            return plistlib.load(f)

    def find_main_binary(self, app_bundle: Path, info_plist: Dict[str, Any]) -> Optional[Path]:
        """Locate the main Mach-O executable using CFBundleExecutable."""
        exe_name = info_plist.get("CFBundleExecutable")
        if exe_name:
            binary_path = app_bundle / exe_name
            if binary_path.exists():
                return binary_path
        return None

    def find_frameworks_and_dylibs(self, app_bundle: Path) -> Dict[str, List[str]]:
        """Collect embedded .framework directories and .dylib files."""
        frameworks = [str(p) for p in app_bundle.rglob("*.framework")]
        dylibs = [str(p) for p in app_bundle.rglob("*.dylib")]
        return {"frameworks": frameworks, "dylibs": dylibs}

    def find_additional_plists(self, app_bundle: Path) -> List[str]:
        """Find other .plist files inside the app bundle (excluding Info.plist)."""
        return [
            str(p)
            for p in app_bundle.rglob("*.plist")
            if p.name != "Info.plist"
        ]

    def extract(self) -> Dict[str, Any]:
        """Run the full iOS extraction pipeline and return key metadata and paths."""
        print(f"[*] Preparing workspace for: {self.ipa_path.name}")
        self.prepare_workspace()

        print("[*] Unzipping IPA...")
        self.unzip_ipa()

        print("[*] Locating .app bundle...")
        app_bundle = self.find_app_bundle()

        print("[*] Parsing Info.plist...")
        info_plist = self.parse_info_plist(app_bundle)

        main_binary = self.find_main_binary(app_bundle, info_plist)
        libs = self.find_frameworks_and_dylibs(app_bundle)
        extra_plists = self.find_additional_plists(app_bundle)

        print("[+] iOS extraction complete!")
        return {
            "ipa_path": str(self.ipa_path),
            "app_bundle": str(app_bundle),
            "bundle_id": info_plist.get("CFBundleIdentifier", "Unknown"),
            "app_name": info_plist.get("CFBundleDisplayName")
            or info_plist.get("CFBundleName", "Unknown"),
            "version": info_plist.get("CFBundleShortVersionString", "Unknown"),
            "info_plist_path": str(app_bundle / "Info.plist"),
            "info_plist": info_plist,
            "main_binary": str(main_binary) if main_binary else None,
            "frameworks": libs["frameworks"],
            "dylibs": libs["dylibs"],
            "extra_plists": extra_plists,
        }


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python extractors/ios_extractor.py <path_to_ipa>")
        sys.exit(1)

    extractor = IOSExtractor(sys.argv[1])
    output = extractor.extract()

    print("\n--- Extraction Summary ---")
    print(f"app_name: {output['app_name']}")
    print(f"bundle_id: {output['bundle_id']}")
    print(f"version: {output['version']}")
    print(f"main_binary: {output['main_binary']}")
    print(f"frameworks: {len(output['frameworks'])} found")
    print(f"dylibs: {len(output['dylibs'])} found")
    print(f"extra_plists: {len(output['extra_plists'])} found")