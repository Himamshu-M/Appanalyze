import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Dict, List


class AndroidExtractor:
    def __init__(self, apk_path: str, output_dir: str = "workspace/android"):
        self.apk_path = Path(apk_path).resolve()
        self.output_dir = Path(output_dir).resolve()

        if not self.apk_path.exists():
            raise FileNotFoundError(f"APK file not found: {self.apk_path}")

        self.unzipped_dir = self.output_dir / "unzipped"
        self.apktool_dir = self.output_dir / "apktool_out"
        self.jadx_dir = self.output_dir / "jadx_out"

    def prepare_workspace(self) -> None:
        """Clean and recreate output directories for a fresh scan."""
        if self.output_dir.exists():
            shutil.rmtree(self.output_dir)
        self.unzipped_dir.mkdir(parents=True, exist_ok=True)
        self.apktool_dir.mkdir(parents=True, exist_ok=True)
        self.jadx_dir.mkdir(parents=True, exist_ok=True)

    def unzip_apk(self) -> None:
        """Extract raw APK contents (useful for native .so libs and assets)."""
        with zipfile.ZipFile(self.apk_path, "r") as zf:
            zf.extractall(self.unzipped_dir)

    def run_apktool(self) -> None:
        """Decode AndroidManifest.xml and resource XML files."""
        cmd = [
            "apktool",
            "d",
            "-f",  # Force overwrite
            "-s",  # Skip smali decoding (faster since we use jadx for Java)
            str(self.apk_path),
            "-o",
            str(self.apktool_dir),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        if result.returncode != 0:
            raise RuntimeError(f"apktool failed:\n{result.stderr or result.stdout}")

    def run_jadx(self) -> None:
        """Decompile DEX bytecode into readable Java source files."""
        cmd = [
            "jadx",
            "-d",
            str(self.jadx_dir),
            "--no-res",  # Skip resources (apktool already handles them)
            str(self.apk_path),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        # Note: jadx often exits with non-zero if a few classes fail to decompile,
        # so we only fail if the sources folder wasn't created at all.
        sources_dir = self.jadx_dir / "sources"
        if not sources_dir.exists():
            raise RuntimeError(f"jadx failed:\n{result.stderr or result.stdout}")

    def find_native_libs(self) -> List[Path]:
        """Locate all compiled .so native libraries inside the APK."""
        return list(self.unzipped_dir.rglob("*.so"))

    def extract(self) -> Dict[str, object]:
        """Run the full Android extraction pipeline and return key paths."""
        print(f"[*] Preparing workspace for: {self.apk_path.name}")
        self.prepare_workspace()

        print("[*] Unzipping raw APK...")
        self.unzip_apk()

        print("[*] Running apktool (manifest & resources)...")
        self.run_apktool()

        print("[*] Running jadx (decompiling DEX to Java)...")
        self.run_jadx()

        manifest_path = self.apktool_dir / "AndroidManifest.xml"
        sources_dir = self.jadx_dir / "sources"
        native_libs = self.find_native_libs()

        print("[+] Android extraction complete!")
        return {
            "apk_path": str(self.apk_path),
            "manifest_path": str(manifest_path) if manifest_path.exists() else None,
            "res_dir": str(self.apktool_dir / "res"),
            "sources_dir": str(sources_dir),
            "native_libs": [str(lib) for lib in native_libs],
        }


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python extractors/android_extractor.py <path_to_apk>")
        sys.exit(1)

    extractor = AndroidExtractor(sys.argv[1])
    output = extractor.extract()
    print("\n--- Extraction Summary ---")
    for key, value in output.items():
        if isinstance(value, list):
            print(f"{key}: {len(value)} files found")
        else:
            print(f"{key}: {value}")