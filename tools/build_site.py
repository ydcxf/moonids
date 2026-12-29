"""Build the static site with an explicit allowlist of public files."""
from pathlib import Path
import shutil
import subprocess

root = Path(__file__).resolve().parents[1]
subprocess.run(["moon", "build", "cmd/web", "--target", "wasm", "--release"], cwd=root, check=True)
site = root / "_build/site"
site.mkdir(parents=True, exist_ok=True)
for filename in ("index.html", "style.css", "app.js", "worker.js", "mark.svg"):
    shutil.copyfile(root / "web" / filename, site / filename)
shutil.copyfile(root / "_build/wasm/release/build/cmd/web/web.wasm", site / "web.wasm")
shutil.copyfile(root / "licenses/Unicode.txt", site / "Unicode.txt")
shutil.copyfile(root / "LICENSE", site / "LICENSE.txt")
print(f"Serve {site} over HTTP to use the demo.")
