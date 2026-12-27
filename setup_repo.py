from pathlib import Path

root = Path.cwd()
(root / "linux").mkdir(parents=True, exist_ok=True)
(root / "windows").mkdir(parents=True, exist_ok=True)

(root / ".gitignore").write_text(
    "__pycache__/\n*.pyc\n*.bak*\nreports/\nstate/\nlast_*.json\n!config.example.json\n",
    encoding="utf-8",
)

(root / "LICENSE").write_text(
    "MIT License\n\nCopyright (c) 2026 wraith\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy "
    "of this software and associated documentation files (the \"Software\"), to deal "
    "in the Software without restriction, including without limitation the rights "
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell "
    "copies of the Software, and to permit persons to whom the Software is "
    "furnished to do so, subject to the following conditions:\n\n"
    "The above copyright notice and this permission notice shall be included in all "
    "copies or substantial portions of the Software.\n\n"
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR "
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, "
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE "
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER "
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, "
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE "
    "SOFTWARE.\n",
    encoding="utf-8",
)

cfg = (
    '{\n'
    '  "ignore_paths_contains": [],\n'
    '  "ignore_files_lower": [],\n'
    '  "allowed_listen_ports": [53, 546, 5353, 5355],\n'
    '  "state_dir": ""\n'
    '}\n'
)
(root / "linux/config.example.json").write_text(cfg, encoding="utf-8")
(root / "windows/config.example.json").write_text(cfg, encoding="utf-8")

(root / "README.md").write_text(
    "# WraithGuard\n\n"
    "Linux ve Windows icin ayri ayri tasarlanmis sistem butunlugu ve guvenlik denetcisi.\n\n"
    "## Dizinler\n"
    "- linux/sysguard.py\n"
    "- windows/SysGuard.ps1\n\n"
    "## Kullanim\n"
    "Linux: python3 linux/sysguard.py (veya sudo python3 linux/sysguard.py)\n"
    "Windows: .\\windows\\SysGuard.ps1\n",
    encoding="utf-8",
)
print("OK")
