#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

DEFAULT_SKIP_ROOTS = {"/proc", "/sys", "/dev", "/run", "/snap", "/lost+found"}
DEFAULT_SKIP_PARTS = (
    "/.snapshots", "/proc", "/sys", "/dev", "/run",
    "/var/cache/pacman/pkg", "/usr/lib", "/usr/share", "/usr/include",
)
DEFAULT_IGNORE_DIRS = (
    "EdgeWebView", "Microsoft/Edge", "TxGameAssistant",
    "windows/system32", "windows/syswow64", "system32", "syswow64",
)
DEFAULT_IGNORE_FILES = {"dxwebsetup.exe", "microsoftedgewebview2setup.exe"}
DEFAULT_LEGIT_KEYGEN = {
    "ssh-keygen", "ssh-keygen.fish",
    "dnssec-keygen", "dnssec-keygen.fish", "dnssec-keygen.bash",
    "tsig-keygen", "tsig-keygen.fish",
}

SUSPICIOUS_NAMES = re.compile(
    r"\b(kmspico|auto[-_ ]?pico|hwids|crack|keygen|stealer|rat|xmrig|redline|lumma)\b",
    re.I,
)
SCRIPT_DROPPER = re.compile(
    r"(curl|wget).*(sh|bash|python)|base64\s+-d|mshta|powershell\s+-enc",
    re.I,
)


def run_cmd(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout.strip()
    except Exception:
        return ""


def load_config(path: Path):
    cfg = {
        "ignore_paths_contains": [],
        "ignore_files_lower": [],
        "allowed_listen_ports": [53, 546, 5353, 5355],
        "state_dir": str(Path.home() / ".local/state/sysguard"),
    }
    if path and path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        cfg.update({k: v for k, v in data.items() if v is not None})
    return cfg


def main():
    parser = argparse.ArgumentParser(description="SysGuard Linux Integrity & Security Auditor")
    parser.add_argument("--config", type=Path, help="JSON config path")
    parser.add_argument("--json-out", type=Path, help="Write report JSON to file")
    parser.add_argument("--no-fs", action="store_true", help="Skip full-filesystem walk")
    args = parser.parse_args()

    cfg = load_config(args.config)
    home = Path(os.environ.get("SUDO_USER") and f"/home/{os.environ['SUDO_USER']}" or Path.home())
    state_dir = Path(cfg["state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)

    score = 100
    findings = []
    suid_set = []
    sockets_ext = []

    def pen(pts, level, title, details):
        nonlocal score
        score = max(0, score - pts)
        findings.append({"level": level, "penalty": pts, "title": title, "details": details})

    # 1. /etc/hosts
    hosts_path = Path("/etc/hosts")
    if hosts_path.exists():
        txt = hosts_path.read_text(errors="ignore")
        bad = [l for l in txt.splitlines() if re.search(r"fitgirl|kms|crack|activat", l, re.I)]
        if bad:
            pen(15, "HIGH", "/etc/hosts icinde supheli satir", bad[:5])

    # 2. Wine prefixes
    wine_base = home / ".var/app/org.winehq.Wine"
    if wine_base.exists():
        for item in wine_base.rglob("hosts.rollback"):
            if item.is_file():
                pen(10, "MED", "Wine icinde hosts.rollback kalintisi", [str(item)])
                break
        for item in wine_base.rglob("*.exe"):
            s = str(item)
            name = item.name.lower()
            if (
                item.is_file()
                and "setup" in name
                and name not in DEFAULT_IGNORE_FILES
                and not any(d in s for d in DEFAULT_IGNORE_DIRS)
            ):
                pen(10, "MED", "Wine icinde supheli yukleyici", [s])
                break

    # 3. Temp/shm executables
    for d in (Path("/dev/shm"), Path("/tmp"), Path("/var/tmp")):
        if d.exists():
            hits = []
            for root, _, files in os.walk(d, followlinks=False):
                for fn in files:
                    fp = Path(root) / fn
                    try:
                        if fp.is_file() and not fp.is_symlink() and os.access(fp, os.X_OK):
                            hits.append(str(fp))
                    except OSError:
                        pass
            if hits:
                pen(12, "HIGH", f"{d} icinde calistirilabilir dosya", hits[:8])

    # 4. Persistence
    for d in (home / ".config/autostart", home / ".config/systemd/user", Path("/etc/systemd/system")):
        if d.exists():
            for p in d.rglob("*"):
                if p.is_file() and p.suffix in {".desktop", ".service", ".timer"}:
                    txt = p.read_text(errors="ignore")
                    if re.search(r"/tmp/|/dev/shm/|(curl|wget).*\|\s*(sh|bash)|base64\s+-d|wine.*setup", txt, re.I):
                        pen(20, "CRIT", "Supheli baslangic/servis girdisi", [str(p)])

    # 5. Filesystem scan
    scanned_files = 0
    if not args.no_fs:
        name_hits = []
        recent_drops = []
        now = time.time()
        self_resolved = Path(__file__).resolve()
        ignore_contains = tuple(cfg["ignore_paths_contains"])
        ignore_files_cfg = {x.lower() for x in cfg["ignore_files_lower"]}

        for root, dirs, files in os.walk("/", topdown=True, followlinks=False):
            root_path = Path(root)
            if root == "/":
                dirs[:] = [x for x in dirs if f"/{x}" not in DEFAULT_SKIP_ROOTS]
            else:
                dirs[:] = [x for x in dirs if not any(f"{root}/{x}".startswith(sp) for sp in DEFAULT_SKIP_PARTS)]

            for fn in files:
                fp = root_path / fn
                s_fp = str(fp)
                nl = fn.lower()
                scanned_files += 1

                if any(tok in s_fp for tok in ignore_contains) or nl in ignore_files_cfg:
                    continue

                is_legit_keygen = nl in DEFAULT_LEGIT_KEYGEN
                is_flatpak_runtime = s_fp.startswith("/var/lib/flatpak/runtime/")
                is_tool_noise = s_fp.startswith("/opt/metasploit/") or s_fp in {
                    "/usr/bin/wpa2-halfhandshake-crack",
                    "/usr/bin/xrdp-keygen",
                }
                if SUSPICIOUS_NAMES.search(nl) and not (is_legit_keygen or is_flatpak_runtime or is_tool_noise):
                    name_hits.append(s_fp)

                try:
                    st = fp.lstat()
                except OSError:
                    continue

                if not fp.is_symlink() and (st.st_mode & 0o4000):
                    if not s_fp.startswith(("/usr/bin/", "/usr/lib/", "/usr/libexec/")) and s_fp != "/opt/brave-bin/chrome-sandbox":
                        suid_set.append(s_fp)

                if (
                    fp.is_file()
                    and not fp.is_symlink()
                    and fp.resolve() != self_resolved
                    and (now - st.st_mtime) <= 86400 * 7
                    and fn.endswith((".sh", ".py", ".ps1", ".vbs", ".bat", ".exe"))
                    and st.st_size < 5_000_000
                    and s_fp.startswith(("/home", "/tmp", "/var/tmp", "/dev/shm"))
                ):
                    try:
                        head = fp.read_bytes()[:4096].decode("utf-8", errors="ignore")
                        if SCRIPT_DROPPER.search(head):
                            recent_drops.append(s_fp)
                    except OSError:
                        pass

        if name_hits:
            pen(20, "CRIT", "Supheli dosya adi eslesmesi", name_hits[:8])
        if suid_set:
            pen(15, "HIGH", "Standart disi SUID ikili", suid_set[:8])
        if recent_drops:
            pen(12, "MED", "Son 7 gunde dropper/kod iceren betik", recent_drops[:8])

    # 6. Sockets
    allowed_ports = {f":{p} " for p in cfg["allowed_listen_ports"]}
    if shutil.which("ss"):
        ss_out = run_cmd(["ss", "-tulpn"])
        for line in ss_out.splitlines()[1:]:
            if ("0.0.0.0:" in line or "[::]:" in line) and "127.0.0.53" not in line and "127.0.0.54" not in line:
                if not any(tok in line for tok in allowed_ports):
                    sockets_ext.append(line)
        if sockets_ext:
            pen(5, "INFO", "Disa acik dinleyen soket sayisi", [f"{len(sockets_ext)} satir"])

    # 7. Pacman integrity (root only)
    if os.geteuid() == 0 and shutil.which("pacman"):
        qk = run_cmd(["pacman", "-Qk"], timeout=60)
        altered = [l for l in qk.splitlines() if "0 missing files" not in l and "warning" in l.lower()]
        if altered:
            pen(10, "MED", "Pacman dosya uyarilari", [f"{len(altered)} paket"])

    grade = "A (Guvenli)" if score >= 90 else "B (Iyi)" if score >= 75 else "C (Dikkat)" if score >= 55 else "D (Riskli)"
    snapshot = {
        "ts": int(time.time()),
        "score": score,
        "grade": grade,
        "scanned_files": scanned_files,
        "suid": sorted(set(suid_set)),
        "sockets_hash": hashlib.sha256("\n".join(sorted(sockets_ext)).encode()).hexdigest()[:16],
        "findings": findings,
    }

    last_path = state_dir / "last_linux.json"
    diff_notes = []
    if last_path.exists():
        prev = json.loads(last_path.read_text(encoding="utf-8"))
        new_suid = sorted(set(snapshot["suid"]) - set(prev.get("suid", [])))
        if new_suid:
            diff_notes.append(f"Yeni SUID: {', '.join(new_suid)}")
        if prev.get("sockets_hash") != snapshot["sockets_hash"]:
            diff_notes.append("Dinleyen soket seti degisti")
        if prev.get("score") != snapshot["score"]:
            diff_notes.append(f"Puan degisimi: {prev.get('score')} -> {snapshot['score']}")

    last_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    if args.json_out:
        args.json_out.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    print("=== SYSGUARD LINUX RAPORU ===")
    print(f"Taranan dosya (yaklasik): {scanned_files}")
    print(f"Guvenlik Puani: {score}/100  [{grade}]\n")
    if diff_notes:
        print("Diff:", " | ".join(diff_notes))
    if not findings:
        print("Kritik veya supheli bulgu yok.")
    else:
        for f in findings:
            print(f"[{f['level']}] (-{f['penalty']}) {f['title']}")
            for d in f["details"]:
                print(f"    {d}")


if __name__ == "__main__":
    main()
