import os
import re
import sys
import csv
import json
import html
import time
import uuid
import shutil
import ctypes
import hashlib
import zipfile
import datetime
import subprocess
import threading
import webbrowser
import winreg
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import psutil
import requests
import customtkinter as ctk

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# ==================== KONFIGURASI & KONSTANTA ====================
APP_DIR = (
    os.path.dirname(sys.executable)
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)
DATA_DIR = os.path.join(APP_DIR, "winguard_data")
QUARANTINE_DIR = os.path.join(DATA_DIR, "quarantine")
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
WHITELIST_FILE = os.path.join(DATA_DIR, "whitelist.json")
QUARANTINE_INDEX_FILE = os.path.join(QUARANTINE_DIR, "index.json")
PUBLISHER_CACHE_FILE = os.path.join(DATA_DIR, "publishers_cache.json")
VT_CACHE_FILE = os.path.join(DATA_DIR, "vt_cache.json")

for _d in (DATA_DIR, QUARANTINE_DIR, BACKUP_DIR):
    os.makedirs(_d, exist_ok=True)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DEFAULT_TRUSTED_PUBLISHERS = [
    "Microsoft Corporation",
    "Microsoft Windows",
    "Microsoft Windows Publisher",
    "NVIDIA Corporation",
    "Intel Corporation",
    "Advanced Micro Devices, Inc.",
    "Realtek Semiconductor Corp.",
    "Mozilla Corporation",
    "Google LLC",
    "Proton AG",
    "Cloudflare, Inc.",
    "Valve Corp.",
    "Epic Games Inc.",
    "Riot Games, Inc.",
    "Electronic Arts, Inc.",
    "Discord Inc.",
    "Wargaming Group Limited",
    "Gaijin Network Ltd",
    "Tonec Inc.",
    "Oracle Corporation",
    "GitHub, Inc.",
    "Adobe Inc.",
    "WhatsApp LLC",
    "Brave Software, Inc.",
    "CyberLink Corp.",
]

BUILTIN_WINDOWS_USERS = {
    "administrator",
    "defaultaccount",
    "guest",
    "wdagutilityaccount",
    "wsiaccount",
}

SENSITIVE_HIJACK_DOMAINS = (
    "microsoft.com", "windowsupdate.com", "defender", "virustotal.com",
    "kaspersky", "bitdefender", "malwarebytes", "avast", "eset", "norton",
    "google.com", "gmail.com", "paypal.com", "klikbca.com", "bankmandiri.co.id",
    "bri.co.id", "bni.co.id", "github.com",
)

SUSPICIOUS_PORTS = {4444, 1337, 5555, 6666, 7777, 8888, 9001, 3389, 5900, 23}
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
SUSPICIOUS_ARG_PATTERNS = re.compile(
    r"(?:(?<!\S)(?:-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass)(?!\S)|"
    r"\b(?:downloadstring|invoke-expression|iex|frombase64string)\b)",
    re.IGNORECASE,
)


# ==================== UTILITAS UMUM ====================
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ps_escape(text: str) -> str:
    return (text or "").replace("'", "''")


def resolve_binary_path(raw_cmd: str) -> str:
    """Memperbaiki parsing path berspasi (C:\\Program Files\\...) & prefix Windows Service."""
    if not raw_cmd:
        return ""
    clean = os.path.expandvars(raw_cmd.strip())

    low = clean.lower()
    if low.startswith("\\systemroot\\"):
        clean = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), clean[12:])
    elif clean.startswith("\\??\\"):
        clean = clean[4:]

    # 1. Path diapit tanda kutip: "C:\Program Files\App\app.exe" -arg
    m_quote = re.match(r'^"([^"]+)"', clean)
    if m_quote:
        return os.path.normpath(m_quote.group(1))

    # 2. Path tanpa kutip yang boleh mengandung spasi sampai ekstensi executable pertama
    m_ext = re.match(
        r'^(.+?\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|scr|msc))(?:\s|"|$)',
        clean,
        re.IGNORECASE,
    )
    if m_ext:
        candidate = m_ext.group(1).strip()
        if not os.path.isfile(candidate) and os.path.sep not in candidate:
            found = shutil.which(candidate)
            if found:
                return os.path.normpath(found)
        return os.path.normpath(candidate)

    # 3. Fallback
    first = clean.split()[0] if clean.split() else ""
    if first and not os.path.isfile(first) and os.path.sep not in first:
        return shutil.which(first) or first
    return first


def compute_sha256(filepath: str) -> str:
    if not filepath or not os.path.isfile(filepath):
        return "-"
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except PermissionError:
        return "AccessDenied"
    except Exception:
        return "Error"


def resolve_shortcut(lnk_path: str) -> str:
    try:
        import win32com.client
        shell = win32com.client.Dispatch("WScript.Shell")
        sc = shell.CreateShortCut(lnk_path)
        return sc.Targetpath or lnk_path
    except Exception:
        return lnk_path


def run_ps_json(ps_cmd: str, timeout: int = 35):
    try:
        full_cmd = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + ps_cmd
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", full_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
        return [data] if isinstance(data, dict) else data
    except Exception:
        return []


def run_ps_cmd(ps_cmd: str, timeout: int = 25) -> tuple[bool, str]:
    try:
        full_cmd = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + ps_cmd
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", full_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
        ok = proc.returncode == 0
        out = (proc.stdout or "") + (proc.stderr or "")
        return ok, out.strip()
    except Exception as ex:
        return False, str(ex)


def batch_check_signatures(paths: list[str]) -> dict[str, tuple[str, str]]:
    unique_paths = list({p for p in paths if p and os.path.isfile(p)})
    if not unique_paths:
        return {}
    ps_script = r"""
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $InputPaths = @($input)
    $Out = foreach ($p in $InputPaths) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $cn = if ($sig.SignerCertificate) { ($sig.SignerCertificate.Subject -split ',')[0] -replace '^CN=', '' } else { '-' }
            [PSCustomObject]@{ Path = $p; Status = $sig.Status.ToString(); Signer = $cn.Trim('"') }
        } catch {
            [PSCustomObject]@{ Path = $p; Status = 'Error'; Signer = '-' }
        }
    }
    $Out | ConvertTo-Json -Compress
    """
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            input="\n".join(unique_paths),
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=60,
        )
        raw = proc.stdout.strip()
        if not raw:
            return {}
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return {item["Path"]: (item["Status"], item["Signer"]) for item in parsed}
    except Exception:
        return {}


def extract_file_strings(filepath: str, max_mb: int = 25) -> dict[str, list[str]]:
    result = {"urls": [], "ips": [], "paths_cmds": []}
    if not filepath or not os.path.isfile(filepath):
        return result
    if os.path.getsize(filepath) > max_mb * 1024 * 1024:
        return {
            "urls": [f"File terlalu besar (>{max_mb} MB) untuk ekstraksi cepat."],
            "ips": [],
            "paths_cmds": [],
        }

    with open(filepath, "rb") as f:
        data = f.read()

    combined = data.decode("ascii", errors="ignore") + "\n" + data.decode("utf-16le", errors="ignore")
    tokens = set(re.findall(r"[\x20-\x7E]{6,}", combined))

    url_re = re.compile(
        r"(https?://\S+|ftp://\S+|www\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|[a-zA-Z0-9-]+\.(?:com|net|org|io|xyz|top|site|cn|ru|info|biz))",
        re.IGNORECASE,
    )
    ip_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
    path_re = re.compile(
        r"(C:\\|\.pdb\b|cmd\.exe|powershell|schtasks|AppData|System32|SOFTWARE\\|NamedPipe)",
        re.IGNORECASE,
    )

    for t in tokens:
        if url_re.search(t):
            result["urls"].append(t[:180])
        if ip_re.search(t):
            result["ips"].append(t[:100])
        if path_re.search(t):
            result["paths_cmds"].append(t[:180])

    for k in result:
        result[k] = sorted(set(result[k]))[:120]
    return result


# ==================== MANAJER WHITELIST & PUBLISHER ====================
class WhitelistManager:
    def __init__(self):
        self.custom_publishers: list[str] = []
        self.trusted_hashes: dict[str, str] = {}  # sha256 -> note
        self.online_publishers: list[str] = []
        self.last_sync_info: str = "Belum disinkronkan"
        self.load()

    def load(self):
        if os.path.isfile(WHITELIST_FILE):
            try:
                with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                self.custom_publishers = d.get("publishers", [])
                self.trusted_hashes = d.get("hashes", {})
            except Exception:
                pass
        if os.path.isfile(PUBLISHER_CACHE_FILE):
            try:
                with open(PUBLISHER_CACHE_FILE, "r", encoding="utf-8") as f:
                    c = json.load(f)
                self.online_publishers = c.get("publishers", [])
                self.last_sync_info = c.get("last_sync", "Cache lokal tersedia")
            except Exception:
                pass

    def save(self):
        with open(WHITELIST_FILE, "w", encoding="utf-8") as f:
            json.dump(
                {"publishers": sorted(set(self.custom_publishers)), "hashes": self.trusted_hashes},
                f,
                indent=2,
            )

    def sync_official_publishers(self) -> tuple[bool, str]:
        """Memeriksa & menyinkronkan status Trust List Root CA Microsoft (online) + fallback lokal."""
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            resp = requests.head(
                "https://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab",
                timeout=4,
            )
            if resp.status_code < 400:
                local_pubs = run_ps_json(
                    "Get-ChildItem Cert:\\LocalMachine\\TrustedPublisher -ErrorAction SilentlyContinue | "
                    "ForEach-Object { ($_.Subject -split ',')[0] -replace '^CN=','' } | Select-Object -Unique | ConvertTo-Json -Compress",
                    timeout=10,
                )
                merged = sorted(set(DEFAULT_TRUSTED_PUBLISHERS + [str(p).strip('"') for p in local_pubs if p]))
                self.online_publishers = merged
                self.last_sync_info = f"Online CTL Microsoft terverifikasi ({now_str})"
                with open(PUBLISHER_CACHE_FILE, "w", encoding="utf-8") as f:
                    json.dump({"publishers": merged, "last_sync": self.last_sync_info}, f, indent=2)
                return True, f"Data publisher resmi terbaru berhasil disinkronkan ({len(merged)} vendor)."
        except Exception:
            pass

        self.last_sync_info = f"Mode Offline — memakai database lokal ({now_str})"
        return False, "Mode Offline: Menggunakan database publisher lokal & Windows Root CA."

    def all_trusted_publishers(self) -> list[str]:
        return sorted(set(DEFAULT_TRUSTED_PUBLISHERS + self.online_publishers + self.custom_publishers))

    def is_trusted_publisher(self, sig_status: str, signer: str) -> bool:
        if sig_status != "Valid" or not signer or signer == "-":
            return False
        low_signer = signer.lower().strip()
        for pub in self.all_trusted_publishers():
            if pub.lower() in low_signer or low_signer in pub.lower():
                return True
        return False

    def is_whitelisted_hash(self, sha256: str) -> bool:
        return bool(sha256 and len(sha256) == 64 and sha256.lower() in {k.lower() for k in self.trusted_hashes})

    def add_publisher(self, signer: str):
        if signer and signer != "-" and signer not in self.custom_publishers:
            self.custom_publishers.append(signer)
            self.save()

    def remove_publisher(self, signer: str):
        if signer in self.custom_publishers:
            self.custom_publishers.remove(signer)
            self.save()

    def add_hash(self, sha256: str, note: str = ""):
        if sha256 and len(sha256) == 64:
            self.trusted_hashes[sha256.lower()] = note or "Ditambahkan manual"
            self.save()

    def remove_hash(self, sha256: str):
        self.trusted_hashes.pop(sha256.lower(), None)
        self.save()


# ==================== MANAJER KARANTINA & HAPUS PERMANEN ====================
class QuarantineManager:
    def __init__(self):
        self.items: list[dict] = []
        self.load()

    def load(self):
        if os.path.isfile(QUARANTINE_INDEX_FILE):
            try:
                with open(QUARANTINE_INDEX_FILE, "r", encoding="utf-8") as f:
                    self.items = json.load(f)
            except Exception:
                self.items = []

    def save(self):
        with open(QUARANTINE_INDEX_FILE, "w", encoding="utf-8") as f:
            json.dump(self.items, f, indent=2)

    def quarantine_path(self, target_path: str, reason: str = "Karantina keamanan") -> tuple[bool, str]:
        if not target_path or not os.path.exists(target_path):
            return False, f"File/folder tidak ditemukan: {target_path}"

        norm_target = os.path.abspath(target_path)
        low = norm_target.lower()
        protected = (
            r"c:\windows",
            r"c:\windows\system32",
            r"c:\program files",
            r"c:\program files (x86)",
            r"c:\users",
        )
        if low.rstrip("\\") in protected:
            return False, "Proteksi sistem: Folder inti Windows tidak boleh dikarantina."

        qid = uuid.uuid4().hex[:12]
        vault_file = os.path.join(QUARANTINE_DIR, f"{qid}.quarantine.zip")
        is_dir = os.path.isdir(norm_target)
        sha = compute_sha256(norm_target) if not is_dir else "FOLDER"

        try:
            with zipfile.ZipFile(vault_file, "w", zipfile.ZIP_DEFLATED) as zf:
                if is_dir:
                    for root, _, files in os.walk(norm_target):
                        for fn in files:
                            full = os.path.join(root, fn)
                            rel = os.path.relpath(full, norm_target)
                            zf.write(full, arcname=rel)
                else:
                    zf.write(norm_target, arcname=os.path.basename(norm_target))

            if is_dir:
                shutil.rmtree(norm_target)
            else:
                os.chmod(norm_target, 0o777)
                os.remove(norm_target)

            entry = {
                "id": qid,
                "original_path": norm_target,
                "is_dir": is_dir,
                "vault_file": vault_file,
                "sha256": sha,
                "reason": reason,
                "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            self.items.append(entry)
            self.save()
            return True, f"Berhasil dikarantina ke brankas ({qid})."
        except Exception as ex:
            if os.path.exists(vault_file):
                try:
                    os.remove(vault_file)
                except Exception:
                    pass
            return False, f"Gagal karantina (mungkin file sedang dipakai proses aktif): {ex}"

    def restore_item(self, qid: str) -> tuple[bool, str]:
        item = next((x for x in self.items if x["id"] == qid), None)
        if not item:
            return False, "Data karantina tidak ditemukan."
        vault_file = item["vault_file"]
        orig = item["original_path"]
        if not os.path.isfile(vault_file):
            return False, "Arsip karantina sudah tidak ada di disk."

        try:
            if item.get("is_dir"):
                os.makedirs(orig, exist_ok=True)
                with zipfile.ZipFile(vault_file, "r") as zf:
                    zf.extractall(orig)
            else:
                os.makedirs(os.path.dirname(orig), exist_ok=True)
                with zipfile.ZipFile(vault_file, "r") as zf:
                    names = zf.namelist()
                    if names:
                        with zf.open(names[0]) as src, open(orig, "wb") as dst:
                            shutil.copyfileobj(src, dst)
            os.remove(vault_file)
            self.items = [x for x in self.items if x["id"] != qid]
            self.save()
            return True, f"File berhasil dikembalikan ke lokasi asli:\n{orig}"
        except Exception as ex:
            return False, f"Gagal mengembalikan file: {ex}"

    @staticmethod
    def secure_delete_path(target_path: str, purge_recycle_bin: bool = True) -> tuple[bool, str]:
        """Menghapus file/folder secara permanen (bypass & opsional membersihkan Recycle Bin)."""
        msgs = []
        if target_path and os.path.exists(target_path):
            try:
                if os.path.isdir(target_path):
                    shutil.rmtree(target_path)
                    msgs.append(f"Folder dihapus permanen: {target_path}")
                else:
                    try:
                        sz = os.path.getsize(target_path)
                        if 0 < sz <= 30 * 1024 * 1024:
                            with open(target_path, "r+b") as f:
                                f.write(b"\x00" * sz)
                                f.flush()
                    except Exception:
                        pass
                    os.chmod(target_path, 0o777)
                    os.remove(target_path)
                    msgs.append(f"File ditimpa & dihapus permanen: {target_path}")
            except Exception as ex:
                return False, f"Gagal menghapus file dari disk: {ex}"

        if purge_recycle_bin:
            ok_rb, err_rb = run_ps_cmd("Clear-RecycleBin -Force -ErrorAction SilentlyContinue")
            if ok_rb:
                msgs.append("Recycle Bin turut dibersihkan secara permanen.")
            else:
                msgs.append(f"Catatan Recycle Bin: {err_rb or 'sudah kosong'}")

        return True, "\n".join(msgs) if msgs else "Pembersihan selesai."

    def delete_permanently(self, qid: str, purge_recycle_bin: bool = True) -> tuple[bool, str]:
        item = next((x for x in self.items if x["id"] == qid), None)
        if not item:
            return False, "Item karantina tidak ditemukan."
        ok, msg = self.secure_delete_path(item["vault_file"], purge_recycle_bin=purge_recycle_bin)
        if ok:
            self.items = [x for x in self.items if x["id"] != qid]
            self.save()
        return ok, msg


# ==================== EVALUATOR RISIKO ====================
def evaluate_persistence_risk(entry: dict, wl: WhitelistManager) -> tuple[str, str]:
    bp = (entry.get("bin_path") or "").lower()
    raw = entry.get("raw_cmd") or ""
    sig = entry.get("sig_status", "Unknown")
    signer = entry.get("signer", "-")
    sha = entry.get("sha256", "-")
    cat = entry.get("category", "")
    exe_name = os.path.basename(bp)

    if wl.is_whitelisted_hash(sha):
        return ("AMAN", "File terverifikasi dalam daftar Whitelist Hash lokal Anda.")

    if cat in ("WMI Persistence", "IFEO Debugger"):
        return ("MENCURIGAKAN", f"Teknik persistence tingkat lanjut ({cat}) yang sangat jarang digunakan aplikasi normal.")

    if SUSPICIOUS_ARG_PATTERNS.search(raw):
        return ("MENCURIGAKAN", "Perintah mengandung argumen tersembunyi/encoded berbahaya.")

    if exe_name in LOLBINS:
        return ("MENCURIGAKAN", f"Menjalankan interpreter sistem ({exe_name}) saat startup. Periksa argumennya.")

    if sig == "FileNotFound":
        return ("PERLU CEK", "File target tidak ditemukan di disk (bisa sisa uninstall atau path tidak standar).")

    if wl.is_trusted_publisher(sig, signer):
        return ("AMAN", f"Publisher Resmi Terverifikasi ({signer}).")

    if sig == "Valid":
        return ("AMAN", f"Tanda tangan digital Valid ({signer}).")

    risky_dirs = ("\\temp\\", "\\users\\public\\", "\\appdata\\local\\temp", "\\recycle")
    if any(r in bp for r in risky_dirs):
        return ("MENCURIGAKAN", "File tidak bertanda tangan digital dan berjalan dari folder sementara/publik.")

    return ("PERLU CEK", "File tidak bertanda tangan digital (NotSigned). Periksa string atau scan VirusTotal.")


def evaluate_firewall_rule_risk(rule: dict, wl: WhitelistManager) -> tuple[str, str]:
    direction = rule.get("Direction", "")
    action = rule.get("Action", "")
    profile = rule.get("Profile", "")
    prog = rule.get("ProgramPath", "")
    low_prog = prog.lower()
    sig = rule.get("SigStatus", "-")
    signer = rule.get("Signer", "-")
    exe = os.path.basename(low_prog)

    if direction == "Outbound" and action == "Block":
        if "microsoft" in signer.lower() or "defender" in low_prog or "windows" in low_prog:
            return ("MENCURIGAKAN", "Aturan Outbound BLOCK memblokir komponen Microsoft/Windows (potensi sabotase update/AV).")
        return ("PERLU CEK", "Aturan Outbound BLOCK aktif terhadap aplikasi ini.")

    if not prog or prog.lower() == "any":
        if direction == "Inbound" and action == "Allow" and "Public" in profile:
            return ("PERLU CEK", "Aturan Inbound Allow berlaku untuk semua aplikasi (Any) di profil Public.")
        return ("AMAN", "Aturan jaringan bawaan/umum.")

    if exe in LOLBINS and action == "Allow":
        return ("MENCURIGAKAN", f"Firewall mengizinkan interpreter sistem ({exe}) berkomunikasi langsung.")

    if any(r in low_prog for r in ("\\temp\\", "\\users\\public\\", "\\appdata\\local\\temp")):
        return ("MENCURIGAKAN", "Aturan Firewall menunjuk ke file di folder Temp/Public.")

    if wl.is_trusted_publisher(sig, signer):
        return ("AMAN", f"Publisher Resmi Terverifikasi ({signer}).")

    if sig == "Valid":
        return ("AMAN", f"Aplikasi bertanda tangan digital Valid ({signer}).")

    if sig == "FileNotFound":
        return ("PERLU CEK", "File aplikasi aturan Firewall sudah tidak ada di disk (sisa uninstall).")

    if direction == "Inbound" and action == "Allow" and "Public" in profile:
        return ("PERLU CEK", "Aplikasi tidak bertanda tangan (NotSigned) diizinkan menerima koneksi Inbound pada profil Public.")

    return ("PERLU CEK", "Aplikasi tidak memiliki tanda tangan digital resmi (NotSigned).")


def evaluate_user_risk(user: dict, admin_names: set[str], current_user: str) -> tuple[str, str]:
    name = user.get("Name", "")
    low = name.lower()
    enabled = bool(user.get("Enabled"))
    is_adm = low in admin_names

    if low == current_user.lower():
        return ("RESMI", "Akun utama Anda yang sedang aktif digunakan saat ini.")
    if low in BUILTIN_WINDOWS_USERS:
        if enabled and low in ("administrator", "guest"):
            return ("ANOMALI", f"Akun bawaan Windows ({name}) dalam kondisi AKTIF! Sebaiknya dinonaktifkan.")
        return ("RESMI", "Akun internal resmi bawaan sistem operasi Windows.")
    if is_adm and enabled:
        return ("MENCURIGAKAN", "Akun lokal non-bawaan AKTIF dengan hak penuh Administrators! Verifikasi apakah Anda membuatnya.")
    if enabled:
        return ("ANOMALI", "Akun lokal tambahan aktif di komputer ini. Pastikan Anda mengenali penggunanya.")
    return ("PERLU CEK", "Akun lokal tambahan dalam status nonaktif.")


def evaluate_hosts_entry(ip: str, domain: str, comment: str) -> tuple[str, str]:
    dom_low = domain.lower()
    if ip in ("127.0.0.1", "::1") and dom_low in ("localhost", "localhost.localdomain"):
        return ("AMAN", "Entri standar localhost Windows.")
    if any(s in dom_low for s in SENSITIVE_HIJACK_DOMAINS):
        return ("MENCURIGAKAN", f"Mengarahkan domain penting/keamanan ({domain}) ke {ip}! Indikasi pembajakan DNS/malware.")
    if ip in ("0.0.0.0", "127.0.0.1", "::1"):
        return ("PERLU CEK", f"Pemblokiran domain lokal (sinkhole) menuju {ip}.")
    if "fitgirl" in dom_low or "fake" in comment.lower():
        return ("PERLU CEK", f"Pengalihan domain ke IP publik ({ip}) — kemungkinan dari installer game/anti-fake site.")
    return ("MENCURIGAKAN", f"Pengalihan domain ({domain}) ke alamat IP publik eksternal ({ip})!")


# ==================== APLIKASI UTAMA GUI ====================
class WinGuardAuditorV3(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("WinGuard Auditor v3 — Enterprise & Personal Security Auditor")
        self.geometry("1420x820")
        self.minsize(1160, 680)

        self.wl = WhitelistManager()
        self.qm = QuarantineManager()
        self.vt_cache: dict[str, str] = self._load_vt_cache()

        self.persistence_entries: list[dict] = []
        self.network_entries: list[dict] = []
        self.firewall_profiles: list[dict] = []
        self.firewall_rules: list[dict] = []
        self.fw_node_map: dict[str, dict] = {}
        self.users_data: list[dict] = []
        self.hosts_data: list[dict] = []
        self.defender_exclusions: list[dict] = []
        self.event_logs: list[dict] = []
        self.publisher_sync_status: str = "Menunggu pemindaian..."

        self._setup_styles()
        self._build_layout()
        self.show_page("dashboard")
        self.after(250, self.start_full_audit)

    def _load_vt_cache(self) -> dict[str, str]:
        if os.path.isfile(VT_CACHE_FILE):
            try:
                with open(VT_CACHE_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_vt_cache(self):
        try:
            with open(VT_CACHE_FILE, "w", encoding="utf-8") as f:
                json.dump(self.vt_cache, f, indent=2)
        except Exception:
            pass

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#1a1d24",
            foreground="#e2e8f0",
            fieldbackground="#1a1d24",
            rowheight=27,
            borderwidth=0,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background="#262b36",
            foreground="#f8fafc",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padding=(6, 6),
        )
        style.map("Treeview", background=[("selected", "#2563eb")], foreground=[("selected", "#ffffff")])

    # ==================== LAYOUT & SIDEBAR ====================
    def _build_layout(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.sidebar = ctk.CTkFrame(self, width=238, corner_radius=0, fg_color="#14171f")
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        ctk.CTkLabel(
            self.sidebar, text="🛡️ WinGuard v3", font=("Segoe UI", 21, "bold"), text_color="#60a5fa"
        ).pack(pady=(20, 4), padx=16, anchor="w")

        admin_ok = is_admin()
        ctk.CTkLabel(
            self.sidebar,
            text="✓ Mode Administrator" if admin_ok else "⚠ Mode Non-Admin (Terbatas)",
            font=("Segoe UI", 11, "bold"),
            fg_color="#166534" if admin_ok else "#9a3412",
            corner_radius=6,
            padx=8,
            pady=3,
        ).pack(pady=(2, 16), padx=16, anchor="w")

        self.nav_buttons = {}
        nav_items = [
            ("dashboard", "📊  Ringkasan & Progres"),
            ("persistence", "🚀  Startup & Persistence"),
            ("network", "🌐  Koneksi Jaringan"),
            ("firewall", "🧱  Firewall & Publisher"),
            ("system", "🔍  Akun, Hosts & Defender"),
            ("vault", "🔒  Karantina & Whitelist"),
        ]
        for key, label in nav_items:
            btn = ctk.CTkButton(
                self.sidebar,
                text=label,
                anchor="w",
                height=38,
                corner_radius=8,
                font=("Segoe UI", 12, "bold"),
                fg_color="transparent",
                hover_color="#1f2937",
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[key] = btn

        ctk.CTkFrame(self.sidebar, height=1, fg_color="#2d3748").pack(fill="x", padx=16, pady=12)

        self.btn_full_scan = ctk.CTkButton(
            self.sidebar,
            text="⟳  Mulai Audit Penuh",
            height=38,
            font=("Segoe UI", 12, "bold"),
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            command=self.start_full_audit,
        )
        self.btn_full_scan.pack(fill="x", padx=14, pady=(0, 6))

        ctk.CTkButton(
            self.sidebar,
            text="📄  Export Laporan HTML",
            height=34,
            fg_color="#334155",
            hover_color="#475569",
            command=self.export_html_report,
        ).pack(fill="x", padx=14, pady=3)

        # VirusTotal API Key Box
        vt_box = ctk.CTkFrame(self.sidebar, fg_color="#1e222d", corner_radius=8)
        vt_box.pack(side="bottom", fill="x", padx=12, pady=12)
        ctk.CTkLabel(vt_box, text="VirusTotal API Key (Opsional)", font=("Segoe UI", 11, "bold")).pack(
            anchor="w", padx=10, pady=(8, 2)
        )
        self.entry_vt_key = ctk.CTkEntry(vt_box, placeholder_text="Tempel API Key...", show="*", height=28)
        self.entry_vt_key.pack(fill="x", padx=10, pady=(0, 6))
        ctk.CTkLabel(
            vt_box,
            text="Tanpa API key tetap bisa cek\nlangsung lewat Web VirusTotal.",
            font=("Segoe UI", 10),
            text_color="#94a3b8",
            justify="left",
        ).pack(anchor="w", padx=10, pady=(0, 8))

        # Main Area
        self.main_area = ctk.CTkFrame(self, corner_radius=0, fg_color="#0f1117")
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_rowconfigure(0, weight=1)
        self.main_area.grid_columnconfigure(0, weight=1)

        self.pages = {}
        self._build_dashboard_page()
        self._build_persistence_page()
        self._build_network_page()
        self._build_firewall_page()
        self._build_system_page()
        self._build_vault_page()

        # Bottom Status Bar
        bottom = ctk.CTkFrame(self.main_area, height=34, corner_radius=0, fg_color="#14171f")
        bottom.grid(row=1, column=0, sticky="ew")
        self.status_var = tk.StringVar(value="Siap memulai audit keamanan...")
        ctk.CTkLabel(bottom, textvariable=self.status_var, font=("Segoe UI", 11), text_color="#cbd5e1").pack(
            side="left", padx=14, pady=5
        )

    def show_page(self, key: str):
        for k, frame in self.pages.items():
            if k == key:
                frame.grid(row=0, column=0, sticky="nsew")
                self.nav_buttons[k].configure(fg_color="#1e3a8a", text_color="#ffffff")
            else:
                frame.grid_forget()
                self.nav_buttons[k].configure(fg_color="transparent", text_color="#cbd5e1")

    def _set_scan_progress(self, pct: int, message: str):
        """Memperbarui UI progres persentase (0-100%) di Dashboard dan status bar secara aman."""
        def _upd():
            clamped = max(0, min(100, pct))
            self.dash_prog_bar.set(clamped / 100.0)
            state_tag = "SELESAI" if clamped >= 100 else "MEMINDAI"
            self.lbl_prog_pct.configure(text=f"{clamped}% ({state_tag})")
            self.lbl_prog_step.configure(text=message)
            self.status_var.set(f"[{clamped}%] {message}")
        self.after(0, _upd)

    # ==================== PAGE 1: DASHBOARD ====================
    def _build_dashboard_page(self):
        frame = ctk.CTkScrollableFrame(self.main_area, fg_color="transparent")
        self.pages["dashboard"] = frame

        ctk.CTkLabel(frame, text="Ringkasan Status & Progres Audit", font=("Segoe UI", 22, "bold")).pack(
            anchor="w", padx=20, pady=(16, 4)
        )

        # Panel Progres Sederhana (0% - 100%)
        prog_card = ctk.CTkFrame(frame, corner_radius=10, fg_color="#161b26", border_width=1, border_color="#2d3748")
        prog_card.pack(fill="x", padx=20, pady=(6, 14))

        prog_top = ctk.CTkFrame(prog_card, fg_color="transparent")
        prog_top.pack(fill="x", padx=16, pady=(12, 4))
        self.lbl_prog_step = ctk.CTkLabel(
            prog_top, text="Menyiapkan pemindaian sistem...", font=("Segoe UI", 13, "bold"), text_color="#93c5fd"
        )
        self.lbl_prog_step.pack(side="left")
        self.lbl_prog_pct = ctk.CTkLabel(
            prog_top, text="0%", font=("Segoe UI", 14, "bold"), text_color="#60a5fa"
        )
        self.lbl_prog_pct.pack(side="right")

        self.dash_prog_bar = ctk.CTkProgressBar(prog_card, height=14, corner_radius=7)
        self.dash_prog_bar.pack(fill="x", padx=16, pady=(4, 6))
        self.dash_prog_bar.set(0)

        self.lbl_pub_sync = ctk.CTkLabel(
            prog_card,
            text="Status Data Publisher: Menunggu sinkronisasi...",
            font=("Segoe UI", 11),
            text_color="#94a3b8",
        )
        self.lbl_pub_sync.pack(anchor="w", padx=16, pady=(0, 12))

        # Banner Status Utama
        self.banner_frame = ctk.CTkFrame(frame, corner_radius=10, fg_color="#1e293b")
        self.banner_frame.pack(fill="x", padx=20, pady=(0, 14))
        self.lbl_banner_title = ctk.CTkLabel(
            self.banner_frame, text="Sedang Memindai Sistem...", font=("Segoe UI", 17, "bold")
        )
        self.lbl_banner_title.pack(anchor="w", padx=18, pady=(12, 2))
        self.lbl_banner_desc = ctk.CTkLabel(
            self.banner_frame,
            text="Mohon tunggu hingga progres mencapai 100%.",
            font=("Segoe UI", 12),
            text_color="#e2e8f0",
            justify="left",
        )
        self.lbl_banner_desc.pack(anchor="w", padx=18, pady=(0, 12))

        # 5 Kartu Statistik
        cards = ctk.CTkFrame(frame, fg_color="transparent")
        cards.pack(fill="x", padx=16, pady=(0, 14))
        for i in range(5):
            cards.grid_columnconfigure(i, weight=1)

        self.card_vals = {}
        defs = [
            ("suspicious", "Mencurigakan", "0", "#ef4444", "Semua modul"),
            ("review", "Perlu Dicek", "0", "#f59e0b", "NotSigned / Anomali"),
            ("safe", "Resmi / Aman", "0", "#22c55e", "Publisher valid"),
            ("fw_rules", "Aturan Firewall", "0", "#38bdf8", "Inbound & Outbound"),
            ("quarantine", "File Dikarantina", "0", "#a855f7", "Di Brankas Aman"),
        ]
        for idx, (k, title, val, col, sub) in enumerate(defs):
            c = ctk.CTkFrame(cards, corner_radius=10, fg_color="#1a1d24", border_width=1, border_color="#2d3748")
            c.grid(row=0, column=idx, sticky="nsew", padx=5)
            ctk.CTkLabel(c, text=title, font=("Segoe UI", 11, "bold"), text_color="#cbd5e1").pack(
                anchor="w", padx=12, pady=(10, 2)
            )
            lv = ctk.CTkLabel(c, text=val, font=("Segoe UI", 26, "bold"), text_color=col)
            lv.pack(anchor="w", padx=12, pady=2)
            ctk.CTkLabel(c, text=sub, font=("Segoe UI", 10), text_color="#94a3b8").pack(
                anchor="w", padx=12, pady=(0, 10)
            )
            self.card_vals[k] = lv

        # Ringkasan Temuan Prioritas
        alert_card = ctk.CTkFrame(frame, corner_radius=10, fg_color="#1a1d24")
        alert_card.pack(fill="x", padx=20, pady=(0, 16))
        ctk.CTkLabel(
            alert_card, text="📌 Temuan Penting & Anomali Terdeteksi", font=("Segoe UI", 15, "bold")
        ).pack(anchor="w", padx=16, pady=(12, 6))
        self.txt_highlights = ctk.CTkTextbox(alert_card, height=230, font=("Consolas", 11), fg_color="#111318")
        self.txt_highlights.pack(fill="x", padx=16, pady=(0, 14))
        self.txt_highlights.configure(state="disabled")

    # ==================== PAGE 2: STARTUP & PERSISTENCE ====================
    def _build_persistence_page(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.pages["persistence"] = frame
        frame.grid_rowconfigure(1, weight=3)
        frame.grid_rowconfigure(2, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        bar = ctk.CTkFrame(frame, corner_radius=8, fg_color="#1a1d24")
        bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))

        self.pers_search = ctk.CTkEntry(bar, placeholder_text="Cari aplikasi, publisher, atau path...", width=230)
        self.pers_search.pack(side="left", padx=(10, 6), pady=10)
        self.pers_search.bind("<KeyRelease>", lambda e: self.refresh_persistence_table())

        self.pers_cat = ctk.CTkComboBox(
            bar,
            values=[
                "Semua Kategori", "Registry Run", "Winlogon", "IFEO Debugger",
                "Startup Folder", "Scheduled Task", "Windows Service", "WMI Persistence",
            ],
            width=150,
            command=lambda _: self.refresh_persistence_table(),
        )
        self.pers_cat.set("Semua Kategori")
        self.pers_cat.pack(side="left", padx=5, pady=10)

        self.pers_risk = ctk.CTkComboBox(
            bar,
            values=["Semua Risiko", "MENCURIGAKAN", "PERLU CEK", "AMAN"],
            width=135,
            command=lambda _: self.refresh_persistence_table(),
        )
        self.pers_risk.set("Semua Risiko")
        self.pers_risk.pack(side="left", padx=5, pady=10)

        ctk.CTkButton(
            bar, text="⚡ Batch Scan VT (Mencurigakan)", width=205, fg_color="#15803d", command=self.batch_vt_scan_suspicious
        ).pack(side="right", padx=(4, 10), pady=10)
        ctk.CTkButton(bar, text="Export CSV", width=95, fg_color="#334155", command=self.export_csv).pack(
            side="right", padx=4, pady=10
        )

        tbl_wrap = ctk.CTkFrame(frame, corner_radius=8, fg_color="#1a1d24")
        tbl_wrap.grid(row=1, column=0, sticky="nsew", padx=14, pady=4)
        tbl_wrap.grid_rowconfigure(0, weight=1)
        tbl_wrap.grid_columnconfigure(0, weight=1)

        cols = ("risk", "category", "name", "sig_status", "signer", "vt_score", "location")
        self.tree_pers = ttk.Treeview(tbl_wrap, columns=cols, show="headings", selectmode="browse")
        headers = {
            "risk": ("Risiko", 110),
            "category": ("Kategori", 125),
            "name": ("Nama Entri", 205),
            "sig_status": ("Tanda Tangan", 100),
            "signer": ("Publisher Resmi", 185),
            "vt_score": ("Skor VT", 115),
            "location": ("Lokasi Persistence", 210),
        }
        for c, (text, w) in headers.items():
            self.tree_pers.heading(c, text=text, command=lambda col=c: self._sort_tree(self.tree_pers, col, False))
            self.tree_pers.column(c, width=w, anchor="w")

        self.tree_pers.tag_configure("MENCURIGAKAN", background="#5c1919", foreground="#fecaca")
        self.tree_pers.tag_configure("PERLU CEK", background="#452c0e", foreground="#fde68a")
        self.tree_pers.tag_configure("AMAN", background="#1a1d24", foreground="#e2e8f0")
        self.tree_pers.tag_configure("VT_CLEAN", background="#143a27", foreground="#86efac")

        vsb = ttk.Scrollbar(tbl_wrap, orient="vertical", command=self.tree_pers.yview)
        self.tree_pers.configure(yscrollcommand=vsb.set)
        self.tree_pers.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        vsb.grid(row=0, column=1, sticky="ns", pady=6)
        self.tree_pers.bind("<<TreeviewSelect>>", self.on_persistence_select)

        # Inspektor Detail
        detail = ctk.CTkFrame(frame, corner_radius=8, fg_color="#161922", border_width=1, border_color="#2d3748")
        detail.grid(row=2, column=0, sticky="nsew", padx=14, pady=(4, 10))

        hdet = ctk.CTkFrame(detail, fg_color="transparent")
        hdet.pack(fill="x", padx=12, pady=(8, 4))
        ctk.CTkLabel(hdet, text="🔎 Inspektor Detail", font=("Segoe UI", 13, "bold")).pack(side="left")

        brow = ctk.CTkFrame(hdet, fg_color="transparent")
        brow.pack(side="right")
        ctk.CTkButton(brow, text="Cek VT (API)", width=92, height=27, fg_color="#15803d", command=self.check_vt_api).pack(side="left", padx=2)
        ctk.CTkButton(brow, text="Web VT", width=72, height=27, fg_color="#334155", command=self.open_vt_web).pack(side="left", padx=2)
        ctk.CTkButton(brow, text="Ekstrak String", width=102, height=27, fg_color="#1d4ed8", command=self.show_strings_popup).pack(side="left", padx=2)
        ctk.CTkButton(brow, text="+ Whitelist", width=88, height=27, fg_color="#0f766e", command=self.whitelist_selected_pers).pack(side="left", padx=2)
        ctk.CTkButton(brow, text="Buka Folder", width=88, height=27, fg_color="#475569", command=self.open_pers_folder).pack(side="left", padx=2)
        ctk.CTkButton(brow, text="Karantina File", width=100, height=27, fg_color="#7e22ce", command=self.quarantine_selected_pers).pack(side="left", padx=2)
        ctk.CTkButton(brow, text="Hapus Entri", width=92, height=27, fg_color="#b91c1c", command=self.delete_pers_entry).pack(side="left", padx=2)

        self.txt_pers_detail = ctk.CTkTextbox(detail, height=115, font=("Consolas", 11), fg_color="#0f1117")
        self.txt_pers_detail.pack(fill="both", expand=True, padx=12, pady=(2, 10))
        self.txt_pers_detail.configure(state="disabled")

    # ==================== PAGE 3: KONEKSI JARINGAN ====================
    def _build_network_page(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.pages["network"] = frame
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        bar = ctk.CTkFrame(frame, corner_radius=8, fg_color="#1a1d24")
        bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))

        self.net_search = ctk.CTkEntry(bar, placeholder_text="Cari aplikasi, IP, atau port...", width=230)
        self.net_search.pack(side="left", padx=(10, 6), pady=10)
        self.net_search.bind("<KeyRelease>", lambda e: self.refresh_network_table())

        self.net_state = ctk.CTkComboBox(
            bar, values=["Semua Status", "ESTABLISHED", "LISTEN"], width=135, command=lambda _: self.refresh_network_table()
        )
        self.net_state.set("Semua Status")
        self.net_state.pack(side="left", padx=6, pady=10)

        ctk.CTkButton(bar, text="⟳ Refresh", width=95, command=self.refresh_network_only).pack(side="left", padx=6, pady=10)
        ctk.CTkButton(bar, text="Kill Proses (PID)", width=120, fg_color="#b91c1c", command=self.kill_net_process).pack(side="right", padx=(4, 10), pady=10)
        ctk.CTkButton(bar, text="Buka Folder", width=100, fg_color="#475569", command=self.open_net_folder).pack(side="right", padx=4, pady=10)
        ctk.CTkButton(bar, text="Cek AbuseIPDB", width=125, fg_color="#1d4ed8", command=self.open_abuseipdb).pack(side="right", padx=4, pady=10)

        tbl_wrap = ctk.CTkFrame(frame, corner_radius=8, fg_color="#1a1d24")
        tbl_wrap.grid(row=1, column=0, sticky="nsew", padx=14, pady=(4, 12))
        tbl_wrap.grid_rowconfigure(0, weight=1)
        tbl_wrap.grid_columnconfigure(0, weight=1)

        cols = ("risk", "state", "proc", "pid", "local", "remote", "reason", "path")
        self.tree_net = ttk.Treeview(tbl_wrap, columns=cols, show="headings", selectmode="browse")
        for c, (text, w) in {
            "risk": ("Risiko", 105), "state": ("Status", 95), "proc": ("Aplikasi", 145), "pid": ("PID", 65),
            "local": ("Alamat Lokal", 145), "remote": ("Tujuan Remote", 165), "reason": ("Analisis", 220), "path": ("Lokasi File", 250),
        }.items():
            self.tree_net.heading(c, text=text, command=lambda col=c: self._sort_tree(self.tree_net, col, False))
            self.tree_net.column(c, width=w, anchor="w")

        self.tree_net.tag_configure("MENCURIGAKAN", background="#5c1919", foreground="#fecaca")
        self.tree_net.tag_configure("PERLU CEK", background="#452c0e", foreground="#fde68a")
        self.tree_net.tag_configure("AMAN", background="#1a1d24", foreground="#e2e8f0")

        vsb = ttk.Scrollbar(tbl_wrap, orient="vertical", command=self.tree_net.yview)
        hsb = ttk.Scrollbar(tbl_wrap, orient="horizontal", command=self.tree_net.xview)
        self.tree_net.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree_net.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        vsb.grid(row=0, column=1, sticky="ns", pady=6)
        hsb.grid(row=1, column=0, sticky="ew", padx=(6, 0))

    # ==================== PAGE 4: FIREWALL DETAIL (DROPDOWN GRUP) ====================
    def _build_firewall_page(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.pages["firewall"] = frame
        frame.grid_rowconfigure(2, weight=3)
        frame.grid_rowconfigure(3, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        # Banner Status Profil Firewall (Domain / Private / Public)
        prof_bar = ctk.CTkFrame(frame, corner_radius=8, fg_color="#161b26", border_width=1, border_color="#2d3748")
        prof_bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 4))
        ctk.CTkLabel(prof_bar, text="🧱 Status Profil Firewall:", font=("Segoe UI", 12, "bold")).pack(side="left", padx=(12, 10), pady=8)
        self.fw_profile_labels = {}
        for pname in ("Domain", "Private", "Public"):
            lbl = ctk.CTkLabel(prof_bar, text=f"{pname}: ...", font=("Segoe UI", 11, "bold"), corner_radius=6, padx=10, pady=3, fg_color="#334155")
            lbl.pack(side="left", padx=6, pady=8)
            self.fw_profile_labels[pname] = lbl

        # Filter Toolbar
        bar = ctk.CTkFrame(frame, corner_radius=8, fg_color="#1a1d24")
        bar.grid(row=1, column=0, sticky="ew", padx=14, pady=4)

        self.fw_search = ctk.CTkEntry(bar, placeholder_text="Cari nama aturan, aplikasi, publisher...", width=220)
        self.fw_search.pack(side="left", padx=(10, 5), pady=8)
        self.fw_search.bind("<KeyRelease>", lambda e: self.refresh_firewall_tree())

        self.fw_dir = ctk.CTkComboBox(bar, values=["Semua Arah", "Inbound", "Outbound"], width=120, command=lambda _: self.refresh_firewall_tree())
        self.fw_dir.set("Inbound")
        self.fw_dir.pack(side="left", padx=4, pady=8)

        self.fw_prof = ctk.CTkComboBox(bar, values=["Semua Profil", "Public", "Private", "Domain"], width=120, command=lambda _: self.refresh_firewall_tree())
        self.fw_prof.set("Semua Profil")
        self.fw_prof.pack(side="left", padx=4, pady=8)

        self.fw_action = ctk.CTkComboBox(bar, values=["Semua Aksi", "Allow", "Block"], width=110, command=lambda _: self.refresh_firewall_tree())
        self.fw_action.set("Semua Aksi")
        self.fw_action.pack(side="left", padx=4, pady=8)

        self.fw_risk = ctk.CTkComboBox(bar, values=["Semua Risiko", "MENCURIGAKAN", "PERLU CEK", "AMAN"], width=130, command=lambda _: self.refresh_firewall_tree())
        self.fw_risk.set("Semua Risiko")
        self.fw_risk.pack(side="left", padx=4, pady=8)

        ctk.CTkButton(bar, text="Hapus Aturan", width=110, fg_color="#b91c1c", command=lambda: self.modify_selected_fw_rule("delete")).pack(side="right", padx=(4, 10), pady=8)
        ctk.CTkButton(bar, text="Nonaktifkan", width=100, fg_color="#b45309", command=lambda: self.modify_selected_fw_rule("disable")).pack(side="right", padx=4, pady=8)

        # Treeview Hierarki (Grup -> Dropdown Detail Anak)
        tbl_wrap = ctk.CTkFrame(frame, corner_radius=8, fg_color="#1a1d24")
        tbl_wrap.grid(row=2, column=0, sticky="nsew", padx=14, pady=4)
        tbl_wrap.grid_rowconfigure(0, weight=1)
        tbl_wrap.grid_columnconfigure(0, weight=1)

        cols = ("risk", "direction", "action", "profile", "port", "sig", "publisher")
        self.tree_fw = ttk.Treeview(tbl_wrap, columns=cols, show="tree headings", selectmode="browse")
        self.tree_fw.heading("#0", text="Grup Aturan [Jumlah] — Klik panah ▶ untuk dropdown detail")
        self.tree_fw.column("#0", width=310, anchor="w")

        for c, (text, w) in {
            "risk": ("Status Risiko", 110),
            "direction": ("Arah", 80),
            "action": ("Aksi", 65),
            "profile": ("Profil", 130),
            "port": ("Protokol / Port", 135),
            "sig": ("Signature", 90),
            "publisher": ("Publisher Resmi", 180),
        }.items():
            self.tree_fw.heading(c, text=text)
            self.tree_fw.column(c, width=w, anchor="w")

        self.tree_fw.tag_configure("MENCURIGAKAN", background="#5c1919", foreground="#fecaca")
        self.tree_fw.tag_configure("PERLU CEK", background="#452c0e", foreground="#fde68a")
        self.tree_fw.tag_configure("AMAN", background="#1a1d24", foreground="#e2e8f0")
        self.tree_fw.tag_configure("CHILD", background="#141820", foreground="#cbd5e1")

        vsb = ttk.Scrollbar(tbl_wrap, orient="vertical", command=self.tree_fw.yview)
        hsb = ttk.Scrollbar(tbl_wrap, orient="horizontal", command=self.tree_fw.xview)
        self.tree_fw.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree_fw.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        vsb.grid(row=0, column=1, sticky="ns", pady=6)
        hsb.grid(row=1, column=0, sticky="ew", padx=(6, 0))
        self.tree_fw.bind("<<TreeviewSelect>>", self.on_fw_select)

        # Inspektor Detail Firewall
        det = ctk.CTkFrame(frame, corner_radius=8, fg_color="#161922", border_width=1, border_color="#2d3748")
        det.grid(row=3, column=0, sticky="nsew", padx=14, pady=(4, 10))
        hdet = ctk.CTkFrame(det, fg_color="transparent")
        hdet.pack(fill="x", padx=12, pady=(6, 2))
        ctk.CTkLabel(hdet, text="🔎 Detail Aturan Firewall Terpilih (Bisa hapus aturan Aman, Perlu Cek, maupun Mencurigakan)", font=("Segoe UI", 12, "bold")).pack(side="left")
        ctk.CTkButton(hdet, text="+ Whitelist Publisher", width=130, height=26, fg_color="#0f766e", command=self.whitelist_selected_fw_publisher).pack(side="right", padx=3)
        ctk.CTkButton(hdet, text="Buka Lokasi File", width=115, height=26, fg_color="#475569", command=self.open_fw_folder).pack(side="right", padx=3)

        self.txt_fw_detail = ctk.CTkTextbox(det, height=95, font=("Consolas", 11), fg_color="#0f1117")
        self.txt_fw_detail.pack(fill="both", expand=True, padx=12, pady=(2, 8))
        self.txt_fw_detail.configure(state="disabled")

    # ==================== PAGE 5: AKUN, HOSTS, DEFENDER & EVENT LOG ====================
    def _build_system_page(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.pages["system"] = frame
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            frame, text="Audit Akun & Admin, File Hosts, Pengecualian Defender & Log Keamanan", font=("Segoe UI", 18, "bold")
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 4))

        self.sys_tabs = ctk.CTkTabview(frame, corner_radius=8)
        self.sys_tabs.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 12))

        # --- TAB 1: AKUN & ADMIN ---
        t_usr = self.sys_tabs.add("👤 Akun & Admin")
        t_usr.grid_rowconfigure(1, weight=1)
        t_usr.grid_columnconfigure(0, weight=1)

        ub = ctk.CTkFrame(t_usr, fg_color="#1a1d24", corner_radius=8)
        ub.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ctk.CTkLabel(ub, text="Deteksi akun lokal resmi vs anomali/mencurigakan:", font=("Segoe UI", 12)).pack(side="left", padx=10, pady=8)
        ctk.CTkButton(ub, text="Hapus User Permanen", width=155, fg_color="#b91c1c", command=self.remove_selected_user).pack(side="right", padx=(4, 10), pady=8)
        ctk.CTkButton(ub, text="Isolasi Aman (Disable & Cabut Admin)", width=230, fg_color="#b45309", command=self.isolate_selected_user).pack(side="right", padx=4, pady=8)

        self.tree_users = ttk.Treeview(
            t_usr, columns=("status", "name", "enabled", "is_admin", "last_logon", "reason"), show="headings", selectmode="browse"
        )
        for c, (t, w) in {
            "status": ("Status", 115), "name": ("Nama Akun", 170), "enabled": ("Aktif?", 80),
            "is_admin": ("Grup Admin?", 95), "last_logon": ("Login Terakhir", 145), "reason": ("Analisis Keamanan", 420),
        }.items():
            self.tree_users.heading(c, text=t)
            self.tree_users.column(c, width=w, anchor="w")
        self.tree_users.tag_configure("MENCURIGAKAN", background="#5c1919", foreground="#fecaca")
        self.tree_users.tag_configure("ANOMALI", background="#452c0e", foreground="#fde68a")
        self.tree_users.tag_configure("PERLU CEK", background="#452c0e", foreground="#fde68a")
        self.tree_users.tag_configure("RESMI", background="#143a27", foreground="#86efac")
        self.tree_users.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))

        # --- TAB 2: FILE HOSTS ---
        t_hosts = self.sys_tabs.add("🌐 File Hosts")
        t_hosts.grid_rowconfigure(1, weight=1)
        t_hosts.grid_columnconfigure(0, weight=1)

        hb = ctk.CTkFrame(t_hosts, fg_color="#1a1d24", corner_radius=8)
        hb.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ctk.CTkLabel(hb, text="Audit entri aktif C:\\Windows\\System32\\drivers\\etc\\hosts:", font=("Segoe UI", 12)).pack(side="left", padx=10, pady=8)
        ctk.CTkButton(hb, text="Bersihkan Semua Non-Default", width=190, fg_color="#991b1b", command=self.clear_all_hosts_entries).pack(side="right", padx=(4, 10), pady=8)
        ctk.CTkButton(hb, text="Hapus Baris Terpilih (+ Flush DNS)", width=215, fg_color="#dc2626", command=self.delete_selected_host_entry).pack(side="right", padx=4, pady=8)

        self.tree_hosts = ttk.Treeview(
            t_hosts, columns=("status", "line_no", "ip", "domain", "comment", "reason"), show="headings", selectmode="browse"
        )
        for c, (t, w) in {
            "status": ("Status", 115), "line_no": ("Baris", 60), "ip": ("Target IP", 130),
            "domain": ("Domain", 230), "comment": ("Komentar", 160), "reason": ("Analisis Keamanan", 340),
        }.items():
            self.tree_hosts.heading(c, text=t)
            self.tree_hosts.column(c, width=w, anchor="w")
        self.tree_hosts.tag_configure("MENCURIGAKAN", background="#5c1919", foreground="#fecaca")
        self.tree_hosts.tag_configure("PERLU CEK", background="#452c0e", foreground="#fde68a")
        self.tree_hosts.tag_configure("AMAN", background="#143a27", foreground="#86efac")
        self.tree_hosts.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))

        # --- TAB 3: PENGECUALIAN DEFENDER ---
        t_def = self.sys_tabs.add("🛡️ Pengecualian Defender")
        t_def.grid_rowconfigure(1, weight=1)
        t_def.grid_columnconfigure(0, weight=1)

        db = ctk.CTkFrame(t_def, fg_color="#1a1d24", corner_radius=8)
        db.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ctk.CTkButton(db, text="🔒 Otomatis Karantina Semua Temuan", width=235, fg_color="#7e22ce", command=self.auto_quarantine_defender_findings).pack(side="left", padx=(10, 5), pady=8)
        ctk.CTkButton(db, text="Karantina Item Terpilih", width=160, fg_color="#6d28d9", command=self.quarantine_selected_defender_item).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(db, text="Hapus Pengecualian Saja", width=165, fg_color="#b45309", command=self.remove_selected_defender_exclusion).pack(side="right", padx=(4, 10), pady=8)
        ctk.CTkButton(db, text="🔥 Hapus File Permanen (+ Recycle Bin)", width=235, fg_color="#b91c1c", command=self.wipe_selected_defender_file).pack(side="right", padx=4, pady=8)

        self.tree_def = ttk.Treeview(
            t_def, columns=("status", "type", "value", "exists", "reason"), show="headings", selectmode="browse"
        )
        for c, (t, w) in {
            "status": ("Risiko", 115), "type": ("Jenis Pengecualian", 145), "value": ("Target Path / Proses / Ekstensi", 360),
            "exists": ("Ada di Disk?", 95), "reason": ("Analisis", 320),
        }.items():
            self.tree_def.heading(c, text=t)
            self.tree_def.column(c, width=w, anchor="w")
        self.tree_def.tag_configure("MENCURIGAKAN", background="#5c1919", foreground="#fecaca")
        self.tree_def.tag_configure("PERLU CEK", background="#452c0e", foreground="#fde68a")
        self.tree_def.tag_configure("AMAN", background="#143a27", foreground="#86efac")
        self.tree_def.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))

        # --- TAB 4: EVENT VIEWER LOG (RDP & KEAMANAN) ---
        t_ev = self.sys_tabs.add("📜 Event Viewer (RDP & Login)")
        t_ev.grid_rowconfigure(0, weight=1)
        t_ev.grid_columnconfigure(0, weight=1)
        self.tree_ev = ttk.Treeview(
            t_ev, columns=("time", "event_id", "level", "summary"), show="headings", selectmode="browse"
        )
        for c, (t, w) in {
            "time": ("Waktu", 155), "event_id": ("Event ID", 85), "level": ("Kategori", 175), "summary": ("Detail Kejadian", 620),
        }.items():
            self.tree_ev.heading(c, text=t)
            self.tree_ev.column(c, width=w, anchor="w")
        self.tree_ev.tag_configure("WARN", background="#5c1919", foreground="#fecaca")
        self.tree_ev.tag_configure("INFO", background="#1a1d24", foreground="#e2e8f0")
        self.tree_ev.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

    # ==================== PAGE 6: KARANTINA & WHITELIST ====================
    def _build_vault_page(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.pages["vault"] = frame
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            frame, text="Brankas Karantina (Restore False Positive / Hapus Permanen) & Whitelist", font=("Segoe UI", 18, "bold")
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 4))

        tabs = ctk.CTkTabview(frame, corner_radius=8)
        tabs.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 12))

        # Tab Karantina
        tq = tabs.add("🔒 Brankas Karantina & Hapus Virus")
        tq.grid_rowconfigure(1, weight=1)
        tq.grid_columnconfigure(0, weight=1)

        qb = ctk.CTkFrame(tq, fg_color="#1a1d24", corner_radius=8)
        qb.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ctk.CTkButton(qb, text="↩️ Kembalikan File (False Positive)", width=215, fg_color="#15803d", command=self.restore_selected_quarantine).pack(side="left", padx=(10, 5), pady=8)
        ctk.CTkButton(qb, text="🔥 Hapus Virus Permanen (+ Recycle Bin)", width=240, fg_color="#b91c1c", command=self.delete_selected_quarantine_perm).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(qb, text="Karantina File Manual...", width=155, fg_color="#7e22ce", command=self.manual_quarantine_file).pack(side="right", padx=(4, 10), pady=8)
        ctk.CTkButton(qb, text="Hapus File Manual (+ Recycle Bin)...", width=220, fg_color="#991b1b", command=self.manual_wipe_file).pack(side="right", padx=4, pady=8)

        self.tree_quar = ttk.Treeview(
            tq, columns=("id", "timestamp", "type", "original_path", "reason", "sha256"), show="headings", selectmode="browse"
        )
        for c, (t, w) in {
            "id": ("ID", 95), "timestamp": ("Waktu Karantina", 145), "type": ("Tipe", 70),
            "original_path": ("Lokasi Asli File / Folder", 360), "reason": ("Alasan", 210), "sha256": ("SHA-256", 150),
        }.items():
            self.tree_quar.heading(c, text=t)
            self.tree_quar.column(c, width=w, anchor="w")
        self.tree_quar.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))

        # Tab Whitelist
        tw = tabs.add("✅ Whitelist Publisher & Hash")
        tw.grid_rowconfigure(1, weight=1)
        tw.grid_columnconfigure(0, weight=1)

        wb = ctk.CTkFrame(tw, fg_color="#1a1d24", corner_radius=8)
        wb.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        self.entry_wl_pub = ctk.CTkEntry(wb, placeholder_text="Nama Publisher resmi (misal: Maxsun Co., Ltd.)", width=300)
        self.entry_wl_pub.pack(side="left", padx=(10, 6), pady=8)
        ctk.CTkButton(wb, text="+ Tambah Publisher", width=140, fg_color="#0f766e", command=self.add_manual_whitelist_pub).pack(side="left", padx=4, pady=8)
        ctk.CTkButton(wb, text="Hapus Whitelist Terpilih", width=165, fg_color="#b91c1c", command=self.remove_selected_whitelist).pack(side="right", padx=(4, 10), pady=8)

        self.tree_wl = ttk.Treeview(tw, columns=("kind", "value", "source"), show="headings", selectmode="browse")
        for c, (t, w) in {"kind": ("Tipe", 120), "value": ("Nama Publisher / SHA-256 Hash", 560), "source": ("Sumber", 240)}.items():
            self.tree_wl.heading(c, text=t)
            self.tree_wl.column(c, width=w, anchor="w")
        self.tree_wl.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))

    # ==================== PIPELINE PEMINDAIAN PENUH (0% - 100%) ====================
    def start_full_audit(self):
        self.btn_full_scan.configure(state="disabled")
        self._set_scan_progress(2, "Memulai pemindaian menyeluruh WinGuard v3...")
        threading.Thread(target=self._worker_full_audit, daemon=True).start()

    def _worker_full_audit(self):
        # 1. Unduh / Sinkronisasi Data Publisher Resmi (5% -> 15%)
        self._set_scan_progress(8, "Sedang mengunduh data publisher resmi terbaru...")
        _, sync_msg = self.wl.sync_official_publishers()
        self.publisher_sync_status = sync_msg
        self.after(0, lambda: self.lbl_pub_sync.configure(text=f"Status Data Publisher: {sync_msg}"))
        self._set_scan_progress(15, sync_msg)

        # 2. Scan Persistence (15% -> 35%)
        self._set_scan_progress(22, "Memindai Startup, Registry, Scheduled Tasks, Services & WMI...")
        pers = self._scan_persistence()
        self._set_scan_progress(35, f"Ditemukan {len(pers)} entri persistence. Memverifikasi tanda tangan digital...")

        # 3. Verifikasi Signature & SHA-256 Persistence (35% -> 50%)
        sig_map = batch_check_signatures([e["bin_path"] for e in pers if e["bin_path"]])
        hash_cache = {}
        for e in pers:
            bp = e["bin_path"]
            if bp and os.path.isfile(bp):
                sig_status, signer = sig_map.get(bp, ("Unknown", "-"))
                if bp not in hash_cache:
                    hash_cache[bp] = compute_sha256(bp)
                sha = hash_cache[bp]
            else:
                sig_status, signer, sha = ("FileNotFound", "-", "-")
            e["sig_status"] = sig_status
            e["signer"] = signer
            e["sha256"] = sha
            e["vt_score"] = self.vt_cache.get(sha, "-")
            e["risk"], e["reason"] = evaluate_persistence_risk(e, self.wl)

        r_order = {"MENCURIGAKAN": 0, "PERLU CEK": 1, "AMAN": 2}
        pers.sort(key=lambda x: (r_order.get(x["risk"], 3), x["category"], x["name"].lower()))
        self.persistence_entries = pers
        self._set_scan_progress(50, "Memindai koneksi jaringan TCP aktif (ESTABLISHED & LISTEN)...")

        # 4. Scan Koneksi Jaringan (50% -> 62%)
        self.network_entries = self._scan_network()
        self._set_scan_progress(62, "Mengaudit Firewall (Inbound & Outbound) serta memverifikasi Publisher resmi...")

        # 5. Scan Firewall Profil + Inbound/Outbound + Signature (62% -> 80%)
        self.firewall_profiles, self.firewall_rules = self._scan_firewall()
        self._set_scan_progress(80, "Mengaudit Akun Lokal & Grup Administrators, File Hosts, dan Pengecualian Defender...")

        # 6. Scan Akun, Hosts, Defender (80% -> 92%)
        self.users_data = self._scan_users()
        self.hosts_data = self._scan_hosts()
        self.defender_exclusions = self._scan_defender_exclusions()
        self._set_scan_progress(92, "Membaca Event Viewer Log (RDP, Failed Login, Akun Baru, Service Baru)...")

        # 7. Scan Event Viewer (92% -> 99%)
        self.event_logs = self._scan_event_logs()

        # Selesai 100%
        self.after(0, self._on_audit_complete)

    def _on_audit_complete(self):
        self.btn_full_scan.configure(state="normal")
        self.refresh_persistence_table()
        self.refresh_network_table()
        self.refresh_firewall_tree()
        self.refresh_users_table()
        self.refresh_hosts_table()
        self.refresh_defender_table()
        self.refresh_eventlog_table()
        self.refresh_quarantine_table()
        self.refresh_whitelist_table()
        self.update_dashboard()

        now_str = datetime.datetime.now().strftime("%H:%M:%S")
        self._set_scan_progress(100, f"Audit selesai pada {now_str} — Seluruh modul telah diperiksa.")

    # ==================== FUNGSI SCANNER PER MODUL ====================
    def _scan_persistence(self) -> list[dict]:
        entries = []
        reg_targets = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW6432\\Run"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
        ]
        for hive, subkey, label in reg_targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                    idx = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, idx)
                            idx += 1
                            entries.append({
                                "category": "Registry Run", "name": name, "raw_cmd": str(val),
                                "bin_path": resolve_binary_path(str(val)), "location": label,
                                "reg_hive": hive, "reg_subkey": subkey,
                            })
                        except OSError:
                            break
            except OSError:
                pass

        # Winlogon
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", 0, winreg.KEY_READ) as k:
                for vn in ("Shell", "Userinit"):
                    try:
                        val, _ = winreg.QueryValueEx(k, vn)
                        for part in str(val).split(","):
                            p = part.strip()
                            if not p:
                                continue
                            bp = resolve_binary_path(p)
                            if bp.lower() == "explorer.exe":
                                bp = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "explorer.exe")
                            entries.append({
                                "category": "Winlogon", "name": vn, "raw_cmd": p,
                                "bin_path": bp, "location": "HKLM\\...\\Winlogon",
                            })
                    except OSError:
                        pass
        except OSError:
            pass

        # IFEO Debugger
        try:
            ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_base, 0, winreg.KEY_READ) as root:
                idx = 0
                while True:
                    try:
                        subname = winreg.EnumKey(root, idx)
                        idx += 1
                        with winreg.OpenKey(root, subname, 0, winreg.KEY_READ) as sk:
                            try:
                                dbg, _ = winreg.QueryValueEx(sk, "Debugger")
                                if str(dbg).strip():
                                    entries.append({
                                        "category": "IFEO Debugger", "name": subname, "raw_cmd": str(dbg),
                                        "bin_path": resolve_binary_path(str(dbg)), "location": f"IFEO\\{subname}",
                                    })
                            except OSError:
                                pass
                    except OSError:
                        break
        except OSError:
            pass

        # Startup Folders
        for folder, label in (
            (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"), "User Startup"),
            (os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"), "Common Startup"),
        ):
            if os.path.isdir(folder):
                for fname in os.listdir(folder):
                    if fname.lower() == "desktop.ini":
                        continue
                    fp = os.path.join(folder, fname)
                    if os.path.isfile(fp):
                        target = resolve_shortcut(fp) if fname.lower().endswith(".lnk") else fp
                        entries.append({
                            "category": "Startup Folder", "name": fname, "raw_cmd": target,
                            "bin_path": resolve_binary_path(target), "location": label, "startup_file": fp,
                        })

        # Scheduled Tasks (Non-Microsoft)
        ps_tasks = (
            "Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled'} | "
            "ForEach-Object { $t=$_; foreach($a in $t.Actions){ if($a.Execute){ "
            "[PSCustomObject]@{Name=$t.TaskName; Path=$t.TaskPath; Cmd=($a.Execute + ' ' + $a.Arguments).Trim()} } } } | "
            "ConvertTo-Json -Compress"
        )
        for t in run_ps_json(ps_tasks):
            entries.append({
                "category": "Scheduled Task", "name": t.get("Name", ""), "raw_cmd": t.get("Cmd", ""),
                "bin_path": resolve_binary_path(t.get("Cmd", "")), "location": t.get("Path", "\\"),
            })

        # Windows Services (Non-svchost)
        ps_svc = (
            "Get-CimInstance Win32_Service | Where-Object {$_.PathName -and $_.PathName -notmatch 'Windows\\\\system32\\\\svchost\\.exe'} | "
            "Select-Object Name, StartMode, State, PathName | ConvertTo-Json -Compress"
        )
        for s in run_ps_json(ps_svc):
            entries.append({
                "category": "Windows Service", "name": s.get("Name", ""), "raw_cmd": s.get("PathName", ""),
                "bin_path": resolve_binary_path(s.get("PathName", "")),
                "location": f"Service ({s.get('StartMode', '')} / {s.get('State', '')})",
            })

        # WMI Persistence
        ps_wmi = (
            "Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | "
            "Select-Object Name, CommandLineTemplate | ConvertTo-Json -Compress"
        )
        for w in run_ps_json(ps_wmi):
            entries.append({
                "category": "WMI Persistence", "name": w.get("Name", ""), "raw_cmd": w.get("CommandLineTemplate", ""),
                "bin_path": resolve_binary_path(w.get("CommandLineTemplate", "")), "location": "root\\subscription",
            })
        return entries

    def _scan_network(self) -> list[dict]:
        rows = []
        proc_cache = {}
        try:
            conns = psutil.net_connections(kind="tcp")
        except Exception:
            return rows

        for c in conns:
            if c.status not in ("ESTABLISHED", "LISTEN"):
                continue
            pid = c.pid or 0
            if pid not in proc_cache:
                try:
                    p = psutil.Process(pid)
                    proc_cache[pid] = (p.name(), p.exe())
                except Exception:
                    proc_cache[pid] = ("System/Protected", "-")
            pname, ppath = proc_cache[pid]
            l_ip = c.laddr.ip if c.laddr else "-"
            l_port = c.laddr.port if c.laddr else 0
            r_ip = c.raddr.ip if c.raddr else ""
            r_port = c.raddr.port if c.raddr else 0

            risk, reason = "AMAN", "Koneksi standar normal."
            low_name, low_path = pname.lower(), (ppath or "").lower()
            if low_name in LOLBINS and c.status == "ESTABLISHED":
                risk, reason = "MENCURIGAKAN", f"Interpreter sistem ({pname}) membuka koneksi keluar!"
            elif r_port in SUSPICIOUS_PORTS or (c.status == "LISTEN" and l_port in SUSPICIOUS_PORTS):
                risk, reason = "MENCURIGAKAN", f"Port rawan remote access ({r_port or l_port})."
            elif "\\temp\\" in low_path or "\\users\\public\\" in low_path:
                risk, reason = "MENCURIGAKAN", "Proses jaringan berjalan dari folder Temp/Public."
            elif c.status == "LISTEN" and l_ip in ("0.0.0.0", "::") and l_port not in (135, 445, 5040, 7680) and l_port < 49152:
                risk, reason = "PERLU CEK", f"Membuka port {l_port} ke seluruh jaringan lokal."
            elif r_ip in ("127.0.0.1", "::1"):
                reason = "Komunikasi internal (localhost)."

            rows.append({
                "risk": risk, "state": c.status, "proc": pname, "pid": pid,
                "local": f"{l_ip}:{l_port}", "remote": f"{r_ip}:{r_port}" if r_ip else "-",
                "remote_ip": r_ip, "reason": reason, "path": ppath or "-",
            })

        order = {"MENCURIGAKAN": 0, "PERLU CEK": 1, "AMAN": 2}
        rows.sort(key=lambda x: (order.get(x["risk"], 3), x["state"], x["proc"].lower()))
        return rows

    def _scan_firewall(self) -> tuple[list[dict], list[dict]]:
        profiles = run_ps_json(
            "Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | ConvertTo-Json -Compress"
        )
        ps_fw = r"""
        $apps = @{}; Get-NetFirewallApplicationFilter | ForEach-Object { $apps[$_.InstanceID] = $_.Program }
        $ports = @{}; Get-NetFirewallPortFilter | ForEach-Object {
            $proto = $_.Protocol
            $lp = if ($_.LocalPort) { ($_.LocalPort -join ',') } else { 'Any' }
            $rp = if ($_.RemotePort) { ($_.RemotePort -join ',') } else { 'Any' }
            $ports[$_.InstanceID] = "$proto | L:$lp -> R:$rp"
        }
        Get-NetFirewallRule -Enabled True | ForEach-Object {
            $id = $_.Name
            [PSCustomObject]@{
                RuleName    = $id
                DisplayName = if ($_.DisplayName) { $_.DisplayName } else { $id }
                Direction   = $_.Direction.ToString()
                Action      = $_.Action.ToString()
                Profile     = $_.Profile.ToString()
                Program     = if ($apps.ContainsKey($id) -and $apps[$id]) { $apps[$id] } else { 'Any' }
                PortInfo    = if ($ports.ContainsKey($id)) { $ports[$id] } else { 'Any' }
                Description = if ($_.Description) { $_.Description } else { '-' }
            }
        } | ConvertTo-Json -Compress
        """
        raw_rules = run_ps_json(ps_fw, timeout=45)

        paths_to_check = []
        for r in raw_rules:
            prog = r.get("Program", "Any")
            if prog and prog.lower() != "any":
                resolved = resolve_binary_path(prog)
                r["ProgramPath"] = resolved
                if os.path.isfile(resolved):
                    paths_to_check.append(resolved)
            else:
                r["ProgramPath"] = "Any"

        sig_map = batch_check_signatures(paths_to_check)
        for r in raw_rules:
            pp = r["ProgramPath"]
            if pp == "Any":
                r["SigStatus"], r["Signer"] = ("-", "-")
            elif os.path.isfile(pp):
                r["SigStatus"], r["Signer"] = sig_map.get(pp, ("Unknown", "-"))
            else:
                r["SigStatus"], r["Signer"] = ("FileNotFound", "-")
            r["Risk"], r["Reason"] = evaluate_firewall_rule_risk(r, self.wl)

        return profiles, raw_rules

    def _scan_users(self) -> list[dict]:
        users = run_ps_json(
            "Get-LocalUser | Select-Object Name, Enabled, Description, "
            "@{N='LastLogon';E={if($_.LastLogon){$_.LastLogon.ToString('yyyy-MM-dd HH:mm')}else{'-'}}} | ConvertTo-Json -Compress"
        )
        admins = run_ps_json(
            "Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object Name | ConvertTo-Json -Compress"
        )
        admin_names = {a.get("Name", "").split("\\")[-1].lower() for a in admins}
        cur_user = os.environ.get("USERNAME", "")

        out = []
        for u in users:
            uname = u.get("Name", "")
            status, reason = evaluate_user_risk(u, admin_names, cur_user)
            out.append({
                "status": status,
                "name": uname,
                "enabled": bool(u.get("Enabled")),
                "is_admin": uname.lower() in admin_names,
                "last_logon": u.get("LastLogon", "-"),
                "reason": reason,
            })
        order = {"MENCURIGAKAN": 0, "ANOMALI": 1, "PERLU CEK": 2, "RESMI": 3}
        out.sort(key=lambda x: (order.get(x["status"], 4), x["name"].lower()))
        return out

    def _scan_hosts(self) -> list[dict]:
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
        rows = []
        if not os.path.isfile(hosts_path):
            return rows
        try:
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
                for idx, raw_line in enumerate(f, start=1):
                    stripped = raw_line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    comment = ""
                    body = stripped
                    if "#" in stripped:
                        body, comment = stripped.split("#", 1)
                        comment = comment.strip()
                    parts = body.split()
                    if len(parts) >= 2:
                        ip, dom = parts[0], " ".join(parts[1:])
                        status, reason = evaluate_hosts_entry(ip, dom, comment)
                        rows.append({
                            "status": status, "line_no": idx, "ip": ip, "domain": dom,
                            "comment": comment or "-", "reason": reason, "raw": raw_line,
                        })
        except Exception:
            pass
        return rows

    def _scan_defender_exclusions(self) -> list[dict]:
        def_list = run_ps_json(
            "Get-MpPreference -ErrorAction SilentlyContinue | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension | ConvertTo-Json -Compress"
        )
        items = []
        if not def_list:
            return items
        d = def_list[0]
        mapping = [
            ("ExclusionPath", "Path / Folder"),
            ("ExclusionProcess", "Proses"),
            ("ExclusionExtension", "Ekstensi"),
        ]
        for key, label in mapping:
            vals = d.get(key) or []
            if isinstance(vals, str):
                vals = [vals]
            for v in vals:
                if not v:
                    continue
                expanded = os.path.expandvars(str(v))
                exists = os.path.exists(expanded)
                low = expanded.lower()
                if key == "ExclusionExtension" and low in (".exe", ".dll", ".ps1", ".bat", ".vbs"):
                    status, reason = "MENCURIGAKAN", f"Ekstensi executable ({v}) dikecualikan dari scan antivirus!"
                elif any(r in low for r in ("\\temp", "\\appdata", "\\programdata", "\\users\\public")):
                    status, reason = "MENCURIGAKAN", "Folder/file berisiko tinggi dikecualikan dari Microsoft Defender."
                elif exists:
                    status, reason = "PERLU CEK", "Target pengecualian ada di disk. Pastikan Anda yang menambahkannya."
                else:
                    status, reason = "PERLU CEK", "Pengecualian aktif (target tidak berupa path langsung atau sudah tidak ada)."
                items.append({
                    "status": status, "key": key, "type": label, "value": str(v),
                    "expanded": expanded, "exists": "Ya" if exists else "Tidak", "reason": reason,
                })
        return items

    def _scan_event_logs(self) -> list[dict]:
        ps_ev = r"""
        $out = @()
        try {
            $evSec = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4732,1102} -MaxEvents 40 -ErrorAction SilentlyContinue
            foreach ($e in $evSec) {
                $msg = ($e.Message -split "`n")[0..4] -join ' '
                $msg = ($msg -replace '\s+', ' ').Trim()
                if ($e.Id -eq 4624 -and $msg -notmatch 'Logon Type:\s*(10|3)\b') { continue }
                $cat = switch ($e.Id) {
                    4624 { 'Login RDP / Network' }
                    4625 { 'Gagal Login (Brute-Force?)' }
                    4720 { 'Akun User Baru Dibuat!' }
                    4732 { 'User Ditambah ke Grup!' }
                    1102 { 'Log Keamanan Dihapus!' }
                }
                $lvl = if ($e.Id -in 4625,4720,4732,1102) { 'WARN' } else { 'INFO' }
                $out += [PSCustomObject]@{ Time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); Id=$e.Id; Cat=$cat; Level=$lvl; Summary=$msg.Substring(0, [Math]::Min(220, $msg.Length)) }
            }
        } catch {}
        try {
            $evSys = Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 15 -ErrorAction SilentlyContinue
            foreach ($e in $evSys) {
                $msg = (($e.Message -replace '\s+', ' ').Trim())
                $out += [PSCustomObject]@{ Time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); Id=7045; Cat='Service Baru Terpasang'; Level='INFO'; Summary=$msg.Substring(0, [Math]::Min(220, $msg.Length)) }
            }
        } catch {}
        $out | Sort-Object Time -Descending | ConvertTo-Json -Compress
        """
        return run_ps_json(ps_ev, timeout=25)

    # ==================== REFRESH TAMPILAN UI ====================
    def update_dashboard(self):
        susp_p = [e for e in self.persistence_entries if e["risk"] == "MENCURIGAKAN"]
        rev_p = [e for e in self.persistence_entries if e["risk"] == "PERLU CEK"]
        safe_p = [e for e in self.persistence_entries if e["risk"] == "AMAN"]
        susp_n = [n for n in self.network_entries if n["risk"] == "MENCURIGAKAN"]
        susp_fw = [f for f in self.firewall_rules if f["Risk"] == "MENCURIGAKAN"]
        susp_u = [u for u in self.users_data if u["status"] in ("MENCURIGAKAN", "ANOMALI")]
        susp_h = [h for h in self.hosts_data if h["status"] == "MENCURIGAKAN"]
        susp_d = [d for d in self.defender_exclusions if d["status"] == "MENCURIGAKAN"]

        total_susp = len(susp_p) + len(susp_n) + len(susp_fw) + len(susp_u) + len(susp_h) + len(susp_d)
        self.card_vals["suspicious"].configure(text=str(total_susp))
        self.card_vals["review"].configure(text=str(len(rev_p)))
        self.card_vals["safe"].configure(text=str(len(safe_p)))
        self.card_vals["fw_rules"].configure(text=str(len(self.firewall_rules)))
        self.card_vals["quarantine"].configure(text=str(len(self.qm.items)))

        if total_susp > 0:
            self.banner_frame.configure(fg_color="#7f1d1d")
            self.lbl_banner_title.configure(text=f"⚠️ Ditemukan {total_susp} Indikator Mencurigakan / Anomali!")
            self.lbl_banner_desc.configure(
                text="Tinjau daftar di bawah ini, lalu gunakan fitur Karantina, Hapus User, atau Hapus Aturan Firewall pada tab terkait."
            )
        elif rev_p:
            self.banner_frame.configure(fg_color="#78350f")
            self.lbl_banner_title.configure(text=f"✓ Tidak Ada Ancaman Kritis ({len(rev_p)} Item Perlu Cek)")
            self.lbl_banner_desc.configure(
                text="Tidak ada indikator malware kritis. Beberapa item NotSigned dapat Anda periksa atau tambahkan ke Whitelist."
            )
        else:
            self.banner_frame.configure(fg_color="#14532d")
            self.lbl_banner_title.configure(text="🛡️ Sistem Bersih & Terverifikasi Publisher Resmi")
            self.lbl_banner_desc.configure(text="Seluruh modul startup, jaringan, akun, hosts, dan firewall dalam kondisi aman.")

        lines = []
        if susp_u:
            lines.append("=== [AKUN & ADMIN] ANOMALI / MENCURIGAKAN ===")
            for u in susp_u:
                lines.append(f"• {u['name']} ({u['status']}) -> {u['reason']}")
        if susp_p:
            lines.append("\n=== [STARTUP & PERSISTENCE] MENCURIGAKAN ===")
            for e in susp_p:
                lines.append(f"• [{e['category']}] {e['name']} -> {e['reason']} ({e['bin_path']})")
        if susp_n:
            lines.append("\n=== [KONEKSI JARINGAN] MENCURIGAKAN ===")
            for n in susp_n:
                lines.append(f"• {n['proc']} (PID {n['pid']}) {n['local']} -> {n['remote']} | {n['reason']}")
        if susp_fw:
            lines.append("\n=== [FIREWALL] MENCURIGAKAN ===")
            for f in susp_fw[:10]:
                lines.append(f"• [{f['Direction']}/{f['Action']}] {f['DisplayName']} -> {f['Reason']}")
        if susp_h:
            lines.append("\n=== [FILE HOSTS] MENCURIGAKAN ===")
            for h in susp_h[:10]:
                lines.append(f"• Baris {h['line_no']}: {h['ip']} -> {h['domain']} ({h['reason']})")
        if susp_d or self.defender_exclusions:
            lines.append("\n=== [PENGECUALIAN DEFENDER] ===")
            for d in self.defender_exclusions:
                lines.append(f"• [{d['status']}] {d['type']}: {d['value']} ({d['reason']})")

        if not lines:
            lines.append("✓ Tidak ada temuan mencurigakan atau anomali di seluruh modul keamanan.")

        self._set_textbox(self.txt_highlights, "\n".join(lines).strip())

    def refresh_persistence_table(self):
        q = self.pers_search.get().strip().lower()
        cat = self.pers_cat.get()
        risk = self.pers_risk.get()
        self.tree_pers.delete(*self.tree_pers.get_children())
        for idx, item in enumerate(self.persistence_entries):
            if cat != "Semua Kategori" and item["category"] != cat:
                continue
            if risk != "Semua Risiko" and item["risk"] != risk:
                continue
            if q and q not in f"{item['name']} {item['bin_path']} {item['signer']} {item['location']} {item['reason']}".lower():
                continue
            tag = "VT_CLEAN" if "Clean" in item["vt_score"] else item["risk"]
            self.tree_pers.insert(
                "", "end", iid=str(idx),
                values=(item["risk"], item["category"], item["name"], item["sig_status"], item["signer"], item["vt_score"], item["location"]),
                tags=(tag,),
            )

    def on_persistence_select(self, _e=None):
        sel = self.tree_pers.selection()
        if not sel:
            return
        e = self.persistence_entries[int(sel[0])]
        txt = (
            f"Status Risiko  : {e['risk']} — {e['reason']}\n"
            f"Nama Entri     : {e['name']}  ({e['category']} @ {e['location']})\n"
            f"Signature      : {e['sig_status']}  |  Publisher: {e['signer']}  |  VirusTotal: {e['vt_score']}\n"
            f"Lokasi File    : {e['bin_path']}\n"
            f"Perintah Penuh : {e['raw_cmd']}\n"
            f"SHA-256 Hash   : {e['sha256']}"
        )
        self._set_textbox(self.txt_pers_detail, txt)

    def refresh_network_only(self):
        def worker():
            self.network_entries = self._scan_network()
            self.after(0, lambda: (self.refresh_network_table(), self.update_dashboard()))
        threading.Thread(target=worker, daemon=True).start()

    def refresh_network_table(self):
        q = self.net_search.get().strip().lower()
        st = self.net_state.get()
        self.tree_net.delete(*self.tree_net.get_children())
        for idx, n in enumerate(self.network_entries):
            if st != "Semua Status" and n["state"] != st:
                continue
            if q and q not in f"{n['proc']} {n['pid']} {n['local']} {n['remote']} {n['path']} {n['reason']}".lower():
                continue
            self.tree_net.insert(
                "", "end", iid=str(idx),
                values=(n["risk"], n["state"], n["proc"], n["pid"], n["local"], n["remote"], n["reason"], n["path"]),
                tags=(n["risk"],),
            )

    def refresh_firewall_tree(self):
        for p in self.firewall_profiles:
            name = p.get("Name", "")
            if name in self.fw_profile_labels:
                on = bool(p.get("Enabled"))
                self.fw_profile_labels[name].configure(
                    text=f"{name}: {'ON ✓' if on else 'OFF ⚠'}",
                    fg_color="#166534" if on else "#991b1b",
                )

        q = self.fw_search.get().strip().lower()
        f_dir = self.fw_dir.get()
        f_prof = self.fw_prof.get()
        f_act = self.fw_action.get()
        f_risk = self.fw_risk.get()

        self.tree_fw.delete(*self.tree_fw.get_children())
        self.fw_node_map.clear()

        grouped: dict[str, list[dict]] = {}
        for r in self.firewall_rules:
            if f_dir != "Semua Arah" and r["Direction"] != f_dir:
                continue
            if f_prof != "Semua Profil" and f_prof not in r["Profile"]:
                continue
            if f_act != "Semua Aksi" and r["Action"] != f_act:
                continue
            if f_risk != "Semua Risiko" and r["Risk"] != f_risk:
                continue
            if q:
                blob = f"{r['DisplayName']} {r['RuleName']} {r['ProgramPath']} {r['Signer']} {r['PortInfo']} {r['Profile']}".lower()
                if q not in blob:
                    continue
            grouped.setdefault(r["DisplayName"], []).append(r)

        risk_rank = {"MENCURIGAKAN": 0, "PERLU CEK": 1, "AMAN": 2}
        sorted_groups = sorted(
            grouped.items(),
            key=lambda kv: (min(risk_rank.get(x["Risk"], 3) for x in kv[1]), kv[0].lower()),
        )

        for g_idx, (disp_name, rules) in enumerate(sorted_groups):
            worst_risk = min((x["Risk"] for x in rules), key=lambda k: risk_rank.get(k, 3))
            dirs = "/".join(sorted({x["Direction"] for x in rules}))
            acts = "/".join(sorted({x["Action"] for x in rules}))
            profs = ", ".join(sorted({p.strip() for x in rules for p in x["Profile"].split(",")}))
            sigs = "/".join(sorted({x["SigStatus"] for x in rules}))
            pubs = ", ".join(sorted({x["Signer"] for x in rules if x["Signer"] != "-"})) or "-"

            parent_iid = f"grp_{g_idx}"
            label_text = f"{disp_name}   [{len(rules)}]"
            self.tree_fw.insert(
                "", "end", iid=parent_iid, text=label_text,
                values=(worst_risk, dirs, acts, profs, f"{len(rules)} aturan (klik ▶)", sigs, pubs),
                tags=(worst_risk,),
            )
            self.fw_node_map[parent_iid] = {"is_group": True, "display_name": disp_name, "rules": rules}

            for c_idx, r in enumerate(rules):
                child_iid = f"rule_{g_idx}_{c_idx}"
                child_label = f"↳ #{c_idx+1} | {os.path.basename(r['ProgramPath']) if r['ProgramPath'] != 'Any' else 'Any App'}"
                self.tree_fw.insert(
                    parent_iid, "end", iid=child_iid, text=child_label,
                    values=(r["Risk"], r["Direction"], r["Action"], r["Profile"], r["PortInfo"], r["SigStatus"], r["Signer"]),
                    tags=(r["Risk"] if r["Risk"] != "AMAN" else "CHILD",),
                )
                self.fw_node_map[child_iid] = {"is_group": False, "rule": r}

    def on_fw_select(self, _e=None):
        sel = self.tree_fw.selection()
        if not sel or sel[0] not in self.fw_node_map:
            return
        info = self.fw_node_map[sel[0]]
        if info["is_group"]:
            rules = info["rules"]
            lines = [
                f"Grup Aturan : {info['display_name']}  (Total: {len(rules)} aturan — klik panah ▶ di sebelah kiri untuk melihat detail tiap aturan)",
                "Rincian Singkat Isi Grup:",
            ]
            for i, r in enumerate(rules, start=1):
                lines.append(
                    f"  {i}. [{r['Risk']}] {r['Direction']} {r['Action']} | Profil: {r['Profile']} | Port: {r['PortInfo']} | App: {r['ProgramPath']}"
                )
            self._set_textbox(self.txt_fw_detail, "\n".join(lines))
        else:
            r = info["rule"]
            txt = (
                f"Status Risiko  : {r['Risk']} — {r['Reason']}\n"
                f"Nama Tampilan  : {r['DisplayName']}  (Rule ID: {r['RuleName']})\n"
                f"Arah & Aksi    : {r['Direction']} -> {r['Action']}  |  Profil: {r['Profile']}  |  Port: {r['PortInfo']}\n"
                f"Signature      : {r['SigStatus']}  |  Publisher: {r['Signer']}\n"
                f"Lokasi File    : {r['ProgramPath']}"
            )
            self._set_textbox(self.txt_fw_detail, txt)

    def refresh_users_table(self):
        self.tree_users.delete(*self.tree_users.get_children())
        for idx, u in enumerate(self.users_data):
            self.tree_users.insert(
                "", "end", iid=str(idx),
                values=(u["status"], u["name"], "Ya" if u["enabled"] else "Tidak", "YA (Admin)" if u["is_admin"] else "Tidak", u["last_logon"], u["reason"]),
                tags=(u["status"],),
            )

    def refresh_hosts_table(self):
        self.tree_hosts.delete(*self.tree_hosts.get_children())
        for idx, h in enumerate(self.hosts_data):
            self.tree_hosts.insert(
                "", "end", iid=str(idx),
                values=(h["status"], h["line_no"], h["ip"], h["domain"], h["comment"], h["reason"]),
                tags=(h["status"],),
            )

    def refresh_defender_table(self):
        self.tree_def.delete(*self.tree_def.get_children())
        for idx, d in enumerate(self.defender_exclusions):
            self.tree_def.insert(
                "", "end", iid=str(idx),
                values=(d["status"], d["type"], d["value"], d["exists"], d["reason"]),
                tags=(d["status"],),
            )

    def refresh_eventlog_table(self):
        self.tree_ev.delete(*self.tree_ev.get_children())
        for idx, e in enumerate(self.event_logs):
            self.tree_ev.insert(
                "", "end", iid=str(idx),
                values=(e.get("Time", "-"), e.get("Id", "-"), e.get("Cat", "-"), e.get("Summary", "-")),
                tags=(e.get("Level", "INFO"),),
            )

    def refresh_quarantine_table(self):
        self.tree_quar.delete(*self.tree_quar.get_children())
        for item in self.qm.items:
            self.tree_quar.insert(
                "", "end", iid=item["id"],
                values=(item["id"], item["timestamp"], "Folder" if item.get("is_dir") else "File", item["original_path"], item["reason"], item["sha256"]),
            )
        self.card_vals["quarantine"].configure(text=str(len(self.qm.items)))

    def refresh_whitelist_table(self):
        self.tree_wl.delete(*self.tree_wl.get_children())
        idx = 0
        for p in sorted(set(self.wl.custom_publishers)):
            self.tree_wl.insert("", "end", iid=f"pub_{idx}", values=("Publisher", p, "Ditambahkan Pengguna"))
            idx += 1
        for h, note in self.wl.trusted_hashes.items():
            self.tree_wl.insert("", "end", iid=f"hash_{idx}", values=("SHA-256 Hash", h, note))
            idx += 1
        for p in sorted(set(DEFAULT_TRUSTED_PUBLISHERS)):
            self.tree_wl.insert("", "end", iid=f"def_{idx}", values=("Publisher", p, "Bawaan Sistem (Resmi)"))
            idx += 1

    def _set_textbox(self, tb: ctk.CTkTextbox, text: str):
        tb.configure(state="normal")
        tb.delete("1.0", "end")
        tb.insert("1.0", text)
        tb.configure(state="disabled")

    # ==================== AKSI PERSISTENCE & VIRUSTOTAL ====================
    def _selected_pers(self) -> dict | None:
        sel = self.tree_pers.selection()
        if not sel:
            messagebox.showinfo("Pilih Entri", "Pilih salah satu baris pada tabel Startup & Persistence terlebih dahulu.")
            return None
        return self.persistence_entries[int(sel[0])]

    def check_vt_api(self):
        e = self._selected_pers()
        if not e or len(e["sha256"]) != 64:
            messagebox.showwarning("Hash Tidak Valid", "Entri ini belum memiliki SHA-256 valid.")
            return
        key = self.entry_vt_key.get().strip()
        if not key:
            messagebox.showwarning("API Key Kosong", "Masukkan VirusTotal API Key di sidebar kiri bawah, atau klik 'Web VT'.")
            return
        threading.Thread(target=self._vt_lookup_single, args=(e, key), daemon=True).start()

    def _vt_lookup_single(self, e: dict, key: str):
        sha = e["sha256"]
        self.after(0, lambda: self.status_var.set(f"Mengecek {e['name']} ke VirusTotal API..."))
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha}", headers={"x-apikey": key}, timeout=15)
            if r.status_code == 200:
                st = r.json()["data"]["attributes"]["last_analysis_stats"]
                mal, susp, total = st.get("malicious", 0), st.get("suspicious", 0), sum(st.values())
                label = f"BAHAYA ({mal}/{total})" if (mal + susp) > 0 else f"Clean (0/{total})"
                if (mal + susp) > 0:
                    e["risk"] = "MENCURIGAKAN"
                    e["reason"] = f"Terdeteksi berbahaya oleh {mal} vendor antivirus di VirusTotal!"
            elif r.status_code == 404:
                label = "Unknown (404)"
            elif r.status_code == 401:
                label = "API Key Salah"
            else:
                label = f"HTTP {r.status_code}"
        except Exception:
            label = "Net Error"
        self.vt_cache[sha] = label
        self._save_vt_cache()
        e["vt_score"] = label
        self.after(0, lambda: (self.refresh_persistence_table(), self.on_persistence_select(), self.update_dashboard()))

    def batch_vt_scan_suspicious(self):
        key = self.entry_vt_key.get().strip()
        if not key:
            messagebox.showwarning("API Key Kosong", "Masukkan VirusTotal API Key di sidebar kiri bawah untuk Batch Scan otomatis.")
            return
        targets = [e for e in self.persistence_entries if e["risk"] == "MENCURIGAKAN" and len(e["sha256"]) == 64 and e["vt_score"] == "-"]
        if not targets:
            messagebox.showinfo("Info", "Tidak ada entri berstatus MENCURIGAKAN yang belum dicek ke VirusTotal.")
            return

        def worker():
            for idx, e in enumerate(targets, start=1):
                self._vt_lookup_single(e, key)
                if idx < len(targets):
                    self.after(0, lambda i=idx: self.status_var.set(f"Batch VT ({i}/{len(targets)}): jeda 15 detik sesuai limit API gratis..."))
                    time.sleep(15)
            self.after(0, lambda: self.status_var.set(f"Batch Scan VirusTotal selesai ({len(targets)} file)."))
        threading.Thread(target=worker, daemon=True).start()

    def open_vt_web(self):
        e = self._selected_pers()
        if not e or len(e["sha256"]) != 64:
            messagebox.showwarning("Hash Tidak Valid", "File tidak memiliki SHA-256 valid.")
            return
        webbrowser.open(f"https://www.virustotal.com/gui/file/{e['sha256']}")

    def show_strings_popup(self):
        e = self._selected_pers()
        if not e or not os.path.isfile(e["bin_path"]):
            messagebox.showwarning("Tidak Ditemukan", "File biner tidak ditemukan di disk.")
            return
        bp = e["bin_path"]
        win = ctk.CTkToplevel(self)
        win.title(f"Ekstraktor String — {os.path.basename(bp)}")
        win.geometry("760x520")
        win.attributes("-topmost", True)
        tb = ctk.CTkTextbox(win, font=("Consolas", 11))
        tb.pack(fill="both", expand=True, padx=12, pady=12)
        tb.insert("1.0", f"Mengekstrak URL, IP, dan jalur internal dari:\n{bp}\n\nMohon tunggu...")

        def worker():
            res = extract_file_strings(bp)
            out = [f"FILE: {bp}\nSHA-256: {e['sha256']}\n"]
            out.append("=== 1. URL & DOMAIN ===")
            out.extend(res["urls"] or ["(Kosong)"])
            out.append("\n=== 2. ALAMAT IPv4 ===")
            out.extend(res["ips"] or ["(Kosong)"])
            out.append("\n=== 3. JALUR BUILD (.pdb), FILE & PERINTAH ===")
            out.extend(res["paths_cmds"] or ["(Kosong)"])
            self.after(0, lambda: self._set_textbox(tb, "\n".join(out)))
        threading.Thread(target=worker, daemon=True).start()

    def whitelist_selected_pers(self):
        e = self._selected_pers()
        if not e:
            return
        if e["sig_status"] == "Valid" and e["signer"] != "-":
            self.wl.add_publisher(e["signer"])
            msg = f"Publisher '{e['signer']}' ditambahkan ke Whitelist."
        elif len(e["sha256"]) == 64:
            self.wl.add_hash(e["sha256"], f"{e['name']} ({os.path.basename(e['bin_path'])})")
            msg = f"SHA-256 file '{e['name']}' ditambahkan ke Whitelist lokal."
        else:
            messagebox.showwarning("Tidak Bisa Whitelist", "Entri tidak memiliki publisher valid maupun SHA-256.")
            return
        for item in self.persistence_entries:
            item["risk"], item["reason"] = evaluate_persistence_risk(item, self.wl)
        self.refresh_persistence_table()
        self.refresh_whitelist_table()
        self.update_dashboard()
        messagebox.showinfo("Whitelist Diperbarui", msg)

    def open_pers_folder(self):
        e = self._selected_pers()
        if e and e["bin_path"] and os.path.exists(e["bin_path"]):
            subprocess.run(["explorer", "/select,", os.path.normpath(e["bin_path"])])
        else:
            messagebox.showwarning("Tidak Ditemukan", "Lokasi file tidak ditemukan di disk.")

    def quarantine_selected_pers(self):
        e = self._selected_pers()
        if not e:
            return
        bp = e["bin_path"]
        if not bp or not os.path.isfile(bp):
            messagebox.showwarning("Tidak Ditemukan", "File tidak ada di disk.")
            return
        if not messagebox.askyesno(
            "Konfirmasi Karantina",
            f"Pindahkan file berikut ke Brankas Karantina?\n(File dapat dikembalikan kapan saja jika false positive)\n\n{bp}",
        ):
            return
        ok, msg = self.qm.quarantine_path(bp, f"Persistence: {e['name']}")
        if ok:
            self.refresh_quarantine_table()
            messagebox.showinfo("Terkarantina", msg)
            self.start_full_audit()
        else:
            messagebox.showerror("Gagal Karantina", msg)

    def delete_pers_entry(self):
        e = self._selected_pers()
        if not e:
            return
        cat = e["category"]
        if cat not in ("Registry Run", "Startup Folder", "Scheduled Task"):
            messagebox.showinfo("Proteksi", f"Hapus langsung tersedia untuk Registry Run, Startup Folder, dan Scheduled Task (bukan {cat}).")
            return
        if not messagebox.askyesno("Konfirmasi Hapus", f"Yakin ingin menghapus/menonaktifkan entri:\n{e['name']} ({cat})?"):
            return
        try:
            if cat == "Registry Run":
                with winreg.OpenKey(e["reg_hive"], e["reg_subkey"], 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, e["name"])
            elif cat == "Startup Folder":
                os.remove(e["startup_file"])
            elif cat == "Scheduled Task":
                run_ps_cmd(f"Disable-ScheduledTask -TaskName '{ps_escape(e['name'])}' -TaskPath '{ps_escape(e['location'])}'")
            messagebox.showinfo("Berhasil", "Entri persistence berhasil ditangani.")
            self.start_full_audit()
        except Exception as ex:
            messagebox.showerror("Gagal", str(ex))

    # ==================== AKSI JARINGAN ====================
    def _selected_net(self) -> dict | None:
        sel = self.tree_net.selection()
        if not sel:
            messagebox.showinfo("Pilih Koneksi", "Pilih salah satu baris koneksi jaringan terlebih dahulu.")
            return None
        return self.network_entries[int(sel[0])]

    def open_abuseipdb(self):
        n = self._selected_net()
        if n and n.get("remote_ip") and n["remote_ip"] not in ("127.0.0.1", "::1"):
            webbrowser.open(f"https://www.abuseipdb.com/check/{n['remote_ip']}")
        else:
            messagebox.showinfo("Info", "Koneksi lokal tidak memiliki IP publik tujuan.")

    def open_net_folder(self):
        n = self._selected_net()
        if n and n["path"] and os.path.exists(n["path"]):
            subprocess.run(["explorer", "/select,", os.path.normpath(n["path"])])
        else:
            messagebox.showwarning("Tidak Ditemukan", "Lokasi file tidak dapat diakses.")

    def kill_net_process(self):
        n = self._selected_net()
        if not n:
            return
        if messagebox.askyesno("Kill Proses", f"Hentikan paksa '{n['proc']}' (PID {n['pid']})?"):
            try:
                psutil.Process(n["pid"]).terminate()
                self.refresh_network_only()
            except Exception as ex:
                messagebox.showerror("Gagal", str(ex))

    # ==================== AKSI FIREWALL (HAPUS / NONAKTIFKAN SEMUA STATUS) ====================
    def modify_selected_fw_rule(self, mode: str):
        sel = self.tree_fw.selection()
        if not sel or sel[0] not in self.fw_node_map:
            messagebox.showinfo("Pilih Aturan", "Pilih grup aturan atau salah satu aturan anak di dalam dropdown terlebih dahulu.")
            return
        info = self.fw_node_map[sel[0]]
        verb = "MENGHAPUS PERMANEN" if mode == "delete" else "MENONAKTIFKAN"

        if info["is_group"]:
            rules = info["rules"]
            if not messagebox.askyesno(
                "Konfirmasi Firewall",
                f"Anda memilih grup '{info['display_name']}' berisi {len(rules)} aturan.\n\nYakin ingin {verb} seluruh {len(rules)} aturan dalam grup ini?",
            ):
                return
            target_rules = rules
        else:
            r = info["rule"]
            if not messagebox.askyesno(
                "Konfirmasi Firewall",
                f"Yakin ingin {verb} aturan Firewall ini?\n\nNama: {r['DisplayName']}\nArah/Aksi: {r['Direction']} {r['Action']}\nProfil: {r['Profile']}\nPort: {r['PortInfo']}",
            ):
                return
            target_rules = [r]

        cmd_base = "Remove-NetFirewallRule" if mode == "delete" else "Disable-NetFirewallRule"
        failed = []
        for r in target_rules:
            ok, err = run_ps_cmd(f"{cmd_base} -Name '{ps_escape(r['RuleName'])}'")
            if not ok:
                failed.append(f"{r['RuleName']}: {err}")

        if failed:
            messagebox.showerror("Sebagian Gagal", "Pastikan menjalankan sebagai Administrator:\n" + "\n".join(failed[:5]))
        else:
            messagebox.showinfo("Berhasil", f"{len(target_rules)} aturan Firewall berhasil diproses ({mode}).")
            def _reload_fw():
                self.firewall_profiles, self.firewall_rules = self._scan_firewall()
                self.after(0, lambda: (self.refresh_firewall_tree(), self.update_dashboard()))
            threading.Thread(target=_reload_fw, daemon=True).start()

    def open_fw_folder(self):
        sel = self.tree_fw.selection()
        if not sel or sel[0] not in self.fw_node_map:
            return
        info = self.fw_node_map[sel[0]]
        r = info["rules"][0] if info["is_group"] else info["rule"]
        pp = r.get("ProgramPath", "")
        if pp and pp != "Any" and os.path.exists(pp):
            subprocess.run(["explorer", "/select,", os.path.normpath(pp)])
        else:
            messagebox.showinfo("Info", "Aturan ini berlaku untuk 'Any' atau file tidak ditemukan di disk.")

    def whitelist_selected_fw_publisher(self):
        sel = self.tree_fw.selection()
        if not sel or sel[0] not in self.fw_node_map:
            return
        info = self.fw_node_map[sel[0]]
        r = info["rules"][0] if info["is_group"] else info["rule"]
        if r.get("SigStatus") == "Valid" and r.get("Signer") != "-":
            self.wl.add_publisher(r["Signer"])
            for rule in self.firewall_rules:
                rule["Risk"], rule["Reason"] = evaluate_firewall_rule_risk(rule, self.wl)
            self.refresh_firewall_tree()
            self.refresh_whitelist_table()
            messagebox.showinfo("Whitelist", f"Publisher '{r['Signer']}' ditambahkan ke Whitelist.")
        else:
            messagebox.showwarning("Tidak Valid", "Aturan ini tidak memiliki tanda tangan digital Valid untuk ditambahkan sebagai Publisher resmi.")

    # ==================== AKSI AKUN & ADMIN ====================
    def _selected_user(self) -> dict | None:
        sel = self.tree_users.selection()
        if not sel:
            messagebox.showinfo("Pilih Akun", "Pilih salah satu akun pengguna terlebih dahulu.")
            return None
        return self.users_data[int(sel[0])]

    def isolate_selected_user(self):
        u = self._selected_user()
        if not u:
            return
        uname = u["name"]
        if uname.lower() == os.environ.get("USERNAME", "").lower():
            messagebox.showerror("Proteksi", "Tidak boleh menonaktifkan akun Anda sendiri yang sedang digunakan!")
            return
        if not messagebox.askyesno(
            "Isolasi Aman User",
            f"Lakukan isolasi aman pada akun '{uname}'?\n\nTindakan:\n1. Cabut dari grup Administrators & Remote Desktop Users\n2. Nonaktifkan akun (Disable-LocalUser)\n3. Folder & jejak log tetap aman untuk forensik.",
        ):
            return
        esc = ps_escape(uname)
        ps = (
            f"Remove-LocalGroupMember -Group 'Administrators' -Member '{esc}' -ErrorAction SilentlyContinue; "
            f"Remove-LocalGroupMember -Group 'Remote Desktop Users' -Member '{esc}' -ErrorAction SilentlyContinue; "
            f"Disable-LocalUser -Name '{esc}'"
        )
        ok, err = run_ps_cmd(ps)
        if ok:
            messagebox.showinfo("Berhasil Diisolasi", f"Akun '{uname}' telah dinonaktifkan dan dicabut hak Admin-nya.")
            self.users_data = self._scan_users()
            self.refresh_users_table()
            self.update_dashboard()
        else:
            messagebox.showerror("Gagal", f"Pastikan berjalan sebagai Administrator:\n{err}")

    def remove_selected_user(self):
        u = self._selected_user()
        if not u:
            return
        uname = u["name"]
        if uname.lower() in BUILTIN_WINDOWS_USERS or uname.lower() == os.environ.get("USERNAME", "").lower():
            messagebox.showerror("Proteksi Sistem", f"Akun '{uname}' adalah akun bawaan Windows atau akun aktif Anda dan tidak boleh dihapus!")
            return
        if not messagebox.askyesno(
            "PERINGATAN: Hapus User Permanen",
            f"Anda yakin ingin MENGHAPUS PERMANEN akun '{uname}' dari Windows?\n\n"
            "Saran: Gunakan 'Isolasi Aman' terlebih dahulu jika ingin memeriksa bukti forensik. Lanjut hapus permanen?",
        ):
            return
        esc = ps_escape(uname)
        ps = (
            f"Remove-LocalGroupMember -Group 'Administrators' -Member '{esc}' -ErrorAction SilentlyContinue; "
            f"Disable-LocalUser -Name '{esc}' -ErrorAction SilentlyContinue; "
            f"Remove-LocalUser -Name '{esc}'"
        )
        ok, err = run_ps_cmd(ps)
        if ok:
            messagebox.showinfo("User Dihapus", f"Akun '{uname}' telah dihapus permanen dari sistem.")
            self.users_data = self._scan_users()
            self.refresh_users_table()
            self.update_dashboard()
        else:
            messagebox.showerror("Gagal Menghapus User", f"Pastikan aplikasi berjalan sebagai Administrator:\n{err}")

    # ==================== AKSI FILE HOSTS ====================
    def _backup_hosts(self):
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(hosts_path, os.path.join(BACKUP_DIR, f"hosts_backup_{ts}.txt"))

    def delete_selected_host_entry(self):
        sel = self.tree_hosts.selection()
        if not sel:
            messagebox.showinfo("Pilih Baris", "Pilih salah satu baris entri file hosts terlebih dahulu.")
            return
        h = self.hosts_data[int(sel[0])]
        if not messagebox.askyesno(
            "Konfirmasi Hapus Entri Hosts",
            f"Hapus baris #{h['line_no']} dari file hosts dan jalankan ipconfig /flushdns?\n\n{h['ip']}   {h['domain']}",
        ):
            return
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
        try:
            self._backup_hosts()
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            new_lines = [ln for idx, ln in enumerate(lines, start=1) if idx != h["line_no"]]
            with open(hosts_path, "w", encoding="utf-8") as f:
                f.writelines(new_lines)
            run_ps_cmd("ipconfig /flushdns")
            self.hosts_data = self._scan_hosts()
            self.refresh_hosts_table()
            self.update_dashboard()
            messagebox.showinfo("Berhasil", "Entri dihapus, backup disimpan di folder backups, dan cache DNS dibersihkan.")
        except Exception as ex:
            messagebox.showerror("Gagal", f"Gagal mengubah file hosts (butuh hak Admin):\n{ex}")

    def clear_all_hosts_entries(self):
        if not self.hosts_data:
            messagebox.showinfo("Info", "File hosts sudah bersih.")
            return
        if not messagebox.askyesno(
            "Bersihkan File Hosts",
            f"Hapus seluruh {len(self.hosts_data)} entri aktif non-komentar dari file hosts?\n(Backup otomatis akan dibuat terlebih dahulu)",
        ):
            return
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
        try:
            self._backup_hosts()
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            clean_lines = [ln for ln in lines if not ln.strip() or ln.strip().startswith("#")]
            with open(hosts_path, "w", encoding="utf-8") as f:
                f.writelines(clean_lines)
            run_ps_cmd("ipconfig /flushdns")
            self.hosts_data = self._scan_hosts()
            self.refresh_hosts_table()
            self.update_dashboard()
            messagebox.showinfo("Berhasil", "Semua entri kustom file hosts dibersihkan dan DNS cache di-flush.")
        except Exception as ex:
            messagebox.showerror("Gagal", str(ex))

    # ==================== AKSI PENGECUALIAN DEFENDER ====================
    def _selected_def(self) -> dict | None:
        sel = self.tree_def.selection()
        if not sel:
            messagebox.showinfo("Pilih Item", "Pilih salah satu baris pengecualian Defender terlebih dahulu.")
            return None
        return self.defender_exclusions[int(sel[0])]

    def _remove_defender_rule(self, d: dict) -> tuple[bool, str]:
        return run_ps_cmd(f"Remove-MpPreference -{d['key']} '{ps_escape(d['value'])}'")

    def remove_selected_defender_exclusion(self):
        d = self._selected_def()
        if not d:
            return
        if not messagebox.askyesno("Hapus Pengecualian", f"Hapus '{d['value']}' dari daftar pengecualian Microsoft Defender?"):
            return
        ok, err = self._remove_defender_rule(d)
        if ok:
            self.defender_exclusions = self._scan_defender_exclusions()
            self.refresh_defender_table()
            self.update_dashboard()
            messagebox.showinfo("Berhasil", "Pengecualian dihapus dari Microsoft Defender.")
        else:
            messagebox.showerror("Gagal", err)

    def quarantine_selected_defender_item(self):
        d = self._selected_def()
        if not d:
            return
        if d["exists"] != "Ya":
            messagebox.showwarning("Tidak Ada di Disk", "Target ini bukan file/folder yang ada di disk (misal ekstensi). Gunakan 'Hapus Pengecualian Saja'.")
            return
        if not messagebox.askyesno(
            "Karantina Target Defender",
            f"Karantina '{d['expanded']}' ke Brankas Aman sekaligus hapus dari pengecualian Defender?\n(Anda dapat mengembalikannya di tab Brankas Karantina jika false positive)",
        ):
            return
        ok, msg = self.qm.quarantine_path(d["expanded"], f"Temuan Pengecualian Defender ({d['type']})")
        if ok:
            self._remove_defender_rule(d)
            self.defender_exclusions = self._scan_defender_exclusions()
            self.refresh_defender_table()
            self.refresh_quarantine_table()
            self.update_dashboard()
            messagebox.showinfo("Berhasil Dikarantina", msg)
        else:
            messagebox.showerror("Gagal Karantina", msg)

    def auto_quarantine_defender_findings(self):
        candidates = [d for d in self.defender_exclusions if d["exists"] == "Ya"]
        if not candidates:
            messagebox.showinfo("Info", "Tidak ditemukan file/folder aktif pada pengecualian Defender untuk dikarantina.")
            return
        if not messagebox.askyesno(
            "Otomatis Karantina Temuan Defender",
            f"Ditemukan {len(candidates)} file/folder di dalam Pengecualian Microsoft Defender.\n\n"
            "Karantina otomatis semuanya ke Brankas Aman dan hapus pengecualiannya?\n"
            "(Jika ada yang false positive, Anda bisa klik 'Kembalikan File' di tab Brankas Karantina.)",
        ):
            return
        results = []
        for d in candidates:
            ok, msg = self.qm.quarantine_path(d["expanded"], f"Auto-Karantina Defender ({d['type']})")
            if ok:
                self._remove_defender_rule(d)
                results.append(f"✓ {d['value']} -> Terkarantina")
            else:
                results.append(f"✗ {d['value']} -> {msg}")
        self.defender_exclusions = self._scan_defender_exclusions()
        self.refresh_defender_table()
        self.refresh_quarantine_table()
        self.update_dashboard()
        messagebox.showinfo("Hasil Otomatis Karantina", "\n".join(results))

    def wipe_selected_defender_file(self):
        d = self._selected_def()
        if not d:
            return
        if d["exists"] != "Ya":
            messagebox.showwarning("Tidak Ada di Disk", "Target tidak ditemukan sebagai file/folder di disk.")
            return
        if not messagebox.askyesno(
            "PERINGATAN: Hapus Permanen (+ Recycle Bin)",
            f"Hapus PERMANEN '{d['expanded']}', cabut pengecualian Defender, dan bersihkan Recycle Bin?\n\n"
            "Tindakan ini TIDAK BISA dikembalikan!",
        ):
            return
        ok, msg = self.qm.secure_delete_path(d["expanded"], purge_recycle_bin=True)
        if ok:
            self._remove_defender_rule(d)
            self.defender_exclusions = self._scan_defender_exclusions()
            self.refresh_defender_table()
            self.update_dashboard()
            messagebox.showinfo("Dihapus Permanen", msg)
        else:
            messagebox.showerror("Gagal", msg)

    # ==================== AKSI BRANKAS KARANTINA & WHITELIST ====================
    def restore_selected_quarantine(self):
        sel = self.tree_quar.selection()
        if not sel:
            messagebox.showinfo("Pilih Item", "Pilih salah satu file di Brankas Karantina untuk dikembalikan.")
            return
        qid = sel[0]
        if not messagebox.askyesno("Kembalikan File (False Positive)", "Kembalikan file/folder ini ke lokasi aslinya di disk?"):
            return
        ok, msg = self.qm.restore_item(qid)
        self.refresh_quarantine_table()
        if ok:
            messagebox.showinfo("Berhasil Dikembalikan", msg)
        else:
            messagebox.showerror("Gagal", msg)

    def delete_selected_quarantine_perm(self):
        sel = self.tree_quar.selection()
        if not sel:
            messagebox.showinfo("Pilih Item", "Pilih salah satu file di Brankas Karantina untuk dihapus permanen.")
            return
        qid = sel[0]
        if not messagebox.askyesno(
            "Hapus Virus Permanen (+ Recycle Bin)",
            "Hapus permanen file dari Brankas Karantina dan bersihkan Recycle Bin agar tidak ada sisa file berbahaya?",
        ):
            return
        ok, msg = self.qm.delete_permanently(qid, purge_recycle_bin=True)
        self.refresh_quarantine_table()
        if ok:
            messagebox.showinfo("Dihapus Permanen", msg)
        else:
            messagebox.showerror("Gagal", msg)

    def manual_quarantine_file(self):
        fp = filedialog.askopenfilename(title="Pilih File Mencurigakan untuk Dikarantina")
        if not fp:
            return
        ok, msg = self.qm.quarantine_path(fp, "Karantina manual pengguna")
        self.refresh_quarantine_table()
        messagebox.showinfo("Karantina", msg) if ok else messagebox.showerror("Gagal", msg)

    def manual_wipe_file(self):
        fp = filedialog.askopenfilename(title="Pilih File Virus untuk Dihapus Permanen (+ Recycle Bin)")
        if not fp:
            return
        if not messagebox.askyesno(
            "Hapus Permanen (+ Recycle Bin)",
            f"Hapus permanen file berikut (bypass & bersihkan Recycle Bin)?\n\n{fp}",
        ):
            return
        ok, msg = self.qm.secure_delete_path(fp, purge_recycle_bin=True)
        messagebox.showinfo("Dihapus Permanen", msg) if ok else messagebox.showerror("Gagal", msg)

    def add_manual_whitelist_pub(self):
        pub = self.entry_wl_pub.get().strip()
        if not pub:
            return
        self.wl.add_publisher(pub)
        self.entry_wl_pub.delete(0, "end")
        self.refresh_whitelist_table()
        messagebox.showinfo("Whitelist", f"Publisher '{pub}' ditambahkan. Klik 'Mulai Audit Penuh' untuk evaluasi ulang.")

    def remove_selected_whitelist(self):
        sel = self.tree_wl.selection()
        if not sel:
            return
        vals = self.tree_wl.item(sel[0], "values")
        if vals[2].startswith("Bawaan"):
            messagebox.showinfo("Info", "Publisher bawaan resmi sistem tidak perlu dihapus.")
            return
        if vals[0] == "Publisher":
            self.wl.remove_publisher(vals[1])
        else:
            self.wl.remove_hash(vals[1])
        self.refresh_whitelist_table()

    # ==================== EXPORTERS & SORT ====================
    def export_csv(self):
        if not self.persistence_entries:
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile="WinGuard_v3_Persistence.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=["risk", "category", "name", "sig_status", "signer", "vt_score", "reason", "bin_path", "location", "sha256"],
                extrasaction="ignore",
            )
            writer.writeheader()
            writer.writerows(self.persistence_entries)
        self.status_var.set(f"CSV disimpan ke {path}")

    def export_html_report(self):
        path = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML", "*.html")], initialfile="WinGuard_v3_Report.html")
        if not path:
            return
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        pers_rows = "".join(
            f"<tr class='{('bad' if e['risk']=='MENCURIGAKAN' else 'warn' if e['risk']=='PERLU CEK' else 'ok')}'>"
            f"<td><b>{html.escape(e['risk'])}</b></td><td>{html.escape(e['category'])}</td><td>{html.escape(e['name'])}</td>"
            f"<td>{html.escape(e['sig_status'])}</td><td>{html.escape(e['signer'])}</td><td>{html.escape(e['reason'])}</td>"
            f"<td><code>{html.escape(e['bin_path'])}</code></td></tr>"
            for e in self.persistence_entries
        )
        user_rows = "".join(
            f"<tr class='{('bad' if u['status']=='MENCURIGAKAN' else 'warn' if u['status'] in ('ANOMALI','PERLU CEK') else 'ok')}'>"
            f"<td><b>{html.escape(u['status'])}</b></td><td>{html.escape(u['name'])}</td><td>{'Ya' if u['enabled'] else 'Tidak'}</td>"
            f"<td>{'Ya' if u['is_admin'] else 'Tidak'}</td><td>{html.escape(u['reason'])}</td></tr>"
            for u in self.users_data
        )
        doc = f"""<!DOCTYPE html><html lang="id"><head><meta charset="utf-8"><title>WinGuard v3 Security Report</title>
        <style>body{{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px;}}
        h1,h2{{color:#60a5fa;}} table{{width:100%;border-collapse:collapse;margin-bottom:24px;font-size:13px;}}
        th,td{{border:1px solid #334155;padding:7px;text-align:left;}} th{{background:#1e293b;}}
        tr.bad{{background:#450a0a;}} tr.warn{{background:#451a03;}} code{{color:#93c5fd;word-break:break-all;}}</style></head>
        <body><h1>🛡️ Laporan Audit Keamanan WinGuard v3</h1>
        <p>Waktu: <b>{now}</b> | Publisher Sync: <b>{html.escape(self.publisher_sync_status)}</b></p>
        <h2>1. Akun Lokal & Admin</h2><table><tr><th>Status</th><th>Akun</th><th>Aktif</th><th>Admin</th><th>Analisis</th></tr>{user_rows}</table>
        <h2>2. Startup & Persistence</h2><table><tr><th>Risiko</th><th>Kategori</th><th>Nama</th><th>Signature</th><th>Publisher</th><th>Analisis</th><th>Path</th></tr>{pers_rows}</table>
        </body></html>"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)
        webbrowser.open(f"file:///{os.path.abspath(path)}")

    def _sort_tree(self, tree: ttk.Treeview, col: str, reverse: bool):
        data = [(tree.set(k, col), k) for k in tree.get_children("")]
        data.sort(key=lambda t: t[0].lower(), reverse=reverse)
        for idx, (_, k) in enumerate(data):
            tree.move(k, "", idx)
        tree.heading(col, command=lambda: self._sort_tree(tree, col, not reverse))


if __name__ == "__main__":
    app = WinGuardAuditorV3()
    app.mainloop()
