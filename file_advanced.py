"""Advanced file checks for CyberShield-AI (standard library only).

Adds, on top of the basic signature/entropy scan in main.py:
- known-bad hash lookup (EICAR + optional local blocklist file)
- filename tricks (right-to-left override, lure words, trailing dots)
- embedded links extracted from the file and scored with the URL engine
- Office macros, external relationships and OLE objects
- Android APK dangerous permissions and suspicious API strings
- nested archives, path-traversal and encrypted archive entries
- Windows PE suspicious API strings, script obfuscation, polyglot files

Everything is static analysis: nothing is executed, and archive members
are only read under strict size caps.
"""

import hashlib
import io
import re
import zipfile
from pathlib import Path

from url_advanced import pure_url_checks

# EICAR anti-malware test file (harmless, industry standard).
KNOWN_BAD_SHA256 = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":
        "EICAR anti-malware test file",
}

LURE_KEYWORDS = {
    "invoice", "kyc", "salary", "bonus", "free", "prize", "winner",
    "bank", "statement", "refund", "offer", "gift", "urgent", "verify",
    "update", "payment", "challan", "notice", "admit", "result",
}

DANGEROUS_APK_PERMISSIONS = {
    "android.permission.read_sms": "reads SMS (can steal OTPs)",
    "android.permission.send_sms": "sends SMS",
    "android.permission.receive_sms": "intercepts incoming SMS",
    "android.permission.bind_accessibility_service":
        "accessibility service (can watch/control the screen)",
    "android.permission.request_install_packages": "installs other apps",
    "android.permission.system_alert_window": "draws over other apps",
    "android.permission.read_contacts": "reads contacts",
    "android.permission.read_call_log": "reads call log",
    "android.permission.record_audio": "records audio",
    "android.permission.camera": "uses camera",
    "android.permission.access_fine_location": "precise location",
    "android.permission.process_outgoing_calls": "intercepts outgoing calls",
    "android.permission.bind_device_admin": "device-admin control",
    "android.permission.query_all_packages": "sees all installed apps",
}

SUSPICIOUS_APK_STRINGS = {
    "dexclassloader": "loads code dynamically (DexClassLoader)",
    "sendtextmessage": "sends SMS from code",
    "accessibilityservice": "accessibility-service code",
    "getdeviceid": "reads device IMEI/ID",
    "runtime.exec": "runs shell commands",
    "su -c": "requests root shell",
}

SUSPICIOUS_PE_APIS = {
    "virtualallocex": "injects code into other processes (VirtualAllocEx)",
    "writeprocessmemory": "writes into other processes (WriteProcessMemory)",
    "createremotethread": "starts code in other processes (CreateRemoteThread)",
    "urldownloadtofile": "downloads files from the internet (URLDownloadToFile)",
    "shellexecute": "launches programs (ShellExecute)",
    "winexec": "launches programs (WinExec)",
    "isdebuggerpresent": "checks for debuggers (anti-analysis)",
    "setwindowshookex": "installs keyboard/message hooks (SetWindowsHookEx)",
    "getasynckeystate": "reads keystrokes (GetAsyncKeyState)",
    "internetopen": "opens internet connections (InternetOpen)",
}

_URL_RE = re.compile(
    r"https?://[^\s\"'<>()\[\]{}|\\^`]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")


def _strings(content, limit=4 * 1024 * 1024):
    """Printable ASCII + UTF-16LE text from binary content."""
    sample = content[:limit]
    ascii_text = sample.decode("utf-8", errors="ignore")
    utf16_text = sample.decode("utf-16-le", errors="ignore")
    return ascii_text, utf16_text


def extract_embedded_links(content, cap=50):
    ascii_text, utf16_text = _strings(content)
    links = []
    seen = set()
    for text in (ascii_text, utf16_text):
        for match in _URL_RE.findall(text):
            cleaned = match.rstrip(".,;:!?\"')]")
            if cleaned not in seen:
                seen.add(cleaned)
                links.append(cleaned)
            if len(links) >= cap:
                return links
    return links


def check_embedded_links(content):
    points, reasons, details = 0, [], {}
    links = extract_embedded_links(content)
    details["embedded_links"] = links[:20]
    details["embedded_link_count"] = len(links)
    worst = []
    for link in links:
        link_points, link_reasons, link_details = pure_url_checks(link)
        if link_points >= 20:
            worst.append({"url": link, "points": link_points,
                          "reasons": link_reasons})
    if worst:
        worst.sort(key=lambda item: -item["points"])
        details["suspicious_embedded_links"] = worst[:5]
        # A brand-impersonating link inside a file is the attack itself,
        # so it must reach at least MEDIUM on its own, not stay green.
        points += 45 if worst[0]["points"] >= 30 else 30
        reasons.append(
            "File contains a suspicious link: " + worst[0]["url"][:120])
    return points, reasons, details


def check_filename(file_name):
    points, reasons, details = 0, [], {}
    name = file_name or ""
    if "\u202e" in name or "\u202d" in name:
        points += 30
        reasons.append(
            "Filename uses a right-to-left override character to hide "
            "its real extension")
        details["rtlo_filename"] = True
    if name != name.strip() or name.endswith("."):
        points += 10
        reasons.append("Filename has trailing spaces/dots (extension hiding)")
    lowered = name.lower()
    lure_hits = [word for word in LURE_KEYWORDS if word in lowered]
    risky_ext = lowered.rsplit(".", 1)[-1] in {
        "exe", "apk", "bat", "cmd", "scr", "ps1", "vbs", "js", "jar",
        "msi", "com", "dll", "hta", "lnk",
    }
    if lure_hits and risky_ext:
        points += 12
        reasons.append(
            "Lure filename ('%s') on an executable-type file"
            % "', '".join(sorted(lure_hits)[:3]))
        details["lure_keywords"] = sorted(lure_hits)
    return points, reasons, details


def check_known_bad_hash(content, blocklist_path=None):
    sha256 = hashlib.sha256(content).hexdigest()
    known = dict(KNOWN_BAD_SHA256)
    path = Path(blocklist_path) if blocklist_path else (
        Path(__file__).resolve().parent / "known_bad_hashes.txt")
    try:
        if path.is_file():
            for line in path.read_text(errors="ignore").splitlines():
                value = line.strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", value):
                    known.setdefault(value, "listed in local blocklist")
    except OSError:
        pass
    if sha256 in known:
        return 60, [f"File hash matches a known-bad file ({known[sha256]})"], \
            {"known_bad_hash": known[sha256]}
    return 0, [], {}


def _zip_members(content):
    try:
        return zipfile.ZipFile(io.BytesIO(content))
    except (zipfile.BadZipFile, RuntimeError):
        return None


def _read_member(archive, info, cap=2 * 1024 * 1024):
    if info.file_size > cap:
        return b""
    try:
        return archive.read(info.filename)[:cap]
    except Exception:
        return b""


def check_office_macros(archive):
    points, reasons, details = 0, [], {}
    names = [info.filename.lower() for info in archive.infolist()]
    macro_members = [n for n in names
                     if "vbaproject" in n or "/macros/" in n
                     or n.endswith(".bin") and "vba" in n]
    if macro_members:
        points += 30
        reasons.append("Office file contains macros (VBA) that can run code")
        details["macro_members"] = macro_members[:5]
    if any("oleobject" in n or "/embeddings/" in n for n in names):
        points += 18
        reasons.append("Office file embeds an OLE object / embedded file")
        details["embedded_ole"] = True
    external_targets = []
    for info in archive.infolist():
        if info.filename.lower().endswith(".rels"):
            rels = _read_member(archive, info, cap=512 * 1024) \
                .decode("utf-8", errors="ignore")
            if 'TargetMode="External"' in rels:
                external_targets.extend(
                    re.findall(r'Target="(https?://[^"]+)"', rels))
    if external_targets:
        points += 18
        reasons.append(
            "Document loads external content from: "
            + external_targets[0][:120])
        details["external_relationship_targets"] = external_targets[:5]
    return points, reasons, details


def check_apk(archive, content):
    points, reasons, details = 0, [], {}
    names = [info.filename for info in archive.infolist()]
    is_apk = "AndroidManifest.xml" in names and any(
        re.fullmatch(r"classes\d*\.dex", n) for n in names)
    if not is_apk:
        return 0, [], {}
    details["is_apk"] = True
    manifest = b""
    for info in archive.infolist():
        if info.filename == "AndroidManifest.xml":
            manifest = _read_member(archive, info)
    ascii_text, utf16_text = _strings(manifest, limit=len(manifest) or 1)
    haystack = (ascii_text + "\n" + utf16_text).lower()
    found = []
    for permission, description in DANGEROUS_APK_PERMISSIONS.items():
        if permission in haystack:
            found.append({"permission": permission, "risk": description})
    if found:
        details["dangerous_permissions"] = found
        points += min(10 + len(found) * 6, 40)
        reasons.append(
            "App requests dangerous permissions: "
            + ", ".join(item["risk"] for item in found[:4]))
    dex_text = ""
    for info in archive.infolist():
        if re.fullmatch(r"classes\d*\.dex", info.filename):
            dex_text += _read_member(
                archive, info, cap=4 * 1024 * 1024) \
                .decode("utf-8", errors="ignore").lower()
    api_hits = [desc for needle, desc in SUSPICIOUS_APK_STRINGS.items()
                if needle in dex_text]
    if api_hits:
        points += min(len(api_hits) * 8, 24)
        reasons.append("App code shows risky behaviour: "
                       + "; ".join(api_hits[:3]))
        details["suspicious_api_strings"] = api_hits
    return points, reasons, details


def check_archive_structure(archive, depth=0):
    points, reasons, details = 0, [], {}
    traversal, encrypted, nested = [], [], []
    dangerous_ext = {".exe", ".bat", ".cmd", ".scr", ".msi", ".ps1",
                     ".vbs", ".js", ".jar", ".dll", ".com", ".apk", ".hta"}
    for info in archive.infolist()[:2000]:
        name = info.filename
        if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
            traversal.append(name)
        if info.flag_bits & 0x1:
            encrypted.append(name)
        lowered = name.lower()
        if depth < 2 and lowered.endswith((".zip", ".jar", ".apk")) \
                and 0 < info.file_size <= 10 * 1024 * 1024:
            inner = _read_member(archive, info, cap=10 * 1024 * 1024)
            inner_archive = _zip_members(inner) if inner else None
            if inner_archive is not None:
                nested.append(name)
                inner_dangerous = [
                    member.filename for member in inner_archive.infolist()
                    if "." + member.filename.lower().rsplit(".", 1)[-1]
                    in dangerous_ext
                ]
                if inner_dangerous:
                    points += 20
                    reasons.append(
                        f"Nested archive {name} hides executable files: "
                        + ", ".join(inner_dangerous[:3]))
                    details.setdefault("nested_dangerous_files", []) \
                        .extend(inner_dangerous[:5])
    if traversal:
        points += 20
        reasons.append("Archive contains path-traversal entries "
                       "(files that write outside the folder)")
        details["path_traversal_entries"] = traversal[:5]
    if encrypted:
        points += 10
        reasons.append("Archive is password-encrypted, so its contents "
                       "cannot be fully scanned")
        details["encrypted_entries"] = len(encrypted)
    if nested:
        details["nested_archives"] = nested[:5]
        if not any("Nested archive" in r for r in reasons):
            points += 6
            reasons.append("Archive contains another archive inside it")
    return points, reasons, details


def check_pe_apis(content):
    if not content.startswith(b"MZ"):
        return 0, [], {}
    ascii_text, utf16_text = _strings(content)
    haystack = (ascii_text + "\n" + utf16_text).lower()
    hits = [desc for needle, desc in SUSPICIOUS_PE_APIS.items()
            if needle in haystack]
    if not hits:
        return 0, [], {}
    points = min(8 + len(hits) * 6, 32)
    return points, ["Executable uses risky Windows APIs: "
                    + "; ".join(hits[:3])], {"suspicious_pe_apis": hits}


def check_obfuscation(content, file_name):
    points, reasons, details = 0, [], {}
    ext = (file_name or "").lower().rsplit(".", 1)[-1]
    if ext not in {"js", "vbs", "ps1", "bat", "cmd", "hta", "py", "php"}:
        return 0, [], {}
    text = content[:1024 * 1024].decode("utf-8", errors="ignore")
    long_blobs = re.findall(r"[A-Za-z0-9+/=]{200,}", text)
    hex_escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}", text))
    chr_calls = len(re.findall(r"\bchr\s*\(", text, re.IGNORECASE))
    if long_blobs:
        points += 14
        reasons.append("Script hides a long encoded (base64-like) payload")
        details["encoded_payloads"] = len(long_blobs)
    if hex_escapes >= 30:
        points += 12
        reasons.append("Script is heavily hex-escaped (obfuscated)")
    if chr_calls >= 15:
        points += 10
        reasons.append("Script builds text character-by-character (obfuscation)")
    return min(points, 30), reasons, details


def check_polyglot(content, file_name):
    """Executable/archive signatures hidden inside a document or image."""
    ext = (file_name or "").lower().rsplit(".", 1)[-1]
    if ext not in {"jpg", "jpeg", "png", "gif", "pdf", "txt", "docx",
                   "xlsx", "pptx"}:
        return 0, [], {}
    body = content[64:4 * 1024 * 1024]
    hidden = []
    if b"MZ\x90\x00" in body:
        hidden.append("Windows executable")
    if b"\x7fELF" in body:
        hidden.append("Linux executable")
    if ext in {"jpg", "jpeg", "png", "gif", "txt"} and b"PK\x03\x04" in body:
        hidden.append("ZIP archive")
    if not hidden:
        return 0, [], {}
    return 25, [f"File hides a {hidden[0]} inside a .{ext} file"], \
        {"hidden_content": hidden}


def advanced_file_analysis(content, file_name):
    """Full advanced pass. Returns points (0-70), reasons, details."""
    points, reasons, details = 0, [], {}

    def absorb(result):
        nonlocal points
        result_points, result_reasons, result_details = result
        points += result_points
        for reason in result_reasons:
            if reason not in reasons:
                reasons.append(reason)
        details.update({k: v for k, v in result_details.items()
                        if k not in details})

    absorb(check_known_bad_hash(content))
    absorb(check_filename(file_name))
    absorb(check_embedded_links(content))
    absorb(check_pe_apis(content))
    absorb(check_obfuscation(content, file_name))
    absorb(check_polyglot(content, file_name))

    archive = _zip_members(content) if content.startswith(b"PK\x03\x04") else None
    if archive is not None:
        absorb(check_office_macros(archive))
        absorb(check_apk(archive, content))
        absorb(check_archive_structure(archive))

    # Legacy Office (OLE/CFB) documents can carry macros too.
    if content.startswith(b"\xd0\xcf\x11\xe0"):
        ascii_text, utf16_text = _strings(content)
        haystack = (ascii_text + utf16_text).lower()
        if "vba" in haystack or "macro" in haystack or "autoopen" in haystack:
            points += 25
            reasons.append("Legacy Office document contains macros")
            details["legacy_office_macro"] = True

    return min(points, 70), reasons, details
