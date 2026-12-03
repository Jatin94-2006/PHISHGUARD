"""
Modular security analyzers for PhishGuard:
1. Deep Attachment & File Scanner (PDF, DOCX/XLSX/XLSM, ZIP, EXE, magic-byte & entropy)
2. QR Code Image Scanner (OpenCV + Pillow decoding, URL/redirect chain inspection)
3. Standalone SSL/TLS Certificate Analyzer (expiry, self-signed, SAN mismatch, TLS version)
4. Domain & IP Reputation Checker (DNS A/MX/TXT/SPF/DMARC, WHOIS age, typosquatting, GeoIP/ASN)
5. Android APK Analyzer (permissions, tracker SDKs, suspicious network/code indicators)
"""

import difflib
import hashlib
import io
import ipaddress
import math
import re
import socket
import ssl
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

import database
import security

try:
    import qr_decoder
    QR_DECODER_AVAILABLE = True
except ImportError:
    QR_DECODER_AVAILABLE = False

try:
    import cv2
    import numpy as np
    from PIL import Image
    CV2_QR_AVAILABLE = True
except Exception:
    CV2_QR_AVAILABLE = False

# ==========================================
# Shared Constants & Helpers
# ==========================================

MAGIC_SIGNATURES = [
    (b"%PDF-", "pdf", "PDF Document"),
    (b"MZ", "executable", "Windows PE/MZ Executable"),
    (b"\x7fELF", "executable", "Linux ELF Executable"),
    (b"\xca\xfe\xba\xbe", "executable", "Mach-O / Java Class Binary"),
    (b"\xcf\xfa\xed\xfe", "executable", "Mach-O 64-bit Binary"),
    (b"PK\x03\x04", "zip_container", "ZIP / OOXML / APK Archive"),
    (b"PK\x05\x06", "zip_container", "ZIP Empty Archive"),
    (b"Rar!\x1a\x07", "archive", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "archive", "7-Zip Archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2", "Microsoft OLE2 Compound Document"),
    (b"\x89PNG\r\n\x1a\n", "image", "PNG Image"),
    (b"\xff\xd8\xff", "image", "JPEG Image"),
    (b"GIF87a", "image", "GIF Image"),
    (b"GIF89a", "image", "GIF Image"),
    (b"\x1f\x8b\x08", "archive", "GZIP Archive"),
]

EXTENSION_FAMILY_MAP = {
    ".pdf": "pdf",
    ".exe": "executable", ".dll": "executable", ".scr": "executable", ".com": "executable",
    ".pif": "executable", ".cpl": "executable", ".msi": "executable", ".bat": "script",
    ".cmd": "script", ".vbs": "script", ".js": "script", ".jse": "script",
    ".ps1": "script", ".hta": "script", ".wsf": "script", ".wsh": "script",
    ".zip": "zip_container", ".jar": "zip_container", ".apk": "zip_container",
    ".docx": "zip_container", ".docm": "zip_container", ".xlsx": "zip_container",
    ".xlsm": "zip_container", ".pptx": "zip_container", ".pptm": "zip_container",
    ".doc": "ole2", ".xls": "ole2", ".ppt": "ole2",
    ".rar": "archive", ".7z": "archive", ".gz": "archive", ".tar": "archive",
    ".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image", ".webp": "image",
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".com", ".pif", ".hta", ".cpl", ".msi", ".dll", ".jar", ".lnk",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam"}

KNOWN_BRANDS = [
    "google", "microsoft", "paypal", "amazon", "apple", "netflix",
    "github", "bankofamerica", "chase", "wellsfargo", "facebook",
    "instagram", "linkedin", "dropbox", "adobe", "yahoo", "outlook",
]

DANGEROUS_ANDROID_PERMISSIONS = {
    "android.permission.READ_SMS": ("High", "Can read incoming SMS/OTP verification messages."),
    "android.permission.RECEIVE_SMS": ("High", "Can intercept incoming SMS messages silently."),
    "android.permission.SEND_SMS": ("High", "Can send premium or phishing SMS without user interaction."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("Critical", "Can read screen content and simulate taps (overlay/banking trojan vector)."),
    "android.permission.SYSTEM_ALERT_WINDOW": ("High", "Can draw fake login overlays over legitimate apps."),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("High", "Can silently prompt installation of secondary malicious APKs."),
    "android.permission.READ_CONTACTS": ("Medium", "Harvests user contact list for worm/spam propagation."),
    "android.permission.READ_CALL_LOG": ("Medium", "Reads call history metadata."),
    "android.permission.RECORD_AUDIO": ("High", "Can record microphone audio."),
    "android.permission.CAMERA": ("Medium", "Can access device camera."),
    "android.permission.ACCESS_FINE_LOCATION": ("Medium", "Tracks precise GPS coordinates."),
    "android.permission.WRITE_SETTINGS": ("Medium", "Can modify device system settings."),
}

TRACKER_SIGNATURES = [
    ("com.appsflyer", "AppsFlyer Analytics"),
    ("com.adjust.sdk", "Adjust Attribution Tracker"),
    ("io.branch", "Branch.io Deep Link Tracker"),
    ("com.facebook.appevents", "Meta/Facebook AppEvents Tracker"),
    ("com.google.android.gms.ads", "Google AdMob / DoubleClick"),
    ("com.inmobi", "InMobi Ad Tracker"),
    ("com.flurry", "Flurry Analytics"),
    ("com.mixpanel", "Mixpanel Behavioral Tracker"),
    ("com.onesignal", "OneSignal Push Tracker"),
]


def compute_byte_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0 bits/byte) of raw file bytes."""
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def compute_file_hashes(data: bytes) -> dict:
    """Compute SHA-256 and MD5 hashes for file bytes."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def detect_magic_type(data: bytes) -> tuple:
    """Return (family, description) from file magic bytes."""
    if not data:
        return ("empty", "Empty File")
    for sig, family, desc in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return (family, desc)
    # Check if text-like
    sample = data[:1024]
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / max(len(sample), 1) > 0.85:
        return ("text", "Plain Text / Script")
    return ("unknown", "Unknown Binary Format")


def _tier_verdict(score: int, safe_msg: str, susp_msg: str, dang_msg: str) -> tuple:
    score = int(min(max(score, 0), 100))
    if score <= 25:
        return score, "Safe", safe_msg
    if score <= 65:
        return score, "Suspicious", susp_msg
    return score, "Dangerous", dang_msg


# ==========================================
# 1. Deep Attachment & File Scanner
# ==========================================

def _inspect_pdf_bytes(data: bytes) -> tuple:
    """Inspect PDF binary and decompressed object streams for active threats."""
    score = 0
    factors = []
    search_blobs = [data]

    # Decompress FlateDecode streams safely (bounded)
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        raw_stream = match.group(1)[:262144]
        try:
            search_blobs.append(zlib.decompress(raw_stream))
        except Exception:
            pass

    combined = b"\n".join(search_blobs)

    pdf_indicators = [
        (rb"/JavaScript\b|/JS\b", 35, "PDF Embedded JavaScript", "PDF contains /JavaScript or /JS action objects that can execute scripts on open."),
        (rb"/OpenAction\b|/AA\b", 25, "PDF Auto-Execution Trigger", "PDF defines /OpenAction or /AA automatic trigger upon opening."),
        (rb"/Launch\b", 40, "PDF External Launch Action", "PDF contains /Launch command capable of spawning external OS executables."),
        (rb"/EmbeddedFile\b|/RichMedia\b", 20, "PDF Embedded Payload", "PDF embeds hidden files or RichMedia objects inside the document."),
        (rb"/SubmitForm\b|/GoToR\b", 25, "PDF Remote Action", "PDF contains /SubmitForm or /GoToR external form submission / redirect."),
    ]

    for pattern, pts, label, desc in pdf_indicators:
        if re.search(pattern, combined):
            score += pts
            factors.append({"label": label, "text": desc, "safe": False})

    uris = re.findall(rb"/URI\s*\((https?://[^)\s]{4,200})\)", combined)
    decoded_uris = list({u.decode("utf-8", errors="ignore") for u in uris})
    if decoded_uris:
        susp_uris = [u for u in decoded_uris if any(k in u.lower() for k in ["login", "verify", "update", ".xyz", ".top", "bit.ly"])]
        if susp_uris:
            score += 25
            factors.append({"label": "PDF Embedded URLs", "text": f"Suspicious embedded PDF URI(s) found: {susp_uris[:3]}", "safe": False})
        else:
            factors.append({"label": "PDF Embedded URLs", "text": f"Found {len(decoded_uris)} URI link(s) in PDF; no suspicious patterns flagged.", "safe": True})

    if score == 0:
        factors.append({"label": "PDF Structure Audit", "text": "No embedded JavaScript, Launch actions, or auto-execute triggers found in PDF.", "safe": True})

    return score, factors


def _inspect_zip_and_office(data: bytes, ext: str) -> tuple:
    """Inspect ZIP archives and OOXML documents (DOCX/XLSX/XLSM/DOCM/PPTX)."""
    score = 0
    factors = []
    contained_files = []

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            total_uncompressed = 0
            total_compressed = 0
            encrypted_entries = []
            dangerous_entries = []
            traversal_entries = []
            has_vba_macro = False
            external_rels = []

            for info in infos[:300]:
                name = info.filename
                contained_files.append(name)
                total_uncompressed += info.file_size
                total_compressed += max(info.compress_size, 1)

                if info.flag_bits & 0x1:
                    encrypted_entries.append(name)
                if ".." in name or name.startswith("/") or name.startswith("\\"):
                    traversal_entries.append(name)

                lower_name = name.lower()
                if any(lower_name.endswith(d_ext) for d_ext in DANGEROUS_EXTENSIONS | MACRO_EXTENSIONS):
                    dangerous_entries.append(name)
                if "vbaproject.bin" in lower_name or "activex" in lower_name:
                    has_vba_macro = True

                # Check OOXML external template injection in .rels files
                if lower_name.endswith(".rels") and not (info.flag_bits & 0x1) and info.file_size < 524288:
                    try:
                        rels_bytes = zf.read(info)
                        if b'TargetMode="External"' in rels_bytes or b"TargetMode='External'" in rels_bytes:
                            urls = re.findall(rb'Target=["\'](https?://[^"\']+)["\']', rels_bytes)
                            external_rels.extend([u.decode("utf-8", errors="ignore") for u in urls])
                    except Exception:
                        pass

            if encrypted_entries:
                score += 40
                factors.append({
                    "label": "Password-Protected Archive",
                    "text": f"Archive contains {len(encrypted_entries)} encrypted/password-protected entry(s) ({encrypted_entries[:3]}), which evades gateway AV scanning.",
                    "safe": False,
                })

            if dangerous_entries:
                score += 45
                factors.append({
                    "label": "Nested Executable / Macro Payload",
                    "text": f"Dangerous nested file(s) inside archive: {dangerous_entries[:5]}",
                    "safe": False,
                })

            if traversal_entries:
                score += 40
                factors.append({
                    "label": "Zip-Slip Path Traversal",
                    "text": f"Archive contains unsafe path traversal entries: {traversal_entries[:3]}",
                    "safe": False,
                })

            if has_vba_macro:
                score += 45
                factors.append({
                    "label": "Office VBA Macro Detected",
                    "text": "Embedded vbaProject.bin / ActiveX macro payload detected inside Office document.",
                    "safe": False,
                })

            if external_rels:
                score += 35
                factors.append({
                    "label": "External Template Injection",
                    "text": f"Document references remote external relationship(s): {external_rels[:3]}",
                    "safe": False,
                })

            if total_compressed > 0 and (total_uncompressed / total_compressed) > 100 and total_uncompressed > 10_000_000:
                score += 45
                factors.append({
                    "label": "Archive Compression Anomaly",
                    "text": f"Extreme compression ratio ({total_uncompressed // total_compressed}:1) indicates potential Zip Bomb.",
                    "safe": False,
                })

            if score == 0:
                factors.append({
                    "label": "Archive & Document Structure",
                    "text": f"Inspected {len(infos)} archive entry(s). No encrypted entries, macros, or nested executables detected.",
                    "safe": True,
                })

            return score, factors, contained_files[:25]
    except zipfile.BadZipFile:
        score += 30
        factors.append({"label": "Malformed Archive", "text": "File uses ZIP signature/extension but archive directory is corrupted or tampered.", "safe": False})
        return score, factors, []


def scan_file_bytes(file_bytes: bytes, filename: str = "uploaded_file") -> dict:
    """Deep inspection of uploaded files and email attachments."""
    if not file_bytes:
        return {
            "score": 0, "status": "Safe", "verdict": "Empty file provided.",
            "factors": [], "filename": filename, "size_bytes": 0,
            "entropy": 0.0, "hashes": compute_file_hashes(b""), "magic_type": "Empty",
        }

    score = 0
    factors = []
    fn_clean = (filename or "unnamed_file").strip()
    fn_lower = fn_clean.lower()
    parts = fn_lower.split(".")
    ext = f".{parts[-1]}" if len(parts) > 1 else ""

    hashes = compute_file_hashes(file_bytes)
    entropy = compute_byte_entropy(file_bytes[:524288])
    magic_family, magic_desc = detect_magic_type(file_bytes)

    # 1. Threat Intelligence Hash Check
    if hashes["sha256"] in security.KNOWN_THREAT_FEEDS_HASHES:
        feed = security.KNOWN_THREAT_FEEDS_HASHES[hashes["sha256"]]
        score += 80
        factors.append({"label": "Hash Reputation Feed", "text": f"SHA-256 matches known malware feed: {feed}.", "safe": False})
    else:
        factors.append({"label": "Hash Reputation Feed", "text": f"SHA-256 ({hashes['sha256'][:16]}...) not flagged in local threat hash pool.", "safe": True})

    # 2. Double-extension & Extension checks
    if len(parts) > 2:
        last_ext = "." + parts[-1]
        prev_ext = "." + parts[-2]
        if last_ext in DANGEROUS_EXTENSIONS or last_ext in MACRO_EXTENSIONS:
            score += 55
            factors.append({
                "label": "Double Extension Spoofing",
                "text": f"Filename '{fn_clean}' uses deceptive double extension ('{prev_ext}{last_ext}') to disguise an executable/macro.",
                "safe": False,
            })

    if ext in DANGEROUS_EXTENSIONS:
        score += 50
        factors.append({"label": "Dangerous File Type", "text": f"Executable/script extension '{ext}' poses high execution risk.", "safe": False})
    elif ext in MACRO_EXTENSIONS:
        score += 30
        factors.append({"label": "Macro-Enabled Office Format", "text": f"Extension '{ext}' supports embedded VBA macros.", "safe": False})

    # 3. Magic-Byte vs Declared Extension Mismatch
    expected_family = EXTENSION_FAMILY_MAP.get(ext)
    if expected_family and magic_family != "unknown":
        if expected_family != magic_family:
            # Allow text scripts declared as .js/.vbs/.ps1/.bat
            if not (expected_family == "script" and magic_family == "text"):
                score += 55
                factors.append({
                    "label": "File Type Mismatch",
                    "text": f"Extension '{ext}' does not match true file header ({magic_desc}). Potential masquerading payload.",
                    "safe": False,
                })
        else:
            factors.append({"label": "Magic-Byte Verification", "text": f"File header matches declared type ({magic_desc}).", "safe": True})
    elif magic_family == "executable":
        score += 55
        factors.append({"label": "Binary Executable Header", "text": f"File header identifies binary executable ({magic_desc}).", "safe": False})

    # 4. Entropy Analysis
    compressed_families = {"zip_container", "archive", "image", "pdf"}
    if entropy > 7.2 and magic_family not in compressed_families:
        score += 25
        factors.append({
            "label": "High Entropy Payload",
            "text": f"Shannon entropy is {entropy:.2f} bits/byte (>7.2), indicating packed, obfuscated, or encrypted binary payload.",
            "safe": False,
        })
    else:
        factors.append({"label": "Entropy Analysis", "text": f"Byte entropy measured at {entropy:.2f} bits/byte.", "safe": True})

    # 5. Format-specific deep analysis
    contained_files = []
    if magic_family == "pdf" or ext == ".pdf":
        pdf_score, pdf_factors = _inspect_pdf_bytes(file_bytes)
        score += pdf_score
        factors.extend(pdf_factors)
    elif magic_family == "zip_container" or ext in {".zip", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".jar"}:
        zip_score, zip_factors, contained_files = _inspect_zip_and_office(file_bytes, ext)
        score += zip_score
        factors.extend(zip_factors)
    elif magic_family == "ole2" or ext in {".doc", ".xls", ".ppt"}:
        if b"VBA" in file_bytes or b"Macros" in file_bytes or b"_VBA_PROJECT" in file_bytes:
            score += 45
            factors.append({"label": "Legacy OLE2 Macro Detected", "text": "Legacy Office OLE2 binary contains VBA macro storage streams.", "safe": False})
        else:
            factors.append({"label": "OLE2 Document Audit", "text": "No VBA macro storage signatures found in legacy Office document.", "safe": True})

    final_score, status, verdict = _tier_verdict(
        score,
        f"File '{fn_clean}' appears clean with no active malware or macro indicators.",
        f"Caution: '{fn_clean}' contains suspicious structural or archive indicators.",
        f"High Risk! '{fn_clean}' exhibits malicious payload, macro, or spoofing signatures.",
    )

    return {
        "score": final_score,
        "status": status,
        "verdict": verdict,
        "factors": factors,
        "filename": fn_clean,
        "size_bytes": len(file_bytes),
        "entropy": entropy,
        "magic_type": magic_desc,
        "hashes": hashes,
        "hash": hashes["sha256"],
        "contained_files": contained_files,
        "ml_confidence": round(min(84.0 + abs(final_score - 50) * 0.3, 99.2), 1),
    }


# ==========================================
# 2. QR Code Scanner
# ==========================================

def _trace_redirect_chain(url: str, max_hops: int = 6) -> list:
    """Trace HTTP redirects step-by-step without automatically following blindly."""
    chain = []
    current = url
    headers = {"User-Agent": "Mozilla/5.0 (PhishGuard-Scanner/2.4)"}
    for _ in range(max_hops):
        try:
            resp = requests.get(current, headers=headers, timeout=2.5, allow_redirects=False)
            chain.append({"url": current, "status_code": resp.status_code})
            if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                loc = resp.headers["Location"]
                if loc.startswith("/"):
                    parsed = urlparse(current)
                    loc = f"{parsed.scheme}://{parsed.netloc}{loc}"
                current = loc
            else:
                break
        except Exception as exc:
            chain.append({"url": current, "status_code": None, "error": str(exc)[:60]})
            break
    return chain


def _decode_qr_payloads(image_bytes: bytes) -> list:
    """Decode QR code payloads from image bytes using pure-Python decoder or OpenCV."""
    if CV2_QR_AVAILABLE:
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        arr = np.array(img)
        bgr = arr[:, :, ::-1].copy()
        detector = cv2.QRCodeDetector()
        payloads = []
        try:
            ok, decoded_info, _, _ = detector.detectAndDecodeMulti(bgr)
            if ok and decoded_info:
                payloads.extend([p for p in decoded_info if p])
        except Exception:
            pass
        if not payloads:
            val, _, _ = detector.detectAndDecode(bgr)
            if val:
                payloads.append(val)
        if payloads:
            return list(dict.fromkeys(payloads))

    if QR_DECODER_AVAILABLE:
        return qr_decoder.decode_qr_bytes(image_bytes)

    raise RuntimeError("No QR decoding backend available.")


def scan_qr_image_bytes(image_bytes: bytes, filename: str = "qr.png", url_scanner_fn=None) -> dict:
    """Decode QR image, trace redirects, and evaluate extracted URLs/schemes."""
    if not image_bytes:
        return {"success": False, "error": "Empty image uploaded."}

    try:
        payloads = _decode_qr_payloads(image_bytes)
    except Exception as exc:
        return {"success": False, "error": f"Failed to decode image as QR code: {str(exc)}"}

    img_hash = compute_file_hashes(image_bytes)["sha256"]

    if not payloads:
        return {
            "success": True,
            "score": 15,
            "status": "Safe",
            "verdict": "No QR code detected in uploaded image.",
            "payloads": [],
            "redirect_chain": [],
            "factors": [{"label": "QR Vision Decoder", "text": "No valid QR matrix pattern could be decoded from this image.", "safe": True}],
            "hash": img_hash,
            "ml_confidence": 88.0,
        }

    factors = [{"label": "QR Vision Decoder", "text": f"Decoded {len(payloads)} QR payload(s): {payloads[0][:100]}", "safe": True}]
    max_score = 0
    all_redirects = []
    scanned_urls = []

    for payload in payloads:
        p_lower = payload.strip().lower()
        if p_lower.startswith(("http://", "https://")) or (re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/.*)?$", p_lower)):
            target_url = payload.strip()
            if not target_url.lower().startswith(("http://", "https://")):
                target_url = "https://" + target_url

            chain = _trace_redirect_chain(target_url)
            all_redirects.extend(chain)
            final_url = chain[-1]["url"] if chain else target_url

            if len(chain) > 1:
                hops_str = " -> ".join(c["url"] for c in chain)
                orig_host = urlparse(target_url).netloc
                final_host = urlparse(final_url).netloc
                cross_domain = orig_host != final_host
                if cross_domain or len(chain) > 2:
                    max_score = max(max_score, 45)
                    factors.append({
                        "label": "QR Redirect Chain",
                        "text": f"QR link redirects across {len(chain)} hops ({hops_str[:160]}).",
                        "safe": False,
                    })
                else:
                    factors.append({"label": "QR Redirect Chain", "text": f"Followed {len(chain)} redirect hop(s) to {final_url}.", "safe": True})

            if url_scanner_fn is not None:
                url_res = url_scanner_fn(final_url)
                scanned_urls.append({"url": final_url, "score": url_res["score"], "status": url_res["status"]})
                max_score = max(max_score, url_res["score"])
                for f in url_res.get("factors", []):
                    if not f.get("safe", True):
                        factors.append({"label": f"QR Destination ({f['label']})", "text": f["text"], "safe": False})
                if url_res["score"] <= 25:
                    factors.append({"label": "QR Destination Audit", "text": f"Destination '{final_url}' evaluated safe ({url_res['score']}% risk).", "safe": True})
        elif p_lower.startswith(("javascript:", "data:")):
            max_score = max(max_score, 90)
            factors.append({"label": "QR Scheme Threat", "text": f"QR encodes dangerous executable URI scheme: {payload[:80]}", "safe": False})
        elif p_lower.startswith(("upi://", "smsto:", "tel:")):
            max_score = max(max_score, 40)
            factors.append({"label": "QR Payment / Action URI", "text": f"QR triggers direct payment/SMS/call action ({payload[:80]}). Verify recipient carefully.", "safe": False})
        else:
            factors.append({"label": "QR Text Payload", "text": f"QR contains plain text/data ({len(payload)} chars), not an external URL.", "safe": True})

    final_score, status, verdict = _tier_verdict(
        max_score,
        f"QR Code decoded cleanly ({payloads[0][:60]}).",
        "Caution: QR Code redirects or triggers sensitive action.",
        "High Risk Quishing (QR Phishing) Payload Detected!",
    )

    return {
        "success": True,
        "score": final_score,
        "status": status,
        "verdict": verdict,
        "payloads": payloads,
        "redirect_chain": all_redirects,
        "scanned_urls": scanned_urls,
        "factors": factors,
        "hash": img_hash,
        "ml_confidence": round(min(85.0 + abs(final_score - 50) * 0.28, 99.0), 1),
    }


# ==========================================
# 3. Standalone SSL Certificate Analyzer
# ==========================================

def _extract_host(target: str) -> str:
    t = (target or "").strip()
    if t.startswith(("http://", "https://")):
        return (urlparse(t).hostname or "").strip()
    return t.split("/")[0].split(":")[0].strip()


def _parse_asn1_length(buf: bytes, idx: int) -> tuple:
    first = buf[idx]
    idx += 1
    if first < 0x80:
        return first, idx
    num_bytes = first & 0x7F
    val = int.from_bytes(buf[idx:idx + num_bytes], "big")
    return val, idx + num_bytes


def _extract_der_cert_dates_and_cns(der_bytes: bytes) -> dict:
    """Lightweight DER inspection fallback when strict SSL verification fails."""
    # Extract UTCTime (tag 0x17) and GeneralizedTime (tag 0x18) strings
    utc_matches = re.findall(rb"\x17\x0d(\d{12}Z)", der_bytes)
    gen_matches = re.findall(rb"\x18\x0f(\d{14}Z)", der_bytes)
    dates = []
    for m in utc_matches:
        try:
            dates.append(datetime.strptime(m.decode("ascii"), "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc))
        except Exception:
            pass
    for m in gen_matches:
        try:
            dates.append(datetime.strptime(m.decode("ascii"), "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc))
        except Exception:
            pass

    # Extract readable CN/DNS strings from DER
    cns = [m.decode("utf-8", errors="ignore") for m in re.findall(rb"\x06\x03\x55\x04\x03[\x0c\x13\x16].{1,80}", der_bytes)]
    cleaned_cns = []
    for raw in cns:
        idx = raw.find("\x55\x04\x03")
        if idx != -1 and len(raw) > idx + 5:
            cleaned_cns.append(raw[idx + 5:])

    return {
        "not_before": dates[0] if len(dates) >= 1 else None,
        "not_after": dates[1] if len(dates) >= 2 else None,
        "cns": cleaned_cns,
    }


def _wildcard_match(hostname: str, pattern: str) -> bool:
    h = hostname.lower()
    p = pattern.lower()
    if p == h:
        return True
    if p.startswith("*."):
        suffix = p[1:]
        return h.endswith(suffix) and h.count(".") == p.count(".")
    return False


def analyze_ssl_certificate(target: str, port: int = 443) -> dict:
    """Analyze TLS/SSL certificate validity, expiry, self-signed state, issuer, and SAN match."""
    hostname = _extract_host(target)
    if not hostname:
        return {"score": 50, "status": "Suspicious", "verdict": "No valid hostname provided.", "factors": []}

    score = 0
    factors = []
    cert_meta = {
        "hostname": hostname,
        "port": port,
        "issuer": "Unknown",
        "subject": "Unknown",
        "tls_version": "Unknown",
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "self_signed": False,
        "domain_match": False,
        "san_list": [],
    }

    verified_ok = False
    verify_error = None
    cert_dict = None
    der_bytes = None

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                verified_ok = True
                cert_dict = ssock.getpeercert()
                der_bytes = ssock.getpeercert(binary_form=True)
                cert_meta["tls_version"] = ssock.version() or "TLS"
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(exc)
    except Exception as exc:
        score += 45
        factors.append({"label": "TLS Connection", "text": f"Failed to establish HTTPS/TLS connection to {hostname}:{port} ({str(exc)[:80]}).", "safe": False})
        final_score, status, verdict = _tier_verdict(score, "SSL OK", "SSL connection warning.", "SSL/TLS Handshake Failed!")
        return {
            "score": final_score, "status": status, "verdict": verdict,
            "factors": factors, "certificate": cert_meta,
            "hash": security.hash_content(f"ssl:{hostname}"), "ml_confidence": 92.0,
        }

    # If strict verification failed, connect with CERT_NONE solely to inspect certificate metadata
    if not verified_ok:
        try:
            unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=3.0) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der_bytes = ssock.getpeercert(binary_form=True)
                    cert_meta["tls_version"] = ssock.version() or "TLS"
        except Exception:
            pass

    if cert_dict:
        issuer_parts = {item[0]: item[1] for rdn in cert_dict.get("issuer", ()) for item in rdn}
        subject_parts = {item[0]: item[1] for rdn in cert_dict.get("subject", ()) for item in rdn}
        cert_meta["issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown"
        cert_meta["subject"] = subject_parts.get("commonName") or hostname
        cert_meta["san_list"] = [val for kind, val in cert_dict.get("subjectAltName", ()) if kind == "DNS"]

        not_before_str = cert_dict.get("notBefore")
        not_after_str = cert_dict.get("notAfter")
        if not_before_str:
            cert_meta["not_before"] = not_before_str
        if not_after_str:
            cert_meta["not_after"] = not_after_str
            try:
                exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                cert_meta["days_remaining"] = days_left
                if days_left < 0:
                    score += 45
                    factors.append({"label": "Certificate Expiry", "text": f"SSL certificate EXPIRED {abs(days_left)} day(s) ago ({not_after_str}).", "safe": False})
                elif days_left < 14:
                    score += 15
                    factors.append({"label": "Certificate Expiry", "text": f"SSL certificate expires very soon ({days_left} days left).", "safe": False})
                else:
                    factors.append({"label": "Certificate Expiry", "text": f"Certificate valid for {days_left} more days (until {not_after_str}).", "safe": True})
            except Exception:
                pass

        san_candidates = cert_meta["san_list"] or [cert_meta["subject"]]
        cert_meta["domain_match"] = any(_wildcard_match(hostname, cand) for cand in san_candidates)
        if cert_meta["domain_match"]:
            factors.append({"label": "SAN / Hostname Match", "text": f"Certificate covers '{hostname}' ({len(san_candidates)} SAN entries).", "safe": True})
        else:
            score += 40
            factors.append({"label": "Domain Mismatch", "text": f"Hostname '{hostname}' does not match certificate SANs {san_candidates[:4]}.", "safe": False})

        if cert_dict.get("issuer") == cert_dict.get("subject"):
            cert_meta["self_signed"] = True
            score += 40
            factors.append({"label": "Self-Signed Certificate", "text": "Certificate issuer equals subject (self-signed, untrusted authority).", "safe": False})
        else:
            factors.append({"label": "Trusted Issuer", "text": f"Issued by {cert_meta['issuer']} using {cert_meta['tls_version']}.", "safe": True})

    elif der_bytes:
        parsed_der = _extract_der_cert_dates_and_cns(der_bytes)
        if parsed_der["cns"]:
            cert_meta["issuer"] = parsed_der["cns"][0]
            cert_meta["subject"] = parsed_der["cns"][-1]
        if parsed_der["not_after"]:
            days_left = (parsed_der["not_after"] - datetime.now(timezone.utc)).days
            cert_meta["days_remaining"] = days_left
            cert_meta["not_after"] = parsed_der["not_after"].strftime("%Y-%m-%d %H:%M UTC")
            if days_left < 0:
                score += 45
                factors.append({"label": "Certificate Expiry", "text": f"SSL certificate EXPIRED {abs(days_left)} day(s) ago.", "safe": False})

    if not verified_ok and verify_error:
        err_lower = verify_error.lower()
        if "self-signed" in err_lower or "self signed" in err_lower:
            cert_meta["self_signed"] = True
            score = max(score, 55)
            factors.append({"label": "Self-Signed Certificate", "text": f"Untrusted self-signed certificate detected ({verify_error[:80]}).", "safe": False})
        elif "mismatch" in err_lower or "doesn't match" in err_lower:
            score = max(score, 55)
            factors.append({"label": "Domain Mismatch", "text": f"SSL hostname mismatch: {verify_error[:80]}.", "safe": False})
        elif "expired" in err_lower:
            score = max(score, 60)
            factors.append({"label": "Expired Certificate", "text": f"Certificate expired: {verify_error[:80]}.", "safe": False})
        else:
            score = max(score, 45)
            factors.append({"label": "SSL Verification Failed", "text": verify_error[:100], "safe": False})

    if cert_meta["tls_version"] in {"TLSv1", "TLSv1.1", "SSLv3"}:
        score += 25
        factors.append({"label": "Weak TLS Protocol", "text": f"Deprecated protocol negotiated: {cert_meta['tls_version']}.", "safe": False})

    final_score, status, verdict = _tier_verdict(
        score,
        f"SSL certificate for '{hostname}' is valid and trusted ({cert_meta['issuer']}).",
        f"Caution: SSL configuration for '{hostname}' has warnings.",
        f"Critical SSL Failure for '{hostname}' (untrusted, expired, or mismatched).",
    )

    return {
        "score": final_score,
        "status": status,
        "verdict": verdict,
        "factors": factors,
        "certificate": cert_meta,
        "hash": security.hash_content(f"ssl:{hostname}:{cert_meta['issuer']}"),
        "ml_confidence": 94.0,
    }


# ==========================================
# 4. Domain & IP Reputation Checker
# ==========================================

def _query_dns_doh(domain: str, rtype: str) -> list:
    """Query DNS records via Google Public DNS-over-HTTPS JSON API."""
    try:
        resp = requests.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": rtype},
            timeout=2.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            return [ans.get("data", "") for ans in data.get("Answer", []) if ans.get("data")]
    except Exception:
        pass
    return []


def _check_typosquatting(domain: str) -> list:
    """Detect brand impersonation, homograph punycode, and edit-distance lookalikes."""
    alerts = []
    d_clean = domain.lower().lstrip("www.")
    sld = d_clean.split(".")[0]

    if "xn--" in d_clean:
        alerts.append("Internationalized punycode ('xn--') domain detected (IDN homograph risk).")

    # Normalize common leetspeak substitutions across SLD and hyphen/underscore tokens
    tokens = [sld] + [t for t in re.split(r"[-_]", sld) if len(t) >= 4]
    matched = False
    for brand in KNOWN_BRANDS:
        if d_clean in security.WHITELIST or security.is_whitelisted(d_clean):
            break
        if brand in sld:
            alerts.append(f"Contains protected brand keyword '{brand}' on unverified domain '{d_clean}'.")
            matched = True
            break
        for tok in tokens:
            normalized = tok.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("@", "a")
            ratio = difflib.SequenceMatcher(None, normalized, brand).ratio()
            if (0.78 <= ratio < 1.0 or (normalized == brand and tok != brand)) and abs(len(normalized) - len(brand)) <= 2:
                alerts.append(f"High visual similarity ({int(ratio*100)}%) to trusted brand '{brand}' via token '{tok}' (typosquatting suspect).")
                matched = True
                break
        if matched:
            break
    return alerts


def analyze_reputation(target: str) -> dict:
    """Inspect Domain (WHOIS age, DNS A/MX/SPF/DMARC, typosquatting) or IP (GeoIP, ASN, proxy/hosting)."""
    cleaned = _extract_host(target)
    if not cleaned:
        return {"score": 50, "status": "Suspicious", "verdict": "No domain or IP address provided.", "factors": []}

    score = 0
    factors = []
    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        is_ip = True
    except ValueError:
        ip_obj = None

    metadata = {"target": cleaned, "kind": "ip" if is_ip else "domain", "dns": {}, "geoip": {}, "whois_age_days": 365}

    if is_ip:
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            factors.append({"label": "IP Classification", "text": f"{cleaned} is a private/loopback/reserved IP address.", "safe": True})
        else:
            # Query extended GeoIP/ASN/Hosting info
            geo_info = {"country": "Unknown", "city": "Unknown", "isp": "Unknown", "org": "Unknown", "as": "Unknown", "hosting": False, "proxy": False}
            try:
                r = requests.get(
                    f"http://ip-api.com/json/{cleaned}?fields=status,country,city,isp,org,as,hosting,proxy,mobile",
                    timeout=2.5,
                )
                if r.status_code == 200 and r.json().get("status") == "success":
                    geo_info = r.json()
            except Exception:
                geo_info = database.get_geoip_location(cleaned)

            metadata["geoip"] = geo_info
            loc_str = f"{geo_info.get('city', 'Unknown')}, {geo_info.get('country', 'Unknown')}"
            isp_str = geo_info.get("isp") or geo_info.get("org") or "Unknown ISP"
            factors.append({"label": "Geolocation & Hosting ASN", "text": f"Location: {loc_str} | ISP/ASN: {isp_str} ({geo_info.get('as', 'N/A')}).", "safe": True})

            if geo_info.get("proxy"):
                score += 35
                factors.append({"label": "Anonymizer / Proxy Node", "text": "IP flagged as VPN, Tor exit, or open proxy relay.", "safe": False})
            if geo_info.get("hosting"):
                score += 15
                factors.append({"label": "Cloud / Bulletproof Hosting", "text": "IP belongs to a datacenter/hosting provider rather than residential ISP.", "safe": False})

        # Reverse DNS & Threat Feed
        try:
            rdns = socket.gethostbyaddr(cleaned)[0]
            factors.append({"label": "Reverse DNS (PTR)", "text": f"PTR record resolves to '{rdns}'.", "safe": True})
        except Exception:
            score += 10
            factors.append({"label": "Reverse DNS (PTR)", "text": "No PTR reverse DNS record configured for this IP.", "safe": False})

        if security.is_blacklisted(cleaned):
            score += 75
            factors.append({"label": "Blacklist Database", "text": f"IP '{cleaned}' is listed on the local threat blacklist.", "safe": False})

        final_score, status, verdict = _tier_verdict(
            score,
            f"IP '{cleaned}' reputation appears clean.",
            f"Caution: IP '{cleaned}' exhibits proxy/hosting risk indicators.",
            f"High Risk IP Address '{cleaned}' flagged by reputation checks.",
        )
        return {
            "score": final_score, "status": status, "verdict": verdict,
            "factors": factors, "reputation": metadata,
            "geoip": metadata.get("geoip", {}),
            "hash": security.hash_content(f"rep:ip:{cleaned}"), "ml_confidence": 91.5,
        }

    # Domain Reputation Flow
    if security.is_blacklisted(cleaned):
        score += 85
        factors.append({"label": "Blacklist Engine", "text": f"Domain '{cleaned}' is explicitly blacklisted.", "safe": False})
    elif security.is_whitelisted(cleaned):
        factors.append({"label": "Whitelist Engine", "text": f"Domain '{cleaned}' is a verified trusted domain.", "safe": True})

    # DNS Resolution + DoH Records
    resolved_ip = None
    try:
        resolved_ip = socket.gethostbyname(cleaned)
        factors.append({"label": "DNS A Record", "text": f"Domain resolves to {resolved_ip}.", "safe": True})
        metadata["geoip"] = database.get_geoip_location(resolved_ip)
    except Exception:
        score += 30
        factors.append({"label": "DNS A Record", "text": f"Domain '{cleaned}' failed DNS A-record resolution.", "safe": False})

    mx_records = _query_dns_doh(cleaned, "MX")
    txt_records = _query_dns_doh(cleaned, "TXT")
    dmarc_records = _query_dns_doh(f"_dmarc.{cleaned}", "TXT")
    metadata["dns"] = {"a": resolved_ip, "mx": mx_records, "txt": txt_records, "dmarc": dmarc_records}

    has_spf = any("v=spf1" in t.lower() for t in txt_records)
    has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc_records)
    if txt_records or dmarc_records:
        if has_spf and has_dmarc:
            factors.append({"label": "DNS Email Security (SPF/DMARC)", "text": "Both SPF and DMARC DNS TXT policies are published.", "safe": True})
        else:
            score += 15
            factors.append({"label": "DNS Email Security (SPF/DMARC)", "text": f"Incomplete mail authentication policies (SPF={'Present' if has_spf else 'Missing'}, DMARC={'Present' if has_dmarc else 'Missing'}).", "safe": False})

    if mx_records:
        factors.append({"label": "DNS MX Records", "text": f"Mail exchanger(s) configured: {', '.join(mx_records[:3])}.", "safe": True})

    # WHOIS Age
    whois_res = security.get_domain_whois_age(cleaned)
    metadata["whois_age_days"] = whois_res["age_days"]
    if whois_res["is_new"]:
        score += 25
        factors.append({"label": "WHOIS Domain Age", "text": whois_res["details"], "safe": False})
    else:
        factors.append({"label": "WHOIS Domain Age", "text": whois_res["details"], "safe": True})

    # Typosquatting & Homograph
    typo_alerts = _check_typosquatting(cleaned)
    if typo_alerts:
        score += 40
        for alert in typo_alerts:
            factors.append({"label": "Typosquatting / Brand Spoof", "text": alert, "safe": False})
    else:
        factors.append({"label": "Brand Verification", "text": "No typosquatting or punycode homograph indicators detected.", "safe": True})

    # Threat Feed Check
    tf = security.check_threat_feeds(cleaned)
    if tf["matched"]:
        score += 45
        factors.append({"label": "Threat Intelligence Feed", "text": f"{tf['feed']}: {tf['details']}", "safe": False})

    final_score, status, verdict = _tier_verdict(
        score,
        f"Domain '{cleaned}' reputation is healthy (Age: {whois_res['age_days']} days).",
        f"Caution: Domain '{cleaned}' has reputation or DNS policy warnings.",
        f"High Risk Domain '{cleaned}' flagged for spoofing, age, or blacklist threats.",
    )

    return {
        "score": final_score,
        "status": status,
        "verdict": verdict,
        "factors": factors,
        "reputation": metadata,
        "whois_age_days": whois_res["age_days"],
        "geoip": metadata.get("geoip", {}),
        "hash": security.hash_content(f"rep:domain:{cleaned}"),
        "ml_confidence": 93.0,
    }


# ==========================================
# 5. Android APK Analyzer
# ==========================================

def scan_apk_bytes(file_bytes: bytes, filename: str = "app.apk") -> dict:
    """Analyze Android APK archive for dangerous permissions, trackers, and suspicious code/URLs."""
    if not file_bytes:
        return {"score": 0, "status": "Safe", "verdict": "Empty APK file.", "factors": []}

    hashes = compute_file_hashes(file_bytes)
    entropy = compute_byte_entropy(file_bytes[:524288])
    score = 0
    factors = []

    if not file_bytes.startswith(b"PK\x03\x04"):
        return {
            "score": 65,
            "status": "Suspicious",
            "verdict": f"'{filename}' does not have a valid ZIP/APK container header.",
            "factors": [{"label": "APK Format Check", "text": "File lacks PK ZIP signature required for Android APKs.", "safe": False}],
            "hashes": hashes,
            "hash": hashes["sha256"],
            "ml_confidence": 90.0,
        }

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            names = zf.namelist()
            has_manifest = "AndroidManifest.xml" in names
            dex_files = [n for n in names if re.match(r"^classes\d*\.dex$", n)]

            if not has_manifest:
                score += 35
                factors.append({"label": "APK Manifest Check", "text": "Missing AndroidManifest.xml inside package.", "safe": False})
            else:
                factors.append({"label": "APK Structure", "text": f"Valid APK archive ({len(names)} entries, {len(dex_files)} DEX bytecode file(s)).", "safe": True})

            # Extract printable UTF-8 & UTF-16LE strings from Manifest + DEX
            text_corpus_parts = []
            if has_manifest:
                m_bytes = zf.read("AndroidManifest.xml")
                text_corpus_parts.append(m_bytes.decode("utf-8", errors="ignore"))
                text_corpus_parts.append(m_bytes.decode("utf-16le", errors="ignore"))

            for dex_name in dex_files[:4]:
                d_bytes = zf.read(dex_name)[:2_000_000]
                text_corpus_parts.append(d_bytes.decode("utf-8", errors="ignore"))

            corpus = "\n".join(text_corpus_parts)

            # 1. Dangerous Permissions
            found_perms = []
            for perm, (sev, desc) in DANGEROUS_ANDROID_PERMISSIONS.items():
                short_name = perm.split(".")[-1]
                if perm in corpus or short_name in corpus:
                    found_perms.append((perm, sev, desc))

            if found_perms:
                high_count = sum(1 for _, sev, _ in found_perms if sev in ("High", "Critical"))
                score += min(15 * len(found_perms) + 10 * high_count, 60)
                perm_summary = ", ".join(p.split(".")[-1] for p, _, _ in found_perms[:6])
                factors.append({
                    "label": "Dangerous Android Permissions",
                    "text": f"Detected {len(found_perms)} sensitive permission(s): {perm_summary}.",
                    "safe": False,
                })
            else:
                factors.append({"label": "Android Permissions", "text": "No high-risk SMS, Accessibility, or Overlay permissions found.", "safe": True})

            # 2. Embedded Trackers
            found_trackers = [label for sig, label in TRACKER_SIGNATURES if sig in corpus]
            if found_trackers:
                score += min(8 * len(found_trackers), 25)
                factors.append({
                    "label": "Embedded Trackers / Ad SDKs",
                    "text": f"Found {len(found_trackers)} tracker SDK(s): {', '.join(found_trackers)}.",
                    "safe": False,
                })
            else:
                factors.append({"label": "Tracker SDK Scan", "text": "No known third-party advertising/telemetry trackers matched.", "safe": True})

            # 3. Suspicious APIs & Hardcoded URLs
            suspicious_apis = [api for api in ["DexClassLoader", "SmsManager", "getDeviceId", "Runtime.getRuntime", "su\x00"] if api in corpus]
            if suspicious_apis:
                score += 20
                factors.append({
                    "label": "Suspicious DEX API Calls",
                    "text": f"Detected dynamic loading / sensitive system API references: {suspicious_apis}.",
                    "safe": False,
                })

            raw_urls = list(set(re.findall(r"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s\"'<>]{0,60})?", corpus)))
            cleartext_urls = [u for u in raw_urls if u.startswith("http://") and "schemas.android.com" not in u]
            if cleartext_urls:
                score += 15
                factors.append({
                    "label": "Cleartext Network Endpoints",
                    "text": f"Found {len(cleartext_urls)} unencrypted HTTP endpoint(s) (e.g., {cleartext_urls[:2]}).",
                    "safe": False,
                })

            final_score, status, verdict = _tier_verdict(
                score,
                f"APK '{filename}' exhibits low permission and network risk.",
                f"Caution: APK '{filename}' requests sensitive permissions or embeds trackers.",
                f"High Risk Android APK '{filename}' exhibits spyware/trojan capability indicators.",
            )

            return {
                "score": final_score,
                "status": status,
                "verdict": verdict,
                "factors": factors,
                "filename": filename,
                "size_bytes": len(file_bytes),
                "entropy": entropy,
                "permissions": [p for p, _, _ in found_perms],
                "trackers": found_trackers,
                "urls_found": raw_urls[:15],
                "hashes": hashes,
                "hash": hashes["sha256"],
                "ml_confidence": round(min(86.0 + abs(final_score - 50) * 0.25, 98.5), 1),
            }
    except zipfile.BadZipFile:
        return {
            "score": 70, "status": "Dangerous", "verdict": f"Corrupted or tampered APK archive '{filename}'.",
            "factors": [{"label": "APK Integrity", "text": "ZIP directory inside APK is malformed.", "safe": False}],
            "hashes": hashes, "hash": hashes["sha256"], "ml_confidence": 92.0,
        }
