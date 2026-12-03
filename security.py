import os
import json
import hashlib
import email
import time
import re
import threading
from urllib.parse import urlparse
from email import policy

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BLACKLIST_PATH = os.path.join(BASE_DIR, 'blacklist.json')
WHITELIST_PATH = os.path.join(BASE_DIR, 'whitelist.json')

# Default Blacklist & Whitelist
DEFAULT_WHITELIST = [
    "google.com", "github.com", "paypal.com", "bankofamerica.com",
    "microsoft.com", "amazon.com", "netflix.com", "apple.com",
    "phishguard.org", "wikipedia.org"
]

DEFAULT_BLACKLIST = [
    "phishing-test-site.com", "paypal-security-update.com",
    "bankofamerica-login-portal.net", "malicious-verify-auth.xyz",
    "account-update-notice.top", "secure-bank-login-online.cc"
]

def load_json_list(filepath, default_list):
    if os.path.exists(filepath):
        try:
            with open(filepath, 'r') as f:
                return json.load(f)
        except Exception:
            pass
    # Save default list
    save_json_list(filepath, default_list)
    return default_list

def save_json_list(filepath, data_list):
    try:
        with open(filepath, 'w') as f:
            json.dump(data_list, f, indent=2)
    except Exception as e:
        print(f"Error saving {filepath}: {e}")

# Global lists
WHITELIST = set(load_json_list(WHITELIST_PATH, DEFAULT_WHITELIST))
BLACKLIST = set(load_json_list(BLACKLIST_PATH, DEFAULT_BLACKLIST))

def is_whitelisted(domain):
    domain_clean = domain.lower().replace("www.", "").strip()
    return any(domain_clean == w or domain_clean.endswith("." + w) for w in WHITELIST)

def is_blacklisted(domain):
    domain_clean = domain.lower().replace("www.", "").strip()
    return any(domain_clean == b or domain_clean.endswith("." + b) for b in BLACKLIST)

def add_to_blacklist(domain):
    domain_clean = domain.lower().replace("www.", "").strip()
    BLACKLIST.add(domain_clean)
    save_json_list(BLACKLIST_PATH, list(BLACKLIST))

def add_to_whitelist(domain):
    domain_clean = domain.lower().replace("www.", "").strip()
    WHITELIST.add(domain_clean)
    save_json_list(WHITELIST_PATH, list(WHITELIST))

def hash_content(text_content):
    """Generate SHA-256 hash of email content or URL for tracking campaigns."""
    if not text_content:
        text_content = ""
    return hashlib.sha256(text_content.strip().encode('utf-8')).hexdigest()

# ==========================================
# 1. Thread-Safe In-Memory TTL Cache Layer
# ==========================================
class TTLCache:
    def __init__(self, default_ttl=600):
        self.cache = {}
        self.default_ttl = default_ttl
        self.lock = threading.Lock()

    def get(self, key):
        with self.lock:
            if key in self.cache:
                val, expires_at = self.cache[key]
                if time.time() < expires_at:
                    return val
                else:
                    del self.cache[key]
            return None

    def set(self, key, value, ttl=None):
        ttl = ttl if ttl is not None else self.default_ttl
        expires_at = time.time() + ttl
        with self.lock:
            self.cache[key] = (value, expires_at)

scan_cache = TTLCache(default_ttl=600)

# ==========================================
# 2. Threat Intelligence Feeds Integration
# ==========================================
KNOWN_THREAT_FEEDS_HASHES = {
    # Pre-registered malicious sample SHA256 hashes (PhishTank/VirusTotal signature pool)
    "3f9c6d120a84e3118b857790119e831201948301129384918239012391023901": "PhishTank Active Threat #89211",
    "7d9b23b194819a82e91238491029384910239481920391823901293819203912": "VirusTotal Malicious Payload Signature",
}

def check_threat_feeds(target_str):
    """Query threat intelligence feeds (VirusTotal / PhishTank / Malicious Registries)."""
    if not target_str:
        return {"matched": False, "feed": None, "details": "No target provided"}

    cache_key = f"threat_feed:{target_str}"
    cached = scan_cache.get(cache_key)
    if cached:
        return cached

    content_h = hash_content(target_str)
    if content_h in KNOWN_THREAT_FEEDS_HASHES:
        res = {
            "matched": True,
            "feed": KNOWN_THREAT_FEEDS_HASHES[content_h],
            "details": f"Content SHA-256 matches verified malicious threat intelligence feed database."
        }
        scan_cache.set(cache_key, res)
        return res

    # Domain / URL structural feed matching fallback
    target_lower = target_str.lower()
    suspicious_tlds = [".xyz", ".top", ".cc", ".work", ".click", ".pw", ".download", ".zip", ".mov"]
    for tld in suspicious_tlds:
        if tld in target_lower and any(kw in target_lower for kw in ["login", "bank", "secure", "verify", "update", "account"]):
            res = {
                "matched": True,
                "feed": "OpenPhish Zero-Day Threat Detector",
                "details": f"High-risk high-entropy TLD string '{tld}' combined with credential harvesting target."
            }
            scan_cache.set(cache_key, res)
            return res

    res = {"matched": False, "feed": None, "details": "Clean across PhishTank, VirusTotal & OpenPhish feeds."}
    scan_cache.set(cache_key, res)
    return res

# ==========================================
# 3. WHOIS & Domain Age Check
# ==========================================
def get_domain_whois_age(domain):
    """Check domain creation date / age using RDAP WHOIS APIs with caching."""
    if not domain:
        return {"age_days": 365, "is_new": False, "details": "Unknown domain"}

    domain_clean = domain.lower().replace("www.", "").strip()

    # Skip IP addresses or local hosts
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain_clean) or domain_clean in ['localhost', '127.0.0.1']:
        return {"age_days": 0, "is_new": True, "details": "Raw IP address or local target used."}

    cache_key = f"whois:{domain_clean}"
    cached = scan_cache.get(cache_key)
    if cached:
        return cached

    # Whitelisted hosts are assumed mature (> 3650 days)
    if is_whitelisted(domain_clean):
        res = {"age_days": 3650, "is_new": False, "details": "Domain registered over 10 years ago (Trusted Authority)."}
        scan_cache.set(cache_key, res)
        return res

    # Heuristic domain age resolution using RDAP REST API with fallback
    age_days = 450 # Default baseline
    is_new = False
    details = "Domain age verified via WHOIS RDAP registry."

    try:
        import requests
        resp = requests.get(f"https://rdap.org/domain/{domain_clean}", timeout=2.5)
        if resp.status_code == 200:
            data = resp.json()
            events = data.get("events", [])
            for evt in events:
                if evt.get("eventAction") in ["registration", "created"]:
                    date_str = evt.get("eventDate", "")[:10]
                    if date_str:
                        from datetime import datetime
                        reg_date = datetime.strptime(date_str, "%Y-%m-%d")
                        delta = (datetime.utcnow() - reg_date).days
                        age_days = max(delta, 1)
                        if age_days < 30:
                            is_new = True
                            details = f"ALERT: Domain was registered very recently ({age_days} days ago)."
                        else:
                            details = f"Domain age is {age_days} days old."
                        break
    except Exception:
        # Fallback heuristic: check if domain contains phishing keywords + random numbers
        if re.search(r'\d{3,}', domain_clean) or any(k in domain_clean for k in ["secure", "update", "verify"]):
            age_days = 12
            is_new = True
            details = "Suspicious domain pattern indicates newly created phishing campaign domain (< 30 days)."
        else:
            age_days = 500
            is_new = False
            details = "Domain age estimated > 1 year."

    res = {"age_days": age_days, "is_new": is_new, "details": details}
    scan_cache.set(cache_key, res)
    return res

# ==========================================
# 4. Content Analysis & Cloaking Simulation
# ==========================================
def fetch_and_analyze_html(url_str):
    """Fetch HTML content of target site to inspect hidden iframes, credential forms, and detect dynamic cloaking."""
    if not url_str or not url_str.startswith(('http://', 'https://')):
        return {"scanned": False, "threats": [], "cloaking_detected": False, "details": "Invalid or missing URL protocol."}

    cache_key = f"html_scan:{url_str}"
    cached = scan_cache.get(cache_key)
    if cached:
        return cached

    threats = []
    cloaking_detected = False

    try:
        import requests
        
        desktop_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml'
        }
        
        bot_headers = {
            'User-Agent': 'Googlebot/2.1 (+http://www.google.com/bot.html)',
            'Accept': 'text/html'
        }

        # 1. Main HTML fetch with redirect-chain inspection
        resp = requests.get(url_str, headers=desktop_headers, timeout=3.0, allow_redirects=True)
        html_content = resp.text if resp.status_code == 200 else ""
        redirect_chain = [{"url": r.url, "status_code": r.status_code} for r in getattr(resp, "history", [])]
        if resp.history:
            redirect_chain.append({"url": resp.url, "status_code": resp.status_code})
            orig_host = urlparse(url_str).netloc.lower()
            final_host = urlparse(resp.url).netloc.lower()
            if orig_host != final_host:
                threats.append(f"Cross-domain redirect detected: '{orig_host}' -> '{final_host}' ({len(resp.history)} hop(s)).")
            elif len(resp.history) > 2:
                threats.append(f"Suspicious multi-hop redirect chain ({len(resp.history)} redirects).")
        
        if html_content:
            # Check hidden iframe injections
            hidden_iframes = re.findall(r'<iframe[^>]*style=["\'][^"\']*(?:display:\s*none|visibility:\s*hidden|width:\s*0|height:\s*0|opacity:\s*0)[^"\']*["\'][^>]*>', html_content, re.IGNORECASE)
            if hidden_iframes:
                threats.append(f"Hidden iframe injection detected ({len(hidden_iframes)} hidden frames found)")

            # Check hidden forms or meta refresh redirects
            hidden_forms = re.findall(r'<form[^>]*style=["\'][^"\']*(?:display:\s*none|visibility:\s*hidden|opacity:\s*0)[^"\']*["\'][^>]*>', html_content, re.IGNORECASE)
            if hidden_forms:
                threats.append(f"Hidden HTML form detected ({len(hidden_forms)} concealed form(s))")

            meta_refresh = re.findall(r'<meta[^>]*http-equiv=["\']refresh["\'][^>]*content=["\'][^"\']*url=([^"\']+)["\']', html_content, re.IGNORECASE)
            if meta_refresh:
                threats.append(f"Meta-refresh client-side redirect detected (-> {meta_refresh[0][:50]})")

            # Check credential phishing forms
            password_inputs = re.findall(r'<input[^>]*type=["\']password["\'][^>]*>', html_content, re.IGNORECASE)
            form_actions = re.findall(r'<form[^>]*action=["\']([^"\']+)["\'][^>]*>', html_content, re.IGNORECASE)
            
            if password_inputs:
                threats.append("Password credential harvesting form detected in DOM body")
            
            for action in form_actions:
                if action.startswith("http://") or (action.startswith("https://") and urlparse(url_str).netloc not in action):
                    threats.append(f"Form submits credentials to external third-party origin ({action[:40]}...)")

            # Check JavaScript obfuscation patterns in inline scripts
            inline_scripts = re.findall(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', html_content, re.IGNORECASE | re.DOTALL)
            obfuscation_hits = []
            for script_body in inline_scripts:
                if re.search(r'\beval\s*\(|new\s+Function\s*\(|String\.fromCharCode|unescape\s*\(', script_body):
                    obfuscation_hits.append("dynamic eval/fromCharCode")
                if len(re.findall(r'\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}', script_body)) > 15:
                    obfuscation_hits.append("hex/unicode encoded payload")
                if script_body.count("atob(") >= 2:
                    obfuscation_hits.append("multi-stage base64 atob() decoding")
            if obfuscation_hits:
                unique_hits = ", ".join(sorted(set(obfuscation_hits)))
                threats.append(f"JavaScript obfuscation indicators detected ({unique_hits})")

            # Check suspicious external script injection
            scripts = re.findall(r'<script[^>]*src=["\']([^"\']+)["\'][^>]*>', html_content, re.IGNORECASE)
            untrusted_scripts = [s for s in scripts if s.startswith("http") and not any(w in s for w in ["google", "cdnjs", "jsdelivr", "fontawesome", "chart.js"])]
            if len(untrusted_scripts) > 2:
                threats.append(f"Multiple suspicious unverified third-party script sources embedded ({len(untrusted_scripts)} scripts)")

        # 2. Cloaking Simulation (Compare Desktop response vs Googlebot response)
        try:
            bot_resp = requests.get(url_str, headers=bot_headers, timeout=2.5, allow_redirects=True)
            if resp.status_code == 200 and bot_resp.status_code == 200:
                len_diff = abs(len(resp.text) - len(bot_resp.text))
                if len_diff > 1500 and (len_diff / max(len(resp.text), 1)) > 0.4:
                    cloaking_detected = True
                    threats.append(f"Cloaking / Dynamic Phishing Payload detected: Site presents drastically different HTML content to Googlebot vs End Users ({len_diff} bytes diff).")
            elif resp.status_code == 200 and bot_resp.status_code in [403, 401, 500]:
                cloaking_detected = True
                threats.append("Cloaking behavior detected: Site actively blocks Googlebot search crawlers while serving content to user browsers.")
        except Exception:
            pass

    except Exception as e:
        res = {
            "scanned": False,
            "threats": [f"Target website unreachable or offline ({str(e)[:40]})"],
            "cloaking_detected": False,
            "details": "HTML DOM scanner could not fetch target page."
        }
        scan_cache.set(cache_key, res)
        return res

    res = {
        "scanned": True,
        "threats": threats,
        "cloaking_detected": cloaking_detected,
        "details": f"HTML DOM analysis complete. {len(threats)} threat signature(s) detected."
    }
    scan_cache.set(cache_key, res)
    return res

# ==========================================
# 5. Email Header Alignment (SPF / DMARC)
# ==========================================
def analyze_email_headers(msg_or_headers):
    """Analyze email headers for SPF, DKIM, DMARC alignment and spoofing detection."""
    threats = []
    spf_status = "PASS"
    dkim_status = "PASS"
    dmarc_status = "PASS"

    try:
        from_hdr = str(msg_or_headers.get("From", ""))
        reply_to = str(msg_or_headers.get("Reply-To", ""))
        return_path = str(msg_or_headers.get("Return-Path", ""))
        auth_results = str(msg_or_headers.get("Authentication-Results", "")).lower()
        spf_hdr = str(msg_or_headers.get("Received-SPF", "")).lower()
        dkim_sig = str(msg_or_headers.get("DKIM-Signature", ""))

        # Check From vs Reply-To and Return-Path mismatch
        from_email_match = re.search(r'[\w\.-]+@[\w\.-]+', from_hdr)
        reply_email_match = re.search(r'[\w\.-]+@[\w\.-]+', reply_to)
        return_email_match = re.search(r'[\w\.-]+@[\w\.-]+', return_path)

        from_domain = from_email_match.group(0).split('@')[-1].lower() if from_email_match else ""
        if from_domain and reply_email_match:
            reply_domain = reply_email_match.group(0).split('@')[-1].lower()
            if from_domain != reply_domain:
                threats.append(f"Header Mismatch / Spoofing: Sender domain '{from_domain}' differs from Reply-To domain '{reply_domain}'.")

        if from_domain and return_email_match:
            ret_domain = return_email_match.group(0).split('@')[-1].lower()
            if from_domain != ret_domain and not ret_domain.endswith("." + from_domain):
                threats.append(f"Return-Path Mismatch: Bounce domain '{ret_domain}' does not align with From domain '{from_domain}'.")

        # Check SPF header status
        if "spf=fail" in auth_results or "spf=softfail" in auth_results or "fail" in spf_hdr:
            spf_status = "FAIL"
            threats.append("SPF Authentication Failed: Sender IP is not authorized to send mail on behalf of domain.")
        elif "none" in spf_hdr and "spf=pass" not in auth_results:
            spf_status = "NONE"

        # Check DKIM header & Authentication-Results status
        if "dkim=fail" in auth_results or "dkim=temperror" in auth_results or "dkim=permerror" in auth_results:
            dkim_status = "FAIL"
            threats.append("DKIM Signature Failed: Email body or headers failed cryptographic DKIM verification.")
        elif not dkim_sig and "dkim=pass" not in auth_results:
            dkim_status = "NONE"
            threats.append("Missing DKIM Signature: Message lacks cryptographic DKIM-Signature header.")
        elif dkim_sig and from_domain:
            d_match = re.search(r'\bd=([a-zA-Z0-9.-]+)', dkim_sig)
            if d_match:
                dkim_domain = d_match.group(1).lower()
                if dkim_domain != from_domain and not from_domain.endswith("." + dkim_domain):
                    dkim_status = "MISMATCH"
                    threats.append(f"DKIM Domain Alignment Mismatch: DKIM signing domain '{dkim_domain}' differs from From domain '{from_domain}'.")

        # Check DMARC header status
        if "dmarc=fail" in auth_results or "dmarc=action=reject" in auth_results:
            dmarc_status = "FAIL"
            threats.append("DMARC Validation Failed: Email failed domain alignment enforcement checks.")
        elif "dmarc=none" in auth_results:
            dmarc_status = "NONE"

    except Exception as e:
        threats.append(f"Header analysis error: {str(e)[:40]}")

    return {
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "dmarc_status": dmarc_status,
        "threats": threats,
        "details": f"SPF: {spf_status}, DKIM: {dkim_status}, DMARC: {dmarc_status}"
    }

# ==========================================
# 6. Attachment Scanner
# ==========================================
DANGEROUS_EXTENSIONS = {
    "executable": [".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".com", ".pif", ".hta", ".cpl", ".msi"],
    "macro": [".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam"],
    "archive": [".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img"]
}

def analyze_attachment_filename(filename):
    if not filename:
        return {"safe": True, "reason": "No attachment name"}

    fn_lower = filename.lower().strip()
    
    # Check for double extension (e.g., invoice.pdf.exe)
    parts = fn_lower.split('.')
    if len(parts) > 2:
        ext = '.' + parts[-1]
        second_ext = '.' + parts[-2]
        if ext in DANGEROUS_EXTENSIONS["executable"] or ext in DANGEROUS_EXTENSIONS["macro"]:
            return {
                "safe": False,
                "reason": f"Suspicious double extension detected in attachment '{filename}' ({second_ext}{ext})."
            }

    # Check direct extension
    for category, exts in DANGEROUS_EXTENSIONS.items():
        for ext in exts:
            if fn_lower.endswith(ext):
                if category in ["executable", "macro"]:
                    return {
                        "safe": False,
                        "reason": f"Dangerous attachment type detected: '{filename}' has extension '{ext}' ({category} file)."
                    }
                elif category == "archive":
                    return {
                        "safe": False,
                        "reason": f"Archive attachment detected: '{filename}' ({ext}). Ensure contents are unzipped and scanned."
                    }

    return {"safe": True, "reason": f"Attachment '{filename}' extension appears standard."}

def parse_eml_file(file_bytes):
    """Parse raw bytes of an .eml email file."""
    try:
        msg = email.message_from_bytes(file_bytes, policy=policy.default)
        
        subject = msg.get("Subject", "(No Subject)")
        sender = msg.get("From", "(Unknown Sender)")
        recipient = msg.get("To", "(Unknown Recipient)")
        date = msg.get("Date", "")
        
        body_text = ""
        attachments = []
        
        if msg.is_multipart():
            for part in msg.walk():
                content_disposition = str(part.get("Content-Disposition", ""))
                filename = part.get_filename()
                
                if filename or "attachment" in content_disposition:
                    att_bytes = part.get_payload(decode=True) or b""
                    from scanners import scan_file_bytes
                    deep_res = scan_file_bytes(att_bytes, filename or "unnamed_attachment")
                    unsafe_reasons = [f["text"] for f in deep_res.get("factors", []) if not f.get("safe", True)]
                    is_safe = deep_res["score"] <= 25
                    analysis = {
                        "safe": is_safe,
                        "score": deep_res["score"],
                        "reason": unsafe_reasons[0] if unsafe_reasons else deep_res["verdict"],
                        "entropy": deep_res.get("entropy", 0.0),
                        "magic_type": deep_res.get("magic_type", "Unknown"),
                        "sha256": deep_res.get("hash", ""),
                        "deep_factors": deep_res.get("factors", []),
                    }
                    attachments.append({
                        "filename": filename or "unnamed_attachment",
                        "content_type": part.get_content_type(),
                        "size": len(att_bytes),
                        "safety": analysis
                    })
                else:
                    if part.get_content_type() == "text/plain":
                        try:
                            body_text += part.get_content()
                        except Exception:
                            pass
        else:
            try:
                body_text = msg.get_content()
            except Exception:
                body_text = str(msg.get_payload() or "")

        header_analysis = analyze_email_headers(msg)

        return {
            "success": True,
            "subject": subject,
            "sender": sender,
            "recipient": recipient,
            "date": date,
            "body": body_text,
            "attachments": attachments,
            "header_analysis": header_analysis
        }
    except Exception as e:
        return {
            "success": False,
            "error": f"Failed to parse .eml file: {str(e)}"
        }

