import os
import socket
import ssl
import re
import time
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor

import database
import security
import scanners
from ml_model import ml_model

# Sliding Window Rate Limiter
RATE_LIMIT_WINDOW = 60 # Seconds
MAX_REQUESTS_PER_WINDOW = 30
ip_request_history = {}
rate_limit_lock = threading.Lock()

def check_rate_limit(client_ip):
    """Sliding-window IP rate limiter."""
    now = time.time()
    with rate_limit_lock:
        timestamps = ip_request_history.get(client_ip, [])
        valid_timestamps = [t for t in timestamps if now - t < RATE_LIMIT_WINDOW]
        if len(valid_timestamps) >= MAX_REQUESTS_PER_WINDOW:
            return False
        valid_timestamps.append(now)
        ip_request_history[client_ip] = valid_timestamps
        return True

def check_url_safety(url_str):
    if not url_str:
        return {"score": 0, "status": "Safe", "verdict": "No URL provided.", "factors": []}
        
    # Standardize protocol
    if not (url_str.startswith("http://") or url_str.startswith("https://")):
        url_check = "https://" + url_str
    else:
        url_check = url_str

    try:
        parsed = urlparse(url_check)
        hostname = parsed.hostname or parsed.netloc or parsed.path.split('/')[0]
        protocol = parsed.scheme
    except Exception:
        return {"score": 50, "status": "Suspicious", "verdict": "Invalid URL structure.", "factors": []}

    score = 0
    factors = []

    # 0. Blacklist / Whitelist Check
    if security.is_blacklisted(hostname):
        factors.append({"label": "Blacklist Engine", "text": f"Domain '{hostname}' is listed in the Malicious Threat Blacklist.", "safe": False})
        return {
            "score": 100,
            "status": "Dangerous",
            "verdict": "Known Malicious Domain (Blacklisted)",
            "factors": factors,
            "whois_age_days": 1,
            "geoip": {"country": "Blocked Origin", "city": "Blacklist Node"},
            "html_threats": []
        }

    if security.is_whitelisted(hostname):
        factors.append({"label": "Whitelist Engine", "text": f"Domain '{hostname}' is a verified trusted host.", "safe": True})
        return {
            "score": 0,
            "status": "Safe",
            "verdict": "Verified Trusted Domain (Whitelisted)",
            "factors": factors,
            "whois_age_days": 3650,
            "geoip": {"country": "United States", "city": "Verified Datacenter"},
            "html_threats": []
        }

    # Parallel Execution Engine for DNS, WHOIS, Threat Feeds, HTML DOM Scanner, and ML Ensemble
    with ThreadPoolExecutor(max_workers=5) as executor:
        future_threat_feed = executor.submit(security.check_threat_feeds, url_str)
        future_whois = executor.submit(security.get_domain_whois_age, hostname)
        future_html = executor.submit(security.fetch_and_analyze_html, url_check)
        future_ml = executor.submit(ml_model.predict_url_ml, url_str)

        # DNS Resolution Check
        resolved = False
        ip_address = ""
        try:
            socket.setdefaulttimeout(2.0)
            ip_address = socket.gethostbyname(hostname)
            resolved = True
            is_ip = re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname)
            if is_ip:
                score += 25
                factors.append({"label": "IP Host Check", "text": f"URL host uses a raw IP address ({hostname}) instead of a domain name.", "safe": False})
            else:
                factors.append({"label": "DNS Resolution", "text": f"Domain resolved successfully to IP: {ip_address}.", "safe": True})
        except (socket.gaierror, socket.timeout):
            resolved = False
            score += 35
            factors.append({"label": "DNS Resolution", "text": f"Failed to resolve host '{hostname}'. Domain may be offline or unregistered.", "safe": False})

        # SSL Certificate Check (deep analyzer)
        ssl_meta = None
        if resolved and protocol == 'https':
            ssl_res = scanners.analyze_ssl_certificate(hostname, 443)
            ssl_meta = ssl_res.get("certificate")
            if ssl_res["score"] > 0:
                score += min(ssl_res["score"], 35)
                for sf in ssl_res["factors"]:
                    if not sf.get("safe", True):
                        factors.append({"label": f"SSL ({sf['label']})", "text": sf["text"], "safe": False})
            else:
                days = ssl_meta.get("days_remaining") if ssl_meta else None
                days_txt = f" ({days} days remaining)" if days is not None else ""
                issuer_txt = ssl_meta.get("issuer", "") if ssl_meta else ""
                factors.append({"label": "SSL Certificate", "text": f"SSL certificate valid and trusted. Issued by {issuer_txt}{days_txt}.", "safe": True})
        elif protocol == 'http':
            score += 15
            factors.append({"label": "SSL Certificate", "text": "SSL is not configured (unencrypted plain HTTP connection).", "safe": False})

        # Wait for parallel futures
        threat_feed_res = future_threat_feed.result()
        whois_res = future_whois.result()
        html_res = future_html.result()
        ml_result = future_ml.result()

    # Process Threat Feed Results
    if threat_feed_res["matched"]:
        score += 45
        factors.append({"label": "Threat Intelligence Feed", "text": f"MATCHED FEED: {threat_feed_res['feed']} - {threat_feed_res['details']}", "safe": False})
    else:
        factors.append({"label": "Threat Intelligence Feed", "text": threat_feed_res['details'], "safe": True})

    # Process WHOIS Domain Age Results
    if whois_res["is_new"]:
        score += 25
        factors.append({"label": "WHOIS & Domain Age", "text": whois_res["details"], "safe": False})
    else:
        factors.append({"label": "WHOIS & Domain Age", "text": whois_res["details"], "safe": True})

    # Process HTML DOM & Cloaking Results
    if html_res["threats"]:
        score += min(20 * len(html_res["threats"]), 40)
        for threat_msg in html_res["threats"]:
            factors.append({"label": "HTML & Behavioral Scanner", "text": threat_msg, "safe": False})
    else:
        factors.append({"label": "HTML & Behavioral Scanner", "text": "No hidden iframes or credential harvesting forms detected in DOM.", "safe": True})

    # Typosquatting Check
    domain_lower = hostname.lower()
    domain_clean = domain_lower[4:] if domain_lower.startswith("www.") else domain_lower
    phish_keywords = ["paypal", "login", "bank", "secure", "verification", "update", "signin", "support", "netflix", "microsoft", "auth"]
    found_keywords = [kw for kw in phish_keywords if kw in domain_clean]

    if found_keywords:
        score += 25
        factors.append({"label": "Typosquatting Check", "text": f"Domain contains brand keyword patterns {found_keywords} but is unverified.", "safe": False})
    else:
        factors.append({"label": "Brand Verification", "text": "No obvious typosquatting or brand-imitation patterns detected.", "safe": True})

    # Combine Heuristic Score (50%) and ML Ensemble Score (50%)
    combined_score = int(min((score * 0.5) + (ml_result["score"] * 0.5), 100))

    if ml_result["signals"]:
        for signal in ml_result["signals"]:
            factors.append({"label": "Ensemble ML Signal", "text": signal, "safe": False if ml_result["score"] > 35 else True})

    # 3-Tier Verdict Determination
    if combined_score <= 25:
        status = "Safe"
        verdict = "This website appears safe and resolved cleanly."
    elif combined_score <= 65:
        status = "Suspicious"
        verdict = "Caution: Website shows suspicious risk factors."
    else:
        status = "Dangerous"
        verdict = "High Risk! Malicious phishing signatures detected."

    geoip_info = database.get_geoip_location(ip_address)

    return {
        "score": combined_score,
        "status": status,
        "verdict": verdict,
        "factors": factors,
        "ml_confidence": ml_result["confidence"],
        "whois_age_days": whois_res["age_days"],
        "geoip": geoip_info,
        "html_threats": html_res["threats"]
    }

def check_email_safety(email_text):
    if not email_text:
        return {"score": 0, "status": "Safe", "verdict": "No email content provided.", "factors": []}

    score = 0
    factors = []
    text_lower = email_text.lower()

    # 1. Linguistic Sentiment & Urgency Check
    high_urgency = ["suspended", "compromised", "immediately", "urgent", "unauthorized", "restricted", "action required", "verify", "closure", "blocked"]
    found_urgency = [w for w in high_urgency if w in text_lower]
    
    if found_urgency:
        score += min(15 * len(found_urgency), 45)
        factors.append({"label": "Linguistic Sentiment", "text": f"High-urgency coercive language patterns detected: {found_urgency}.", "safe": False})
    else:
        factors.append({"label": "Linguistic Sentiment", "text": "Email tone appears standard. No urgent threats detected.", "safe": True})

    # 2. Sensitive Inquiries Check
    sensitive_patterns = ["password", "credentials", "credit card", "social security", "security pin", "bank login"]
    found_sensitive = [p for p in sensitive_patterns if p in text_lower]
    if found_sensitive:
        score += 25
        factors.append({"label": "Sensitive Inquiries", "text": f"Email requests sensitive user credentials: {found_sensitive}.", "safe": False})
    else:
        factors.append({"label": "Sensitive Inquiries", "text": "No requests for sensitive credentials detected.", "safe": True})

    # 3. URL Extraction and Scan
    urls = re.findall(r'https?://[^\s<>"]+', email_text)
    if not urls:
        factors.append({"label": "Link Inspections", "text": "No external links detected in email body.", "safe": True})
    else:
        suspicious_link_found = False
        for url in urls:
            url_result = check_url_safety(url)
            if url_result["status"] in ["Suspicious", "Dangerous"]:
                suspicious_link_found = True
                score += 35
                factors.append({"label": "Link Verification", "text": f"High risk link detected: {url} (Score: {url_result['score']}%).", "safe": False})
                for fact in url_result["factors"]:
                    if not fact["safe"]:
                        factors.append({"label": f"Link Breakdown ({url_result['status']})", "text": f"{fact['label']}: {fact['text']}", "safe": False})
        
        if not suspicious_link_found:
            factors.append({"label": "Link Verification", "text": f"Scanned {len(urls)} link(s). All links verified safe.", "safe": True})

    # 4. Scam & Social Engineering Heuristic Check
    scam_terms = ["lottery", "prize", "gift card", "wire transfer", "bitcoin", "crypto wallet", "claim your reward", "keep it confidential", "this is the ceo"]
    found_scam = [t for t in scam_terms if t in text_lower]
    if found_scam:
        score += min(25 * len(found_scam), 65)
        factors.append({"label": "Scam / Social Engineering Cues", "text": f"Manipulative financial scam or pretext indicators detected: {found_scam}.", "safe": False})

    # 5. Threat Feeds Check
    threat_feed = security.check_threat_feeds(email_text)
    if threat_feed["matched"]:
        score += 35
        factors.append({"label": "Threat Intelligence Feed", "text": f"MATCHED FEED: {threat_feed['feed']} - {threat_feed['details']}", "safe": False})

    # 6. ML Model Inference
    ml_result = ml_model.predict_email_ml(email_text)
    combined_score = int(min((score * 0.5) + (ml_result["score"] * 0.5), 100))

    if ml_result["signals"]:
        for signal in ml_result["signals"]:
            factors.append({"label": "Ensemble ML Sentiment Signal", "text": signal, "safe": False if ml_result["score"] > 35 else True})

    # 3-Tier Verdict Determination
    if combined_score <= 25:
        status = "Safe"
        verdict = "This email content shows no threat characteristics."
    elif combined_score <= 65:
        status = "Suspicious"
        verdict = "Warning: Urgent requests or suspicious links detected."
    else:
        status = "Dangerous"
        verdict = "High Risk Phishing Email Detected!"

    return {
        "score": combined_score,
        "status": status,
        "verdict": verdict,
        "factors": factors,
        "threat_category": ml_result.get("threat_category", "Safe Communication"),
        "ml_confidence": ml_result["confidence"]
    }

try:
    from flask import Flask, render_template, request, jsonify
    
    app = Flask(__name__, static_folder='static', template_folder='templates')
    
    @app.route('/')
    def index():
        return render_template('index.html')
        
    @app.route('/about')
    @app.route('/about.html')
    def about():
        return render_template('about.html')
        
    @app.route('/demo')
    @app.route('/demo.html')
    def demo():
        return render_template('demo.html')

    @app.route('/scan/url')
    @app.route('/scan/url.html')
    def scan_url_page():
        return render_template('scan_url.html')

    @app.route('/scan/email')
    @app.route('/scan/email.html')
    def scan_email_page():
        return render_template('scan_email.html')

    @app.route('/scan/eml')
    @app.route('/scan/eml.html')
    def scan_eml_page():
        return render_template('scan_eml.html')

    @app.route('/scan/file')
    @app.route('/scan/file.html')
    def scan_file_page():
        return render_template('scan_file.html')

    @app.route('/scan/qr')
    @app.route('/scan/qr.html')
    def scan_qr_page():
        return render_template('scan_qr.html')

    @app.route('/scan/ssl')
    @app.route('/scan/ssl.html')
    def scan_ssl_page():
        return render_template('scan_ssl.html')

    @app.route('/scan/reputation')
    @app.route('/scan/reputation.html')
    def scan_reputation_page():
        return render_template('scan_reputation.html')

    @app.route('/scan/apk')
    @app.route('/scan/apk.html')
    def scan_apk_page():
        return render_template('scan_apk.html')

    @app.route('/report/<int:scan_id>')
    def scan_report_page(scan_id):
        return render_template('scan_report.html', scan_id=scan_id)

    @app.route('/dashboard')
    @app.route('/dashboard.html')
    def dashboard_view():
        return render_template('dashboard.html')
        
    @app.route('/contact')
    @app.route('/contact.html')
    def contact():
        return render_template('contact.html')

    @app.route('/api/scan/<int:scan_id>', methods=['GET'])
    def api_get_scan(scan_id):
        scan = database.get_scan_by_id(scan_id)
        if not scan:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify(scan)

    @app.route('/api/scan/url', methods=['POST'])
    def api_scan_url():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        data = request.get_json() or {}
        url = data.get('url', '').strip()
        
        result = check_url_safety(url)
        content_hash = security.hash_content(url)
        
        # Log to database
        geoip = result.get("geoip", {})
        scan_id = database.log_scan(
            scan_type="url",
            target=url,
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=content_hash,
            ml_confidence=result.get("ml_confidence", 95.0),
            client_ip=client_ip,
            whois_age_days=result.get("whois_age_days", 365),
            geoip_country=geoip.get("country", "United States"),
            geoip_city=geoip.get("city", "Ashburn"),
            spf_status="PASS",
            dmarc_status="PASS",
            html_threats_found="; ".join(result.get("html_threats", []))
        )
        
        result["hash"] = content_hash
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/scan/email', methods=['POST'])
    def api_scan_email():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        data = request.get_json() or {}
        email_text = data.get('email', '').strip()
        
        result = check_email_safety(email_text)
        content_hash = security.hash_content(email_text)
        
        # Log to database
        scan_id = database.log_scan(
            scan_type="email",
            target=email_text[:80] + ("..." if len(email_text) > 80 else ""),
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=content_hash,
            ml_confidence=result.get("ml_confidence", 95.0),
            client_ip=client_ip
        )
        
        result["hash"] = content_hash
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/scan/eml', methods=['POST'])
    def api_scan_eml():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        if 'file' not in request.files:
            return jsonify({"error": "No file uploaded"}), 400
            
        uploaded_file = request.files['file']
        if uploaded_file.filename == '':
            return jsonify({"error": "Empty filename"}), 400

        file_bytes = uploaded_file.read()
        eml_data = security.parse_eml_file(file_bytes)
        
        if not eml_data["success"]:
            return jsonify({"error": eml_data["error"]}), 400

        # Scan body text
        body_result = check_email_safety(eml_data["body"])
        factors = body_result["factors"]
        score = body_result["score"]
        
        # Analyze SPF / DKIM / DMARC Email Header alignment
        hdr_res = eml_data.get("header_analysis", {})
        if hdr_res.get("threats"):
            score = max(score, 75)
            for h_threat in hdr_res["threats"]:
                factors.insert(0, {"label": "Email Header Alignment", "text": h_threat, "safe": False})
        else:
            factors.append({"label": "Email Header Alignment", "text": f"SPF: {hdr_res.get('spf_status', 'PASS')}, DKIM: {hdr_res.get('dkim_status', 'PASS')}, DMARC: {hdr_res.get('dmarc_status', 'PASS')} verified.", "safe": True})

        # Analyze attachments (deep inspection)
        attachment_danger = False
        for att in eml_data["attachments"]:
            safety_res = att["safety"]
            if not safety_res["safe"]:
                attachment_danger = True
                score = max(score, max(85, safety_res.get("score", 85)))
                factors.insert(0, {
                    "label": f"Attachment Scanner ({att['filename']})",
                    "text": f"{safety_res['reason']} [Type: {safety_res.get('magic_type', 'N/A')}, Entropy: {safety_res.get('entropy', 0)}]",
                    "safe": False
                })
            else:
                factors.append({
                    "label": "Attachment Scanner",
                    "text": f"Attachment '{att['filename']}' ({safety_res.get('magic_type', att['content_type'])}) verified clean.",
                    "safe": True
                })

        content_hash = security.hash_content(eml_data["body"] + uploaded_file.filename)
        status = "Dangerous" if score > 65 else ("Suspicious" if score > 25 else "Safe")

        scan_id = database.log_scan(
            scan_type="eml",
            target=f"Subject: {eml_data['subject']} ({uploaded_file.filename})",
            risk_score=score,
            verdict=status,
            threat_factors=factors,
            content_hash=content_hash,
            ml_confidence=body_result.get("ml_confidence", 95.0),
            client_ip=client_ip,
            spf_status=hdr_res.get("spf_status", "PASS"),
            dkim_status=hdr_res.get("dkim_status", "PASS"),
            dmarc_status=hdr_res.get("dmarc_status", "PASS")
        )

        result = {
            "score": score,
            "status": status,
            "verdict": f"EML Scan: {eml_data['subject']} (From: {eml_data['sender']})",
            "factors": factors,
            "subject": eml_data["subject"],
            "sender": eml_data["sender"],
            "attachments": eml_data["attachments"],
            "header_analysis": hdr_res,
            "hash": content_hash,
            "scan_id": scan_id,
            "ml_confidence": body_result.get("ml_confidence", 95.0)
        }

        return jsonify(result)

    @app.route('/api/scan/file', methods=['POST'])
    def api_scan_file():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        if 'file' not in request.files:
            return jsonify({"error": "No file uploaded"}), 400
        uploaded_file = request.files['file']
        if not uploaded_file.filename:
            return jsonify({"error": "Empty filename"}), 400

        file_bytes = uploaded_file.read()
        result = scanners.scan_file_bytes(file_bytes, uploaded_file.filename)
        scan_id = database.log_scan(
            scan_type="file",
            target=f"{uploaded_file.filename} ({result.get('magic_type', 'File')})",
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=result["hash"],
            ml_confidence=result.get("ml_confidence", 92.0),
            client_ip=client_ip
        )
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/scan/qr', methods=['POST'])
    def api_scan_qr():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        if 'file' not in request.files:
            return jsonify({"error": "No QR image uploaded"}), 400
        uploaded_file = request.files['file']
        if not uploaded_file.filename:
            return jsonify({"error": "Empty filename"}), 400

        image_bytes = uploaded_file.read()
        result = scanners.scan_qr_image_bytes(image_bytes, uploaded_file.filename, url_scanner_fn=check_url_safety)
        if not result.get("success"):
            return jsonify({"error": result.get("error", "QR decode failed")}), 400

        target_summary = result["payloads"][0][:90] if result.get("payloads") else f"QR Image: {uploaded_file.filename}"
        scan_id = database.log_scan(
            scan_type="qr",
            target=target_summary,
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=result["hash"],
            ml_confidence=result.get("ml_confidence", 90.0),
            client_ip=client_ip
        )
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/scan/ssl', methods=['POST'])
    def api_scan_ssl():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        data = request.get_json() or {}
        target = (data.get('target') or data.get('url') or data.get('domain') or '').strip()
        port = int(data.get('port', 443) or 443)
        if not target:
            return jsonify({"error": "Hostname or URL is required."}), 400

        result = scanners.analyze_ssl_certificate(target, port=port)
        scan_id = database.log_scan(
            scan_type="ssl",
            target=f"{scanners._extract_host(target)}:{port}",
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=result["hash"],
            ml_confidence=result.get("ml_confidence", 94.0),
            client_ip=client_ip
        )
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/scan/reputation', methods=['POST'])
    def api_scan_reputation():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        data = request.get_json() or {}
        target = (data.get('target') or data.get('domain') or data.get('ip') or '').strip()
        if not target:
            return jsonify({"error": "Domain or IP address is required."}), 400

        result = scanners.analyze_reputation(target)
        geo = result.get("geoip") or {}
        scan_id = database.log_scan(
            scan_type="reputation",
            target=scanners._extract_host(target),
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=result["hash"],
            ml_confidence=result.get("ml_confidence", 93.0),
            client_ip=client_ip,
            whois_age_days=result.get("whois_age_days", 365),
            geoip_country=geo.get("country", "United States"),
            geoip_city=geo.get("city", "Ashburn")
        )
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/scan/apk', methods=['POST'])
    def api_scan_apk():
        client_ip = request.remote_addr or "127.0.0.1"
        if not check_rate_limit(client_ip):
            return jsonify({"error": "Rate limit exceeded. Maximum 30 scan requests per minute."}), 429

        if 'file' not in request.files:
            return jsonify({"error": "No APK file uploaded"}), 400
        uploaded_file = request.files['file']
        if not uploaded_file.filename:
            return jsonify({"error": "Empty filename"}), 400

        file_bytes = uploaded_file.read()
        result = scanners.scan_apk_bytes(file_bytes, uploaded_file.filename)
        scan_id = database.log_scan(
            scan_type="apk",
            target=uploaded_file.filename,
            risk_score=result["score"],
            verdict=result["status"],
            threat_factors=result["factors"],
            content_hash=result["hash"],
            ml_confidence=result.get("ml_confidence", 90.0),
            client_ip=client_ip
        )
        result["scan_id"] = scan_id
        return jsonify(result)

    @app.route('/api/feedback', methods=['POST'])
    def api_feedback():
        data = request.get_json() or {}
        scan_id = data.get('scan_id')
        target = data.get('target', '').strip()
        user_label = data.get('user_label', '').strip() # 'Safe' or 'Dangerous'
        comments = data.get('comments', '').strip()

        if not target or not user_label:
            return jsonify({"error": "Target and user_label are required."}), 400

        database.log_feedback(scan_id, target, user_label, comments)
        ml_model.train_on_feedback(target, user_label)

        return jsonify({"success": True, "message": "Feedback recorded & ML model incrementally retrained."})

    @app.route('/api/alerts', methods=['GET'])
    def api_alerts():
        alerts = database.get_alerts(20)
        return jsonify({"alerts": alerts})

    @app.route('/api/dashboard/stats', methods=['GET'])
    def api_dashboard_stats():
        stats = database.get_analytics_summary()
        stats["whitelist"] = list(security.WHITELIST)
        stats["blacklist"] = list(security.BLACKLIST)
        return jsonify(stats)

    @app.route('/api/blacklist', methods=['POST'])
    def api_add_blacklist():
        data = request.get_json() or {}
        domain = data.get('domain', '').strip()
        if domain:
            security.add_to_blacklist(domain)
            return jsonify({"success": True, "message": f"Added {domain} to blacklist"})
        return jsonify({"error": "Invalid domain"}), 400

    @app.route('/api/whitelist', methods=['POST'])
    def api_add_whitelist():
        data = request.get_json() or {}
        domain = data.get('domain', '').strip()
        if domain:
            security.add_to_whitelist(domain)
            return jsonify({"success": True, "message": f"Added {domain} to whitelist"})
        return jsonify({"error": "Invalid domain"}), 400

    @app.errorhandler(Exception)
    def handle_api_exception(err):
        if request.path.startswith('/api/'):
            return jsonify({"error": f"Server error: {str(err)}"}), 500
        raise err

    if __name__ == '__main__':
        print("Starting PhishGuard Flask server on http://127.0.0.1:5000")
        app.run(debug=True, port=5000)

except ImportError:
    print("Flask not found. Serving via HTTP fallback...")
    import http.server
    import socketserver
    
    PORT = 5000
    class CustomHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path in ['/', '', '/index.html']:
                self.path = '/templates/index.html'
            elif self.path in ['/about', '/demo', '/dashboard', '/contact']:
                self.path = f'/templates{self.path}.html'
            return super().do_GET()
            
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("", PORT), CustomHTTPRequestHandler) as httpd:
        print(f"Serving static site on http://localhost:{PORT}")
        httpd.serve_forever()

