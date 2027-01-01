"""Advanced URL checks for CyberShield-AI (standard library only).

Pure checks (brand impersonation, shorteners, open-redirect parameters,
suspicious TLDs, ports) run instantly. Network checks (redirect chain,
domain age via RDAP, TLS certificate, login-form inspection) are bounded
by short timeouts, refuse private/loopback targets, and degrade to
"unknown" instead of failing the scan.
"""

import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# Brand token -> official registrable domains.
BRAND_DOMAINS = {
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "googlepay": {"pay.google.com", "google.com"},
    "gpay": {"pay.google.com", "google.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfcbank": {"hdfcbank.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com"},
    "icicibank": {"icicibank.com"},
    "icici": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "flipkart": {"flipkart.com"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "telegram": {"telegram.org", "t.me"},
    "irctc": {"irctc.co.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "npci": {"npci.org.in"},
    "paypal": {"paypal.com"},
    "netflix": {"netflix.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "google.co.in", "youtube.com"},
    "youtube": {"youtube.com", "youtu.be"},
    "jio": {"jio.com", "jiofiber.in"},
    "airtel": {"airtel.in", "airtel.com"},
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink",
    "short.io", "s.id", "qr.ae", "v.gd", "clck.ru", "lnkd.in", "wa.link",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "loan", "work", "gq", "cf", "tk",
    "ml", "ga", "buzz", "rest", "quest", "sbs", "cfd", "bond", "cyou",
}

REDIRECT_PARAMS = {
    "url", "redirect", "redirect_url", "redirect_uri", "next", "return",
    "returnurl", "return_url", "continue", "dest", "destination", "goto",
    "target", "link", "out", "u",
}

# Two-part public suffixes we care about (registrable domain = 3 labels).
_TWO_PART_SUFFIXES = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "bank.in", "co.uk",
    "com.au", "co.jp", "com.br", "co.nz", "com.sg",
}

_HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "@": "a", "$": "s", "!": "i", "|": "l",
})


def registrable_domain(hostname):
    host = (hostname or "").lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _normalize_label(label):
    text = label.lower().translate(_HOMOGLYPHS)
    text = text.replace("rn", "m").replace("vv", "w").replace("-", "")
    return re.sub(r"[^a-z0-9]", "", text)


def _levenshtein(a, b):
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (ca != cb),
            ))
        previous = current
    return previous[-1]


def check_brand_impersonation(hostname):
    """Return (points, reason, brand) if the host imitates a known brand."""
    host = (hostname or "").lower()
    if not host:
        return 0, None, None
    reg = registrable_domain(host)
    labels = host.split(".")
    # Labels that are not part of the registrable domain (subdomains).
    reg_label_count = len(reg.split("."))
    subdomain_labels = labels[:-reg_label_count] if len(labels) > reg_label_count else []
    main_label = reg.split(".")[0]

    for brand, official in BRAND_DOMAINS.items():
        if reg in official or any(host == d or host.endswith("." + d) for d in official):
            continue
        normalized_main = _normalize_label(main_label)
        # Homoglyph twin: amaz0n, g00gle, paytrn written with lookalike
        # characters so it reads as the brand but is a different domain.
        if normalized_main == brand and main_label != brand:
            return 35, (
                f"Domain imitates '{brand}' with lookalike characters; "
                f"the official site is {sorted(official)[0]}"
            ), brand
        # Exact brand name on a non-official domain: paytm.xyz, sbi.top...
        if main_label == brand:
            return 30, (
                f"Domain uses the '{brand}' name but is not the official "
                f"{sorted(official)[0]} website"
            ), brand
        # Brand name inside the registrable label: paytm-secure, sbiupdate...
        if brand in normalized_main and normalized_main != brand:
            return 30, (
                f"Domain imitates '{brand}' but is not the official "
                f"{sorted(official)[0]} website"
            ), brand
        # Homoglyph / typo lookalike: paytrn, g00gle, amaz0n, instagran...
        if len(brand) >= 4 and normalized_main != brand:
            distance = _levenshtein(normalized_main, brand)
            if distance == 1 or (distance == 2 and len(brand) >= 7):
                return 35, (
                    f"Domain looks like a misspelled copy of '{brand}' "
                    f"(official: {sorted(official)[0]})"
                ), brand
        # Brand hidden in a subdomain: paytm.secure-login.xyz
        for label in subdomain_labels:
            if _normalize_label(label) == brand:
                return 30, (
                    f"'{brand}' appears only in a subdomain; the real site "
                    f"is {reg}, not the official {sorted(official)[0]}"
                ), brand
    return 0, None, None


def pure_url_checks(url):
    """Instant, offline checks. Returns (points, reasons, details)."""
    points = 0
    reasons = []
    details = {}
    parsed = urllib.parse.urlparse(url)
    hostname = (parsed.hostname or "").lower()
    reg = registrable_domain(hostname)
    details["registrable_domain"] = reg

    brand_points, brand_reason, brand = check_brand_impersonation(hostname)
    if brand_reason:
        points += brand_points
        reasons.append(brand_reason)
        details["impersonated_brand"] = brand

    if reg in URL_SHORTENERS or hostname in URL_SHORTENERS:
        points += 12
        reasons.append("Shortened link hides the final destination")
        details["url_shortener"] = True

    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDS:
        points += 10
        reasons.append(f"Domain uses a high-abuse ending (.{tld})")
        details["suspicious_tld"] = tld

    try:
        port = parsed.port
    except ValueError:
        port = None
        points += 10
        reasons.append("URL contains an invalid port")
    if port and port not in (80, 443):
        points += 8
        reasons.append(f"Unusual port {port} in URL")
        details["port"] = port

    if parsed.username or parsed.password:
        points += 15
        reasons.append("URL embeds a username/password before the real domain")

    # Open-redirect style parameter pointing at a different domain.
    query = urllib.parse.parse_qs(parsed.query)
    for key, values in query.items():
        if key.lower() not in REDIRECT_PARAMS:
            continue
        for value in values:
            target_host = urllib.parse.urlparse(value).hostname
            if target_host and registrable_domain(target_host) != reg:
                points += 15
                reasons.append(
                    f"Link redirects through a parameter to {target_host}"
                )
                details["redirect_parameter_target"] = target_host
                break

    # Encoded characters hiding the real path/host text.
    if re.search(r"%[0-9a-fA-F]{2}", hostname):
        points += 10
        reasons.append("Encoded characters hidden in the domain name")

    return min(points, 45), reasons, details


# ---------------------------------------------------------------
# Network checks (bounded, SSRF-guarded)
# ---------------------------------------------------------------

def _is_public_host(hostname):
    """True only if every resolved address is a public IP."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError):
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if (
            ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        ):
            return False
    return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_redirect_chain(url, max_hops=5, timeout=3.0, max_bytes=262144):
    """Follow redirects manually, refusing private targets.

    Returns dict with chain, final_url, status, and (for HTML) a capped
    body sample. Never raises.
    """
    chain = []
    current = url
    body = b""
    content_type = ""
    status = None
    opener = urllib.request.build_opener(_NoRedirect)
    for _ in range(max_hops + 1):
        parsed = urllib.parse.urlparse(current)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return {"chain": chain, "final_url": current, "status": status,
                    "error": "unsupported_scheme", "body": b"", "content_type": ""}
        if not _is_public_host(parsed.hostname):
            return {"chain": chain, "final_url": current, "status": status,
                    "error": "non_public_target", "body": b"", "content_type": ""}
        request = urllib.request.Request(
            current,
            headers={"User-Agent": "CyberShield-AI-Scanner/1.0",
                     "Accept": "text/html,*/*;q=0.5"},
            method="GET",
        )
        try:
            response = opener.open(request, timeout=timeout)
            status = response.status
            content_type = response.headers.get("Content-Type", "")
            if "html" in content_type.lower():
                body = response.read(max_bytes)
            response.close()
            chain.append({"url": current, "status": status})
            break
        except urllib.error.HTTPError as error:
            status = error.code
            chain.append({"url": current, "status": status})
            location = error.headers.get("Location") if error.headers else None
            if status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                continue
            content_type = error.headers.get("Content-Type", "") if error.headers else ""
            break
        except Exception:
            return {"chain": chain, "final_url": current, "status": status,
                    "error": "fetch_failed", "body": b"", "content_type": ""}
    return {"chain": chain, "final_url": current, "status": status,
            "error": None, "body": body, "content_type": content_type}


def check_login_form(body_bytes, page_url):
    """Detect password/OTP forms and forms posting to another domain."""
    if not body_bytes:
        return 0, [], {}
    html = body_bytes.decode("utf-8", errors="ignore").lower()
    points, reasons, details = 0, [], {}
    page_reg = registrable_domain(urllib.parse.urlparse(page_url).hostname or "")

    if 'type="password"' in html or "type='password'" in html:
        points += 12
        reasons.append("Page asks for a password")
        details["password_field"] = True
    if re.search(r"\botp\b|one[- ]time (password|code)", html):
        points += 12
        reasons.append("Page mentions OTP / one-time code")
        details["otp_mention"] = True

    for action in re.findall(r"<form[^>]*action\s*=\s*[\"']([^\"']+)[\"']", html):
        action_host = urllib.parse.urlparse(
            urllib.parse.urljoin(page_url, action)).hostname
        if action_host and registrable_domain(action_host) != page_reg:
            points += 20
            reasons.append(
                f"Form on this page sends data to a different domain ({action_host})"
            )
            details["form_action_domain"] = action_host
            break
    return min(points, 32), reasons, details


def domain_age_days(domain, timeout=3.0):
    """Domain age in days via RDAP, or None when unknown. Never raises."""
    if not domain or "." not in domain:
        return None
    request = urllib.request.Request(
        f"https://rdap.org/domain/{urllib.parse.quote(domain)}",
        headers={"Accept": "application/rdap+json",
                 "User-Agent": "CyberShield-AI-Scanner/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read(524288).decode("utf-8", "ignore"))
    except Exception:
        return None
    for event in data.get("events", []):
        if event.get("eventAction") == "registration" and event.get("eventDate"):
            try:
                created = datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00"))
            except ValueError:
                return None
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            return max(0, (datetime.now(timezone.utc) - created).days)
    return None


def tls_certificate_info(hostname, timeout=3.0):
    """Issuer + days until expiry for https hosts, or None. Never raises."""
    if not hostname:
        return None
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
    except Exception:
        return None
    info = {}
    issuer = dict(x[0] for x in cert.get("issuer", []) if x)
    if issuer.get("organizationName"):
        info["issuer"] = issuer["organizationName"]
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expiry = expiry.replace(tzinfo=timezone.utc)
            info["expires_in_days"] = (expiry - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    return info or None


def advanced_url_analysis(url, *, network=True, timeout=3.0):
    """Full advanced pass. Returns points (0-60), reasons, details."""
    points, reasons, details = pure_url_checks(url)
    parsed = urllib.parse.urlparse(url)
    hostname = (parsed.hostname or "").lower()
    reg = details.get("registrable_domain") or registrable_domain(hostname)
    details["network_checked"] = False

    if not network or not hostname:
        return min(points, 60), reasons, details

    details["network_checked"] = True

    fetched = fetch_redirect_chain(url, timeout=timeout)
    chain = fetched.get("chain") or []
    final_url = fetched.get("final_url") or url
    details["redirect_chain"] = chain
    details["final_url"] = final_url
    details["final_domain"] = registrable_domain(
        urllib.parse.urlparse(final_url).hostname or "")
    if fetched.get("error"):
        details["fetch_error"] = fetched["error"]
    if len(chain) > 1:
        details["redirect_count"] = len(chain) - 1
        if details["final_domain"] and details["final_domain"] != reg:
            points += 12
            reasons.append(
                f"Link redirects to a different domain: {details['final_domain']}"
            )
            # The final domain may itself impersonate a brand.
            final_host = urllib.parse.urlparse(final_url).hostname or ""
            bp, br, brand = check_brand_impersonation(final_host)
            if br and brand != details.get("impersonated_brand"):
                points += bp
                reasons.append(br)
                details["final_impersonated_brand"] = brand
        elif len(chain) - 1 >= 3:
            points += 6
            reasons.append(f"Link passes through {len(chain) - 1} redirects")

    form_points, form_reasons, form_details = check_login_form(
        fetched.get("body") or b"", final_url)
    # A password box alone is normal on a real login page; only count the
    # form signals when something else already looks wrong.
    if points >= 12 or form_details.get("form_action_domain"):
        points += form_points
        reasons.extend(form_reasons)
    details.update({k: v for k, v in form_details.items() if k not in details})

    age = domain_age_days(details.get("final_domain") or reg, timeout=timeout)
    details["domain_age_days"] = age
    if age is not None:
        if age < 30:
            points += 20
            reasons.append(f"Domain was registered only {age} days ago")
        elif age < 90:
            points += 12
            reasons.append(f"Domain is new ({age} days old)")
        elif age < 365:
            points += 5
            reasons.append(f"Domain is less than a year old ({age} days)")

    if parsed.scheme == "https":
        cert = tls_certificate_info(hostname, timeout=timeout)
        details["tls_certificate"] = cert
        if cert and cert.get("expires_in_days") is not None \
                and cert["expires_in_days"] < 0:
            points += 15
            reasons.append("HTTPS certificate has expired")

    # De-duplicate reasons, keep order.
    seen = set()
    unique_reasons = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            unique_reasons.append(reason)
    return min(points, 60), unique_reasons, details
