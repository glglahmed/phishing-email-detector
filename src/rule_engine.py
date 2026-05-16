import re
import urllib.request

# ─────────────────────────────────────────
# WEIGHTED RULE ENGINE
# ─────────────────────────────────────────
RULES = [
    # Urgency & Pressure
    (["urgent", "immediately", "act now", "limited time", "expires", "deadline", "last chance", "hurry"], "Urgent language", 20),
    (["verify", "confirm", "validate", "authenticate", "update your info"], "Credential request", 25),
    (["click here", "click the link", "click below", "follow this link"], "Suspicious link phrase", 20),
    (["winner", "congratulations", "you have won", "prize", "lottery", "reward", "gift card"], "Prize/Scam offer", 25),
    (["password", "username", "login", "sign in", "credentials", "account details"], "Login info request", 25),
    (["suspended", "locked", "restricted", "disabled", "blocked", "terminated"], "Account threat", 20),
    (["bank", "paypal", "netflix", "amazon", "apple", "microsoft", "google", "facebook"], "Brand impersonation", 15),
    (["social security", "ssn", "tax", "irs", "refund", "invoice"], "Financial/Gov scam", 25),
    (["free", "offer", "discount", "coupon", "cash", "money", "investment"], "Financial bait", 15),
    (["unusual activity", "suspicious login", "unauthorized", "security alert", "breach"], "Security scare tactic", 20),
    (["dear customer", "dear user", "dear account holder", "valued member"], "Generic greeting", 10),
    (["do not share", "confidential", "private", "do not reply"], "Deceptive instruction", 10),

    # Arabic phishing patterns
    (["عاجل", "فوراً", "على الفور", "لا تتأخر"], "لغة عاجلة عربية", 20),
    (["تحقق", "كلمة المرور", "بيانات الدخول", "تسجيل الدخول"], "طلب بيانات دخول", 25),
    (["اضغط هنا", "انقر هنا", "الرابط"], "رابط مشبوه", 20),
    (["مبروك", "جائزة", "اربح", "فزت"], "احتيال جوائز", 25),
    (["حسابك موقوف", "تم تعليق", "محظور"], "تهديد الحساب", 20),
    (["بنك", "باي بال", "فيزا", "ماستر كارد"], "انتحال هوية مالية", 20),
]


def rule_check(text):
    text_lower = text.lower()
    flags = []
    score = 0

    for keywords, label, points in RULES:
        if any(k in text_lower for k in keywords):
            flags.append(f"{label} (+{points})")
            score += points

    return min(score, 100), flags


# ─────────────────────────────────────────
# URL DEEP SCANNER
# ─────────────────────────────────────────
SHORT_DOMAINS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "tiny.cc", "rb.gy", "cutt.ly"]
SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "confirm", "password", "signin", "webscr", "banking"]


def expand_url(url, timeout=4):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        response = urllib.request.urlopen(req, timeout=timeout)
        final = response.geturl()
        return final if final != url else None
    except:
        return None


def url_attachment_check(text, score, flags):
    urls = re.findall(r"http[s]?://[^\s<>\"']+", text)

    if urls:
        score += 20
        flags.append(f"Contains {len(urls)} URL(s) (+20)")

        for url in urls:
            url_lower = url.lower()

            # Shortened URL
            if any(s in url_lower for s in SHORT_DOMAINS):
                score += 20
                expanded = expand_url(url)
                if expanded:
                    flags.append(f"Shortened URL expanded → {expanded[:60]} (+20)")
                else:
                    flags.append(f"Shortened URL detected — destination hidden (+20)")

            # Suspicious keywords in URL
            matched_kw = [k for k in SUSPICIOUS_KEYWORDS if k in url_lower]
            if matched_kw:
                score += 15
                flags.append(f"Suspicious URL keywords: {', '.join(matched_kw)} (+15)")

            # IP-based URL
            if re.search(r"http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
                score += 25
                flags.append(f"IP-based URL — no domain (+25)")

            # HTTP (not HTTPS)
            if url.startswith("http://"):
                score += 10
                flags.append(f"Insecure HTTP link (+10)")

            # Very long URL
            if len(url) > 100:
                score += 10
                flags.append(f"Very long URL ({len(url)} chars) (+10)")

            # Too many subdomains
            domain_part = re.sub(r"http[s]?://", "", url).split("/")[0]
            if domain_part.count(".") > 3:
                score += 15
                flags.append(f"Too many subdomains in URL (+15)")

    # Suspicious attachments
    attachments = [".exe", ".zip", ".bat", ".scr", ".js", ".vbs", ".cmd"]
    found_att = [ext for ext in attachments if ext in text.lower()]
    if found_att:
        score += 25
        flags.append(f"Suspicious attachment type: {', '.join(found_att)} (+25)")

    return min(score, 100), flags


# ─────────────────────────────────────────
# MESSAGE LENGTH CHECK
# ─────────────────────────────────────────
def length_check(text, score, flags):
    words = len(text.split())

    if words < 5:
        score += 20
        flags.append(f"Very short message ({words} words) (+20)")
    elif words > 300:
        score += 10
        flags.append(f"Very long message ({words} words) (+10)")

    return min(score, 100), flags