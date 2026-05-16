import os
import whois
import pandas as pd
from datetime import datetime, timezone

# ─────────────────────────────────────────
# BLACKLIST — always flagged regardless
# ─────────────────────────────────────────
BLACKLIST = [
    "paypa1.com", "arnazon.com", "micros0ft.com", "netfliix.com",
    "g00gle.com", "faceb00k.com", "linkedln.com", "twltter.com",
    "mailinator.com", "guerrillamail.com", "tempmail.com",
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
]

# ─────────────────────────────────────────
# LOAD TOP 500 DATASET
# ─────────────────────────────────────────
_top500 = None

def load_top500():
    global _top500
    if _top500 is not None:
        return _top500

    try:
        base = os.path.dirname(os.path.dirname(__file__))
        path = os.path.join(base, "data", "top500Domains.csv")
        df = pd.read_csv(path)

        # Normalize column names
        df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]

        # Build lookup dict: domain → authority score
        domain_col = [c for c in df.columns if "domain" in c][0]
        auth_col   = [c for c in df.columns if "authority" in c][0]

        _top500 = {}
        for _, row in df.iterrows():
            domain = str(row[domain_col]).strip().lower()
            # Remove www. prefix
            if domain.startswith("www."):
                domain = domain[4:]
            try:
                score = float(row[auth_col])
            except:
                score = 0
            _top500[domain] = score

        print(f"✅ Loaded {len(_top500)} domains from top500 dataset")
    except Exception as e:
        print(f"⚠️ Could not load top500 dataset: {e}")
        _top500 = {}

    return _top500


# ─────────────────────────────────────────
# WHOIS CHECKER
# ─────────────────────────────────────────
def whois_check(domain):
    result = {
        "domain": domain,
        "status": "unknown",
        "age_days": None,
        "registrar": None,
        "warning": None,
        "source": "whois"
    }

    try:
        w = whois.whois(domain)
        result["registrar"] = w.registrar if w.registrar else "Unknown"

        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        if creation:
            if hasattr(creation, 'tzinfo') and creation.tzinfo is not None:
                now = datetime.now(timezone.utc)
            else:
                now = datetime.now()

            age = (now - creation).days
            result["age_days"] = age

            if age >= 365 * 3:
                result["status"] = "trusted"
                result["warning"] = f"✅ Domain is {age} days old ({age//365} yrs) — well established"
            elif age >= 365:
                result["status"] = "ok"
                result["warning"] = f"🟡 Domain is {age} days old — relatively established"
            elif age >= 180:
                result["status"] = "caution"
                result["warning"] = f"🟠 Domain is only {age} days old — use caution"
            else:
                result["status"] = "suspicious"
                result["warning"] = f"⚠️ Domain is only {age} days old — very new, high risk!"
        else:
            result["status"] = "error"
            result["warning"] = "⚠️ Could not determine domain age"

    except Exception as e:
        result["status"] = "error"
        result["warning"] = f"Could not retrieve WHOIS: {str(e)[:60]}"

    return result


# ─────────────────────────────────────────
# MAIN FUNCTION
# ─────────────────────────────────────────
def check_whois(domain):
    """
    Smart domain checker:
    1. Blacklist check → always dangerous
    2. Top500 dataset → instant trust score
    3. WHOIS fallback → dynamic age check
    """
    domain = domain.lower().strip()

    # Remove www.
    if domain.startswith("www."):
        domain = domain[4:]

    result = {
        "domain": domain,
        "status": "unknown",
        "age_days": None,
        "registrar": None,
        "warning": None,
        "authority_score": None,
        "source": "unknown"
    }

    # ── 1. Blacklist check ──
    if domain in BLACKLIST:
        result["status"] = "blacklisted"
        result["source"] = "blacklist"
        result["warning"] = f"🔴 {domain} is a known malicious/disposable domain"
        return result

    # ── 2. Top500 dataset check ──
    top500 = load_top500()
    if domain in top500:
        score = top500[domain]
        result["authority_score"] = score
        result["source"] = "top500_dataset"

        if score >= 80:
            result["status"] = "trusted"
            result["warning"] = f"✅ Trusted domain — Authority Score: {score}/100 (Top 500 globally)"
        elif score >= 60:
            result["status"] = "ok"
            result["warning"] = f"🟡 Known domain — Authority Score: {score}/100"
        else:
            result["status"] = "caution"
            result["warning"] = f"🟠 Low authority domain — Score: {score}/100"

        return result

    # ── 3. WHOIS fallback ──
    result["source"] = "whois"
    whois_result = whois_check(domain)
    result.update(whois_result)
    return result