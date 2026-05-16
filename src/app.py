
# import streamlit as st
# import matplotlib.pyplot as plt
# import json
# import os
# import re
# import pandas as pd
# import urllib.request

# from whois_check import check_whois
# from preprocess import clean_text
# from rule_engine import rule_check, url_attachment_check, length_check
# from model_loader import load_model
# from explain import explain

# # ─────────────────────────────────────────
# # CONFIG
# # ─────────────────────────────────────────
# st.set_page_config(page_title="Phishing Detector", page_icon="📧", layout="centered")
# st.title("📧 Phishing Email Detector AI")
# st.caption("Hybrid AI System: Machine Learning + Rule-Based Detection")

# HISTORY_FILE = os.path.join(os.path.dirname(__file__), "..", "logs", "history.json")


# # ─────────────────────────────────────────
# # HISTORY FUNCTIONS
# # ─────────────────────────────────────────
# def save_to_history(subject, sender, verdict, score):
#     history = load_history()
#     history.append({
#         "subject": subject if subject else "No subject",
#         "sender": sender if sender else "Unknown",
#         "verdict": verdict,
#         "score": score,
#         "time": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M")
#     })
#     os.makedirs(os.path.dirname(HISTORY_FILE), exist_ok=True)
#     with open(HISTORY_FILE, "w") as f:
#         json.dump(history, f, indent=2)


# def load_history():
#     if os.path.exists(HISTORY_FILE):
#         with open(HISTORY_FILE, "r") as f:
#             return json.load(f)
#     return []


# # ─────────────────────────────────────────
# # DOMAIN REPUTATION CHECK
# # ─────────────────────────────────────────
# SUSPICIOUS_DOMAINS = [
#     "bit.ly", "tinyurl.com", "t.co", "goo.gl",
#     "mailinator.com", "guerrillamail.com", "tempmail.com",
#     "paypa1.com", "arnazon.com", "micros0ft.com",
#     "netfliix.com", "g00gle.com"
# ]

# TRUSTED_DOMAINS = [
#     "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
#     "microsoft.com", "apple.com", "amazon.com", "google.com",
#     "paypal.com", "netflix.com", "twitter.com", "facebook.com",
#     "instagram.com", "linkedin.com", "dropbox.com", "adobe.com",
#     "ebay.com", "bankofamerica.com", "chase.com", "wellsfargo.com"
# ]


# def check_domain_reputation(sender):
#     if not sender:
#         return None, None
#     match = re.search(r"@([\w\.-]+)", sender)
#     if not match:
#         return None, None
#     domain = match.group(1).lower()
#     if domain in SUSPICIOUS_DOMAINS:
#         return domain, "🔴 Suspicious domain"
#     elif domain in TRUSTED_DOMAINS:
#         return domain, "🟢 Trusted domain"
#     else:
#         for trusted in TRUSTED_DOMAINS:
#             base = trusted.split(".")[0]
#             if base in domain and domain != trusted:
#                 return domain, "🟠 Possible typosquatting"
#         return domain, "🟡 Unknown domain"


# # ─────────────────────────────────────────
# # EMAIL HEADER ANALYSIS
# # ─────────────────────────────────────────
# def analyze_header(header_text):
#     results = []
#     score = 0
#     sender_ip = None

#     if not header_text:
#         return results, score, sender_ip

#     header_lower = header_text.lower()
#     spf_pass = dkim_pass = dmarc_pass = False

#     if "spf=pass" in header_lower:
#         results.append("✅ SPF: Pass")
#         spf_pass = True
#     elif "spf=fail" in header_lower:
#         results.append("🔴 SPF: FAIL — sender not authorized")
#         score += 30
#     elif "spf=softfail" in header_lower:
#         results.append("🟠 SPF: Soft Fail")
#         score += 15

#     if "dkim=pass" in header_lower:
#         results.append("✅ DKIM: Pass")
#         dkim_pass = True
#     elif "dkim=fail" in header_lower:
#         results.append("🔴 DKIM: FAIL — email may be forged")
#         score += 30

#     if "dmarc=pass" in header_lower:
#         results.append("✅ DMARC: Pass")
#         dmarc_pass = True
#     elif "dmarc=fail" in header_lower:
#         results.append("🔴 DMARC: FAIL")
#         score += 20

#     if spf_pass and dkim_pass and dmarc_pass:
#         results.append("🟢 Fully Authenticated Email (SPF + DKIM + DMARC)")
#         score -= 30

#     ip_match = re.search(r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]", header_text)
#     if ip_match:
#         sender_ip = ip_match.group(1)
#         results.append(f"🌐 Sender IP: {sender_ip}")

#     return results, max(min(score, 100), 0), sender_ip


# # ─────────────────────────────────────────
# # IP GEOLOCATION
# # ─────────────────────────────────────────
# def get_ip_location(ip):
#     if not ip:
#         return None
#     try:
#         url = f"http://ip-api.com/json/{ip}?fields=country,regionName,city,isp,status"
#         with urllib.request.urlopen(url, timeout=5) as response:
#             data = json.loads(response.read())
#             if data.get("status") == "success":
#                 return data
#     except:
#         pass
#     return None


# # ─────────────────────────────────────────
# # LINK SCANNER
# # ─────────────────────────────────────────
# def scan_links(text):
#     urls = re.findall(r"http[s]?://\S+", text)
#     results = []

#     for url in urls:
#         info = {"url": url, "status": "unknown", "reason": ""}

#         # Check shortened URLs
#         short_domains = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "tiny.cc"]
#         if any(s in url for s in short_domains):
#             info["status"] = "⚠️ Suspicious"
#             info["reason"] = "Shortened URL — hides real destination"

#         # Check suspicious keywords in URL
#         elif any(k in url.lower() for k in ["login", "verify", "secure", "account", "update", "confirm", "password"]):
#             info["status"] = "🔴 Dangerous"
#             info["reason"] = "Suspicious keywords in URL"

#         # Check for IP-based URLs
#         elif re.search(r"http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
#             info["status"] = "🔴 Dangerous"
#             info["reason"] = "IP-based URL — no domain name"

#         # Check for multiple subdomains (common in phishing)
#         elif url.count(".") > 3:
#             info["status"] = "⚠️ Suspicious"
#             info["reason"] = "Too many subdomains"

#         else:
#             info["status"] = "🟡 Unknown"
#             info["reason"] = "Could not verify"

#         results.append(info)

#     return results


# # ─────────────────────────────────────────
# # ARABIC EXPLANATION
# # ─────────────────────────────────────────
# FLAG_TRANSLATIONS = {
#     "Urgent language": "لغة عاجلة ومخيفة",
#     "Credential request": "طلب بيانات دخول",
#     "Scam offer": "عرض احتيال أو جائزة وهمية",
#     "Account threat": "تهديد بإغلاق الحساب",
#     "Brand impersonation": "انتحال هوية شركة معروفة",
#     "Contains URL": "يحتوي على روابط",
#     "Shortened URL detected": "رابط مختصر مشبوه",
#     "Suspicious attachment": "مرفق مشبوه",
#     "Very short message": "رسالة قصيرة جداً",
#     "Very long message": "رسالة طويلة جداً",
#     "Suspicious sender domain": "دومين المُرسل مشبوه",
#     "لغة عاجلة عربية": "لغة عاجلة بالعربي",
#     "طلب تسجيل دخول": "طلب تسجيل دخول",
#     "احتيال جوائز": "احتيال جوائز",
# }


# def explain_arabic(flags, rule_score, ml_prob, severity):
#     lines = []
#     lines.append("📊 تقرير التحليل")
#     lines.append("─" * 35)

#     if ml_prob > 0.5:
#         lines.append(f"🤖 النموذج الذكي: تم اكتشاف احتيال ({ml_prob*100:.1f}% ثقة)")
#     else:
#         lines.append(f"🤖 النموذج الذكي: الإيميل آمن ({(1-ml_prob)*100:.1f}% ثقة)")

#     if flags:
#         lines.append("\n🚩 المؤشرات المكتشفة:")
#         for f in flags:
#             arabic = FLAG_TRANSLATIONS.get(f, f)
#             lines.append(f"  • {arabic}")
#     else:
#         lines.append("\n✅ لا توجد مؤشرات مشبوهة")

#     lines.append(f"\n📈 درجة الخطر (القواعد): {rule_score}/100")

#     severity_ar = {
#         "🔴 HIGH RISK": "🔴 خطر عالي جداً",
#         "🟠 MEDIUM RISK": "🟠 خطر متوسط",
#         "🟢 LOW RISK": "🟢 خطر منخفض"
#     }
#     lines.append(f"⚠️ مستوى الخطورة: {severity_ar.get(severity, severity)}")

#     return "\n".join(lines)


# # ─────────────────────────────────────────
# # PDF EXPORT
# # ─────────────────────────────────────────
# def generate_pdf_report(subject, sender, verdict, final_score, ml_prob, severity, flags, rule_score):
#     try:
#         from reportlab.lib.pagesizes import A4
#         from reportlab.lib import colors
#         from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
#         from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
#         from reportlab.lib.units import cm
#         import io

#         buffer = io.BytesIO()
#         doc = SimpleDocTemplate(buffer, pagesize=A4,
#                                 rightMargin=2*cm, leftMargin=2*cm,
#                                 topMargin=2*cm, bottomMargin=2*cm)

#         styles = getSampleStyleSheet()
#         story = []

#         # Title
#         title_style = ParagraphStyle('Title', parent=styles['Title'],
#                                      fontSize=18, spaceAfter=12)
#         story.append(Paragraph("Phishing Email Detection Report", title_style))
#         story.append(Paragraph(f"Generated: {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
#         story.append(Spacer(1, 0.5*cm))

#         # Email Info
#         story.append(Paragraph("Email Information", styles['Heading2']))
#         data = [
#             ["Subject", subject or "N/A"],
#             ["Sender", sender or "N/A"],
#         ]
#         t = Table(data, colWidths=[4*cm, 12*cm])
#         t.setStyle(TableStyle([
#             ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
#             ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
#             ('PADDING', (0, 0), (-1, -1), 6),
#         ]))
#         story.append(t)
#         story.append(Spacer(1, 0.5*cm))

#         # Result
#         story.append(Paragraph("Analysis Result", styles['Heading2']))
#         verdict_color = colors.red if "PHISHING" in verdict else colors.orange if "SUSPICIOUS" in verdict else colors.green
#         result_data = [
#             ["Verdict", verdict],
#             ["Risk Score", f"{final_score}/100"],
#             ["ML Confidence", f"{ml_prob*100:.1f}%"],
#             ["Severity", severity],
#             ["Rule Score", f"{rule_score}/100"],
#         ]
#         rt = Table(result_data, colWidths=[5*cm, 11*cm])
#         rt.setStyle(TableStyle([
#             ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
#             ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
#             ('PADDING', (0, 0), (-1, -1), 6),
#             ('TEXTCOLOR', (1, 0), (1, 0), verdict_color),
#         ]))
#         story.append(rt)
#         story.append(Spacer(1, 0.5*cm))

#         # Flags
#         story.append(Paragraph("Warning Indicators", styles['Heading2']))
#         if flags:
#             for f in flags:
#                 story.append(Paragraph(f"• {f}", styles['Normal']))
#         else:
#             story.append(Paragraph("No suspicious indicators detected.", styles['Normal']))

#         doc.build(story)
#         buffer.seek(0)
#         return buffer.getvalue()

#     except ImportError:
#         return None


# # ─────────────────────────────────────────
# # SEVERITY
# # ─────────────────────────────────────────
# def get_severity(score):
#     if score >= 70:
#         return "🔴 HIGH RISK"
#     elif score >= 40:
#         return "🟠 MEDIUM RISK"
#     else:
#         return "🟢 LOW RISK"


# # ─────────────────────────────────────────
# # TABS
# # ─────────────────────────────────────────
# tab1, tab2 = st.tabs(["🔍 Analyze Email", "📜 History"])

# # ══════════════════════════════════════════
# # TAB 1
# # ══════════════════════════════════════════
# with tab1:

#     st.subheader("✉️ Email Input")
#     subject = st.text_input("Subject")
#     body = st.text_area("Email Body", height=180)
#     sender = st.text_input("Sender email (optional) — e.g. support@paypa1.com")

#     with st.expander("📋 Paste Email Header (optional — for deeper analysis)"):
#         header_text = st.text_area("Email Header", height=150,
#             placeholder="Paste full email header here for SPF/DKIM/IP analysis...")

#     if st.button("🔍 Analyze Email", type="primary"):

#         if subject == "" and body == "":
#             st.warning("Please enter email subject or body")

#         else:
#             text = subject + " " + body
#             cleaned = clean_text(text)

#             # ── RULE ENGINE ──
#             rule_score, flags = rule_check(cleaned)
#             rule_score, flags = url_attachment_check(text, rule_score, flags)
#             rule_score, flags = length_check(cleaned, rule_score, flags)

#             # ── DOMAIN CHECK ──
#             domain, domain_status = check_domain_reputation(sender)
#             if domain_status and "Suspicious" in domain_status:
#                 rule_score += 20
#                 flags.append(f"Suspicious domain: {domain}")
#             elif domain_status and "typosquatting" in domain_status:
#                 rule_score += 25
#                 flags.append(f"Possible typosquatting: {domain}")
#             elif domain_status and "Unknown" in domain_status:
#                 rule_score += 10
#                 flags.append(f"Unknown sender domain: {domain}")
#             rule_score = min(rule_score, 100)

#             # ── HEADER ANALYSIS ──
#             header_results, header_score, sender_ip = analyze_header(header_text)
#             rule_score = min(rule_score + header_score, 100)

#             # ── ML MODEL ──
#             model, vectorizer = load_model()
#             X = vectorizer.transform([cleaned])
#             ml_prob = model.predict_proba(X)[0][1]

#             # ── FINAL SCORE ──
#             final_score = (rule_score * 0.6) + (ml_prob * 100 * 0.4)
#             final_score = min(int(final_score), 100)
#             severity = get_severity(final_score)
#             verdict = (
#                 "🚨 PHISHING" if final_score >= 60
#                 else "⚠️ SUSPICIOUS" if final_score >= 30
#                 else "✅ SAFE"
#             )

#             # ── SAVE HISTORY ──
#             save_to_history(subject, sender, verdict, final_score)

#             # ── RESULTS ──
#             st.markdown("---")
#             st.subheader("📊 Analysis Result")
#             col1, col2, col3 = st.columns(3)
#             col1.metric("Verdict", verdict)
#             col2.metric("Risk Score", f"{final_score}/100")
#             col3.metric("ML Confidence", f"{ml_prob*100:.1f}%")
#             st.progress(final_score / 100)
#             st.info(f"Severity: {severity}")

#             # ── CHARTS ──
#             st.subheader("📊 Visualization")
#             col_a, col_b = st.columns(2)

#             with col_a:
#                 fig1, ax1 = plt.subplots()
#                 ax1.pie(
#                     [max(final_score, 1), max(100 - final_score, 1)],
#                     labels=["Risk", "Safe"],
#                     colors=["#ff4d4d", "#22c55e"],
#                     autopct="%1.1f%%",
#                     startangle=90
#                 )
#                 ax1.set_title("Risk Distribution")
#                 st.pyplot(fig1)

#             with col_b:
#                 fig2, ax2 = plt.subplots()
#                 bars = ax2.bar(
#                     ["ML Score", "Rule Score"],
#                     [ml_prob * 100, rule_score],
#                     color=["#3b82f6", "#f59e0b"]
#                 )
#                 ax2.set_ylim(0, 100)
#                 ax2.set_title("Decision Breakdown")
#                 for bar in bars:
#                     ax2.text(
#                         bar.get_x() + bar.get_width() / 2,
#                         bar.get_height() + 1,
#                         f"{bar.get_height():.1f}",
#                         ha="center", fontsize=10
#                     )
#                 st.pyplot(fig2)

#             # ── DOMAIN STATUS ──
#             if domain_status:
#                 st.markdown("---")
#                 st.subheader("🌍 Domain Reputation")
#                 st.write(f"**Domain:** `{domain}`")
#                 st.write(f"**Status:** {domain_status}")

#             # ── WHOIS CHECK ──
#             if sender and domain and domain_status and "Trusted" not in domain_status:
#                 with st.spinner("🔍 Checking WHOIS..."):
#                     whois_result = check_whois(domain)
#                 if whois_result and whois_result["status"] != "error":
#                     st.markdown("---")
#                     st.subheader("🔍 WHOIS Domain Info")
#                     col1, col2 = st.columns(2)
#                     col1.write(f"**Domain:** `{whois_result['domain']}`")
#                     col1.write(f"**Registrar:** {whois_result['registrar']}")
#                     if whois_result["age_days"]:
#                         col2.metric("Domain Age", f"{whois_result['age_days']} days")
#                     st.write(whois_result["warning"])
#                     if whois_result["status"] == "suspicious":
#                         rule_score = min(rule_score + 20, 100)
#                         flags.append(f"New domain: {whois_result['domain']}")

#             # ── LINK SCANNER ──
#             urls_in_text = re.findall(r"http[s]?://\S+", text)
#             if urls_in_text:
#                 st.markdown("---")
#                 st.subheader("🔗 Link Scanner")
#                 link_results = scan_links(text)
#                 for lr in link_results:
#                     st.write(f"{lr['status']} `{lr['url'][:60]}...`" if len(lr['url']) > 60 else f"{lr['status']} `{lr['url']}`")
#                     st.caption(f"↳ {lr['reason']}")

#             # ── HEADER RESULTS ──
#             if header_results:
#                 st.markdown("---")
#                 st.subheader("📋 Email Header Analysis")
#                 for r in header_results:
#                     st.write(r)
#                 if sender_ip:
#                     st.write(f"**Sender IP:** `{sender_ip}`")
#                     location = get_ip_location(sender_ip)
#                     if location:
#                         st.subheader("📍 Sender Location")
#                         col1, col2 = st.columns(2)
#                         col1.write(f"🌍 **Country:** {location.get('country', 'Unknown')}")
#                         col1.write(f"🏙️ **City:** {location.get('city', 'Unknown')}")
#                         col2.write(f"📡 **ISP:** {location.get('isp', 'Unknown')}")
#                         col2.write(f"🗺️ **Region:** {location.get('regionName', 'Unknown')}")
#                     else:
#                         st.write("📍 Location: Could not retrieve (private IP or timeout)")

#             # ── FLAGS ──
#             st.markdown("---")
#             st.subheader("🚩 Warning Indicators")
#             if flags:
#                 for f in flags:
#                     st.write(f"• {f}")
#             else:
#                 st.success("✅ No suspicious indicators detected")

#             # ── EXPLANATION (English) ──
#             st.markdown("---")
#             st.subheader("🧠 Explanation")
#             st.text(explain(flags, rule_score, ml_prob, severity))

#             # ── EXPLANATION (Arabic) ──
#             st.markdown("---")
#             st.subheader("🧠 الشرح بالعربي")
#             st.text(explain_arabic(flags, rule_score, ml_prob, severity))

#             # ── PDF EXPORT ──
#             st.markdown("---")
#             st.subheader("📄 Export Report")
#             pdf_bytes = generate_pdf_report(
#                 subject, sender, verdict, final_score,
#                 ml_prob, severity, flags, rule_score
#             )
#             if pdf_bytes:
#                 st.download_button(
#                     label="⬇️ Download PDF Report",
#                     data=pdf_bytes,
#                     file_name=f"phishing_report_{pd.Timestamp.now().strftime('%Y%m%d_%H%M')}.pdf",
#                     mime="application/pdf"
#                 )
#             else:
#                 st.info("💡 To enable PDF export, run: `pip install reportlab`")


# # ══════════════════════════════════════════
# # TAB 2: HISTORY
# # ══════════════════════════════════════════
# with tab2:
#     st.subheader("📜 Analysis History")
#     history = load_history()

#     if history:
#         col1, col2 = st.columns([3, 1])
#         with col2:
#             if st.button("🗑️ Clear History"):
#                 with open(HISTORY_FILE, "w") as f:
#                     json.dump([], f)
#                 st.rerun()

#         for item in reversed(history[-20:]):
#             verdict_color = (
#                 "🚨" if "PHISHING" in item["verdict"]
#                 else "⚠️" if "SUSPICIOUS" in item["verdict"]
#                 else "✅"
#             )
#             with st.expander(f"{verdict_color} {item['time']} — {item['subject'][:40]}"):
#                 st.write(f"**Verdict:** {item['verdict']}")
#                 st.write(f"**Risk Score:** {item['score']}/100")
#                 st.write(f"**Sender:** {item['sender']}")
#     else:
#         st.info("No history yet — analyze an email first!")
import streamlit as st
import matplotlib.pyplot as plt
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import json
import os
import re
import urllib.request

from whois_check import check_whois
from preprocess import clean_text
from rule_engine import (
    rule_check,
    url_attachment_check,
    length_check
)
from model_loader import load_model
from explain import explain

# ═════════════════════════════════════════════
# PAGE CONFIG
# ═════════════════════════════════════════════
st.set_page_config(
    page_title="Phishing Detector AI",
    page_icon="🛡️",
    layout="wide"
)

# ═════════════════════════════════════════════
# CUSTOM CSS
# ═════════════════════════════════════════════
st.markdown("""
<style>

html, body, [class*="css"] {
    font-family: 'Segoe UI', sans-serif;
}

.stApp {
    background: linear-gradient(135deg, #07111f, #0d1b2a);
    color: white;
}

.block-container {
    padding-top: 1rem;
    padding-bottom: 2rem;
}

section[data-testid="stSidebar"] {
    background: #08121d;
    border-right: 1px solid rgba(255,255,255,0.08);
}

h1,h2,h3,h4 {
    color: #00e5ff;
}

.stTextInput input,
.stTextArea textarea {
    background: #101c2c !important;
    color: white !important;
    border: 1px solid #00e5ff55 !important;
    border-radius: 12px !important;
}

.stButton button {
    width: 100%;
    border-radius: 12px;
    height: 3em;
    border: none;
    font-weight: bold;
    color: white;
    background: linear-gradient(90deg,#00c6ff,#0072ff);
    transition: 0.3s;
}

.stButton button:hover {
    transform: scale(1.02);
    box-shadow: 0 0 15px #00c6ff;
}

div[data-testid="stMetric"] {
    background: rgba(255,255,255,0.05);
    border: 1px solid rgba(0,229,255,0.2);
    padding: 15px;
    border-radius: 15px;
}

.warning-box {
    background:#2b0d0d;
    border-left:5px solid red;
    padding:12px;
    border-radius:10px;
    margin-bottom:10px;
}

.safe-box {
    background:#0d2b17;
    border-left:5px solid #00ff88;
    padding:12px;
    border-radius:10px;
    margin-bottom:10px;
}

.cyber-card {
    background: rgba(255,255,255,0.05);
    border:1px solid rgba(255,255,255,0.08);
    padding:20px;
    border-radius:18px;
    backdrop-filter: blur(8px);
    margin-bottom:15px;
}

</style>
""", unsafe_allow_html=True)

# ═════════════════════════════════════════════
# HEADER
# ═════════════════════════════════════════════
st.markdown("""
<div style='text-align:center;padding:20px'>
    <h1 style='font-size:52px;'>🛡️ Phishing Email Detector</h1>
    <p style='font-size:18px;color:#9fb3c8'>
        AI + Rule Based Cybersecurity Detection System
    </p>
</div>
""", unsafe_allow_html=True)

# ═════════════════════════════════════════════
# SIDEBAR
# ═════════════════════════════════════════════
with st.sidebar:

    st.markdown("# 🛡️ Dashboard")

    st.markdown("---")

    st.success("AI Model Loaded")
    st.info("Rule Engine Active")
    st.warning("WHOIS Scanner Enabled")

    st.markdown("---")

    st.markdown("## 📊 Detection Modules")

    st.markdown("""
    - SPF / DKIM / DMARC
    - WHOIS Analysis
    - GeoIP Tracking
    - Link Scanner
    - ML Detection
    - Typosquatting Detection
    - Threat Intelligence
    """)

# ═════════════════════════════════════════════
# HISTORY FILE
# ═════════════════════════════════════════════
HISTORY_FILE = os.path.join(
    os.path.dirname(__file__),
    "..",
    "logs",
    "history.json"
)

# ═════════════════════════════════════════════
# HISTORY FUNCTIONS
# ═════════════════════════════════════════════
def save_to_history(subject, sender, verdict, score):

    history = load_history()

    history.append({
        "subject": subject if subject else "No subject",
        "sender": sender if sender else "Unknown",
        "verdict": verdict,
        "score": score,
        "time": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M")
    })

    os.makedirs(os.path.dirname(HISTORY_FILE), exist_ok=True)

    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)


def load_history():

    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "r") as f:
            return json.load(f)

    return []

# ═════════════════════════════════════════════
# DOMAIN CHECK
# ═════════════════════════════════════════════
SUSPICIOUS_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "paypa1.com",
    "arnazon.com",
    "micros0ft.com",
    "g00gle.com"
]

TRUSTED_DOMAINS = [
    "gmail.com",
    "google.com",
    "paypal.com",
    "amazon.com",
    "microsoft.com"
]

def check_domain_reputation(sender):

    if not sender:
        return None, None

    match = re.search(r"@([\w\.-]+)", sender)

    if not match:
        return None, None

    domain = match.group(1).lower()

    if domain in SUSPICIOUS_DOMAINS:
        return domain, "🔴 Suspicious Domain"

    elif domain in TRUSTED_DOMAINS:
        return domain, "🟢 Trusted Domain"

    else:
        for trusted in TRUSTED_DOMAINS:
            base = trusted.split(".")[0]

            if base in domain and domain != trusted:
                return domain, "🟠 Possible Typosquatting"

        return domain, "🟡 Unknown Domain"

# ═════════════════════════════════════════════
# HEADER ANALYSIS
# ═════════════════════════════════════════════
def analyze_header(header_text):

    results = []
    score = 0
    sender_ip = None

    if not header_text:
        return results, score, sender_ip

    header_lower = header_text.lower()

    if "spf=fail" in header_lower:
        results.append("🔴 SPF Failed")
        score += 25

    if "dkim=fail" in header_lower:
        results.append("🔴 DKIM Failed")
        score += 25

    if "dmarc=fail" in header_lower:
        results.append("🔴 DMARC Failed")
        score += 25

    ip_match = re.search(
        r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]",
        header_text
    )

    if ip_match:
        sender_ip = ip_match.group(1)
        results.append(f"🌐 Sender IP: {sender_ip}")

    return results, score, sender_ip

# ═════════════════════════════════════════════
# GEOLOCATION
# ═════════════════════════════════════════════
def get_ip_location(ip):

    if not ip:
        return None

    try:

        url = f"http://ip-api.com/json/{ip}?fields=country,city,isp,status"

        with urllib.request.urlopen(url, timeout=5) as response:

            data = json.loads(response.read())

            if data.get("status") == "success":
                return data

    except:
        pass

    return None

# ═════════════════════════════════════════════
# LINK SCANNER
# ═════════════════════════════════════════════
def scan_links(text):

    urls = re.findall(r"http[s]?://\S+", text)

    results = []

    for url in urls:

        status = "🟡 Unknown"
        reason = "Could not verify"

        if "bit.ly" in url or "tinyurl" in url:
            status = "⚠️ Suspicious"
            reason = "Shortened URL"

        elif re.search(
            r"http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
            url
        ):
            status = "🔴 Dangerous"
            reason = "IP-based URL"

        elif "login" in url.lower():
            status = "🔴 Dangerous"
            reason = "Login keyword detected"

        results.append({
            "url": url,
            "status": status,
            "reason": reason
        })

    return results

# ═════════════════════════════════════════════
# SEVERITY
# ═════════════════════════════════════════════
def get_severity(score):

    if score >= 70:
        return "🔴 HIGH RISK"

    elif score >= 40:
        return "🟠 MEDIUM RISK"

    return "🟢 LOW RISK"

# ═════════════════════════════════════════════
# RESULT CARD
# ═════════════════════════════════════════════
def result_card(title, value, color):

    st.markdown(f"""
    <div style="
        background:{color};
        padding:20px;
        border-radius:18px;
        text-align:center;
        box-shadow:0 0 15px rgba(0,0,0,0.4);
    ">
        <h3>{title}</h3>
        <h2>{value}</h2>
    </div>
    """, unsafe_allow_html=True)

# ═════════════════════════════════════════════
# TABS
# ═════════════════════════════════════════════
tab1, tab2 = st.tabs([
    "🔍 Analyze Email",
    "📜 History"
])

# ═════════════════════════════════════════════
# ANALYSIS TAB
# ═════════════════════════════════════════════
with tab1:

    st.markdown("## ✉️ Email Input")

    subject = st.text_input("Subject")

    body = st.text_area(
        "Email Body",
        height=200
    )

    sender = st.text_input(
        "Sender Email"
    )

    with st.expander("📋 Paste Email Header"):

        header_text = st.text_area(
            "Header",
            height=150
        )

    if st.button("🔍 Analyze Email"):

        if subject == "" and body == "":
            st.warning("Please enter email content")

        else:

            text = subject + " " + body
            cleaned = clean_text(text)

            # RULE ENGINE
            rule_score, flags = rule_check(cleaned)

            rule_score, flags = url_attachment_check(
                text,
                rule_score,
                flags
            )

            rule_score, flags = length_check(
                cleaned,
                rule_score,
                flags
            )

            # DOMAIN CHECK
            domain, domain_status = check_domain_reputation(sender)

            if domain_status and "Suspicious" in domain_status:
                rule_score += 20

            # HEADER
            header_results, header_score, sender_ip = analyze_header(header_text)

            rule_score += header_score

            # MODEL
            model, vectorizer = load_model()

            X = vectorizer.transform([cleaned])

            ml_prob = model.predict_proba(X)[0][1]

            # FINAL SCORE
            final_score = int(
                (rule_score * 0.6) +
                ((ml_prob * 100) * 0.4)
            )

            final_score = min(final_score, 100)

            severity = get_severity(final_score)

            verdict = (
                "🚨 PHISHING"
                if final_score >= 60
                else "⚠️ SUSPICIOUS"
                if final_score >= 30
                else "✅ SAFE"
            )

            save_to_history(
                subject,
                sender,
                verdict,
                final_score
            )

            st.markdown("---")

            # RESULT CARDS
            col1, col2, col3 = st.columns(3)

            with col1:
                result_card(
                    "Verdict",
                    verdict,
                    "#5b1010"
                )

            with col2:
                result_card(
                    "Risk Score",
                    f"{final_score}/100",
                    "#102a43"
                )

            with col3:
                result_card(
                    "ML Confidence",
                    f"{ml_prob*100:.1f}%",
                    "#123524"
                )

            # RISK BAR
            st.markdown("<br>", unsafe_allow_html=True)

            st.markdown(f"""
            <div style="
                background:#111;
                border-radius:20px;
                overflow:hidden;
            ">
                <div style="
                    width:{final_score}%;
                    background:linear-gradient(90deg,#ff416c,#ff4b2b);
                    padding:12px;
                    text-align:center;
                    font-weight:bold;
                ">
                    {final_score}% Risk
                </div>
            </div>
            """, unsafe_allow_html=True)

            st.info(f"Severity: {severity}")

            # CHARTS
            st.markdown("## 📊 Visualization")

            colA, colB = st.columns(2)

            with colA:

                fig = px.pie(
                    values=[
                        final_score,
                        100-final_score
                    ],
                    names=[
                        "Risk",
                        "Safe"
                    ],
                    hole=0.5
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

            with colB:

                fig2 = go.Figure()

                fig2.add_trace(
                    go.Bar(
                        x=["ML Score", "Rule Score"],
                        y=[ml_prob*100, rule_score]
                    )
                )

                st.plotly_chart(
                    fig2,
                    use_container_width=True
                )

            # DOMAIN
            if domain_status:

                st.markdown("## 🌍 Domain Reputation")

                st.markdown(f"""
                <div class='cyber-card'>
                    <h4>Domain</h4>
                    <p>{domain}</p>

                    <h4>Status</h4>
                    <p>{domain_status}</p>
                </div>
                """, unsafe_allow_html=True)

            # WHOIS
            if sender and domain:

                with st.spinner("Checking WHOIS..."):

                    whois_result = check_whois(domain)

                if whois_result:

                    st.markdown("## 🔍 WHOIS Info")

                    st.json(whois_result)

            # LINKS
            urls = re.findall(r"http[s]?://\S+", text)

            if urls:

                st.markdown("## 🔗 Link Scanner")

                link_results = scan_links(text)

                for item in link_results:

                    st.markdown(f"""
                    <div class='warning-box'>
                        <b>{item['status']}</b><br>
                        {item['url']}<br>
                        <small>{item['reason']}</small>
                    </div>
                    """, unsafe_allow_html=True)

            # HEADER RESULTS
            if header_results:

                st.markdown("## 📋 Header Analysis")

                for item in header_results:

                    st.markdown(f"""
                    <div class='cyber-card'>
                        {item}
                    </div>
                    """, unsafe_allow_html=True)

            # LOCATION
            if sender_ip:

                location = get_ip_location(sender_ip)

                if location:

                    st.markdown("## 📍 Sender Location")

                    c1, c2 = st.columns(2)

                    c1.metric(
                        "Country",
                        location.get("country", "Unknown")
                    )

                    c1.metric(
                        "City",
                        location.get("city", "Unknown")
                    )

                    c2.metric(
                        "ISP",
                        location.get("isp", "Unknown")
                    )

            # FLAGS
            st.markdown("## 🚩 Warning Indicators")

            if flags:

                for f in flags:

                    st.markdown(f"""
                    <div class='warning-box'>
                        ⚠️ {f}
                    </div>
                    """, unsafe_allow_html=True)

            else:

                st.markdown("""
                <div class='safe-box'>
                    ✅ No suspicious indicators detected
                </div>
                """, unsafe_allow_html=True)

            # EXPLANATION
            st.markdown("## 🧠 AI Explanation")

            st.code(
                explain(
                    flags,
                    rule_score,
                    ml_prob,
                    severity
                )
            )

# ═════════════════════════════════════════════
# HISTORY TAB
# ═════════════════════════════════════════════
with tab2:

    st.markdown("## 📜 Analysis History")

    history = load_history()

    if history:

        df = pd.DataFrame(history)

        st.dataframe(
            df,
            use_container_width=True
        )

        if st.button("🗑️ Clear History"):

            with open(HISTORY_FILE, "w") as f:
                json.dump([], f)

            st.rerun()

    else:

        st.info("No history yet")