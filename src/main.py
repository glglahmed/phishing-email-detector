from preprocess import clean_text
from rule_engine import rule_check, url_attachment_check, length_check
from model_loader import load_model
from explain import explain


def get_severity(score):
    if score >= 70:
        return "🔴 HIGH RISK"
    elif score >= 40:
        return "🟠 MEDIUM RISK"
    else:
        return "🟢 LOW RISK"


def analyze_email(subject, body, sender=""):

    text = subject + " " + body
    cleaned = clean_text(text)

    # RULE ENGINE
    rule_score, flags = rule_check(cleaned)
    rule_score, flags = url_attachment_check(cleaned, rule_score, flags)
    rule_score, flags = length_check(cleaned, rule_score, flags)

    # SENDER CHECK
    if sender and "gmail.com" not in sender:
        rule_score += 10
        flags.append("Suspicious sender domain")

    rule_score = min(rule_score, 100)

    # ML MODEL
    model, vectorizer = load_model()
    X = vectorizer.transform([cleaned])

    ml_prob = model.predict_proba(X)[0][1]
    ml_label = 1 if ml_prob > 0.5 else 0

    # FINAL SCORE
    final_score = (rule_score * 0.6) + (ml_prob * 100 * 0.4)
    final_score = min(int(final_score), 100)

    severity = get_severity(final_score)

    verdict = (
        "🚨 PHISHING" if final_score >= 60
        else "⚠️ SUSPICIOUS" if final_score >= 30
        else "✅ SAFE"
    )

    print("\n" + "="*50)
    print(f"VERDICT: {verdict}")
    print(f"RISK SCORE: {final_score}/100")
    print(f"ML CONFIDENCE: {ml_prob*100:.1f}%")
    print("="*50)

    print(explain(flags, rule_score, ml_prob, severity))
    print("="*50)


if __name__ == "__main__":

    print("📧 Phishing Email Detector (AI System)\n")

    subject = input("Subject: ")

    print("Body (end with empty line):")
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)

    body = "\n".join(lines)

    sender = input("Sender (optional): ")

    analyze_email(subject, body, sender)