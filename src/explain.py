def explain(flags, rule_score, ml_prob, severity):

    output = []
    output.append("\n📊 ANALYSIS REPORT")
    output.append("-" * 40)

    if ml_prob > 0.5:
        output.append("🤖 ML: PHISHING detected")
    else:
        output.append("🤖 ML: SAFE email")

    if flags:
        output.append("\n🚩 Indicators:")
        for f in flags:
            output.append(f"  • {f}")
    else:
        output.append("\n✅ No suspicious indicators")

    output.append(f"\n📈 Rule Score: {rule_score}/100")
    output.append(f"⚠️ Severity: {severity}")

    return "\n".join(output)