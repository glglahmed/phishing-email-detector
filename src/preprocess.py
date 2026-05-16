import re

def clean_text(text):
    if not isinstance(text, str):
        return ""

    text = text.lower()

    # remove urls
    text = re.sub(r"http\S+", "", text)

    # remove numbers
    text = re.sub(r"\d+", "", text)

    # remove punctuation (Arabic + English safe)
    text = re.sub(r"[^\w\s\u0600-\u06FF]", "", text)

    # normalize spaces
    text = re.sub(r"\s+", " ", text).strip()

    return text