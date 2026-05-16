![alt text](image.png)
## 🎯 Overview

PhishGuard is a **defensive AI system** that automatically classifies suspicious emails and explains its decisions in both English and Arabic. It combines multiple AI techniques to achieve high accuracy while remaining transparent and explainable.

```
📧 Email Input  →  🔍 Analysis  →  🚨 PHISHING / ⚠️ SUSPICIOUS / ✅ SAFE
```

---

## ✨ Features

### 🧠 AI & Detection
| Feature | Description |
|---------|-------------|
| MLP Neural Network | Hidden layers (128 → 64 → Output), ReLU, 300 epochs |
| TF-IDF Vectorization | 3,000 text features for ML classification |
| Rule-Based Engine | 18+ weighted rules (English + Arabic patterns) |
| Score Fusion | Final = (Rules × 0.6) + (ML Confidence × 0.4) |

### 🌍 Domain Intelligence
| Feature | Description |
|---------|-------------|
| Top500 Dataset | Trusted domain authority scoring |
| Blacklist Dataset | Known phishing/malicious domains |
| Typosquatting Detection | paypa1.com ≈ paypal.com → flagged |
| WHOIS Verification | Domain age and registrar check |

### 🔗 URL & Header Analysis
| Feature | Description |
|---------|-------------|
| URL Deep Scanner | Expands shortened URLs (bit.ly → destination) |
| HTTP/HTTPS Detection | Insecure links flagged |
| SPF / DKIM / DMARC | Email header authentication |
| IP Geolocation | Country · City · Region · ISP |

### 🖥️ Interface & Output
| Feature | Description |
|---------|-------------|
| Streamlit Web UI | Interactive web interface |
| Risk Score 0–100 | With LOW / MEDIUM / HIGH severity |
| Bilingual Explanation | Full analysis in English + Arabic |
| PDF Export | Downloadable analysis report |
| Analysis History | Stores last 20 analyses |

---

## 🏗️ Architecture

```
Email Input (Subject + Body + Sender + Header)
              ↓
     ┌─────────────────┐
     │  Preprocessing  │  → lowercase, remove noise
     └────────┬────────┘
              ↓
    ┌──────────────────────────────────┐
    │         Parallel Analysis        │
    ├──────────────┬───────────────────┤
    │  Rule Engine │   ML Model        │
    │  18+ rules   │   TF-IDF + MLP    │
    │  Score: 0-100│   Prob: 0.0-1.0   │
    └──────┬───────┴────────┬──────────┘
           │                │
           └───────┬────────┘
                   ↓
         Score Fusion Formula
    Final = (Rules × 0.6) + (ML × 0.4)
                   ↓
    ┌──────────────────────────────────┐
    │           Domain Check           │
    │  Blacklist → Top500 → Typosquat  │
    └──────────────────────────────────┘
                   ↓
         🚨 PHISHING / ⚠️ SUSPICIOUS / ✅ SAFE
         + Risk Score + Severity + Explanation
```

---

## 🗂️ Project Structure

```
phishing-detector/
│
├── 📁 data/
│   ├── phishing_legit_dataset_KD_10000.csv   ← Training data
│   ├── top500Domains.csv                      ← Trusted domains
│   └── phishing_urls.csv                      ← Blacklist
│
├── 📁 model/
│   ├── model.pkl                              ← MLP Neural Network
│   └── vectorizer.pkl                         ← TF-IDF Vectorizer
│
├── 📁 src/
│   ├── preprocess.py      ← Text cleaning & normalization
│   ├── rule_engine.py     ← Weighted rule-based detection
│   ├── ml_model.py        ← Train MLP Neural Network
│   ├── model_loader.py    ← Load saved model
│   ├── explain.py         ← Explanation generator (EN + AR)
│   ├── whois_check.py     ← Smart domain trust checker
│   ├── app.py             ← Streamlit web interface
│   └── main.py            ← Terminal interface
│
├── 📁 logs/
│   └── history.json       ← Analysis history
│
├── requirements.txt
└── README.md
```

---

## ⚙️ Setup & Run

### Prerequisites
- Python 3.10+
- pip

### 1️⃣ Install Dependencies
```bash
pip install -r requirements.txt
```

### 2️⃣ Train the Neural Network
```bash
cd src
python ml_model.py
```
Expected output:
```
Accuracy: 1.0
✅ Model saved successfully!
```

### 3️⃣ Launch Web Interface
```bash
streamlit run app.py
```
Opens at: `http://localhost:8501`

### 4️⃣ Or Run in Terminal
```bash
python main.py
```

---

## 🧪 Test It

**🚨 Phishing Email:**
```
Subject : URGENT: Your account has been suspended
Body    : Click here immediately to verify your password
          http://bit.ly/verify-now
Sender  : support@paypa1.com
```

**✅ Safe Email:**
```
Subject : Team meeting tomorrow
Body    : Hi everyone, reminder that we meet at 10am.
          Please bring your weekly updates.
Sender  : john@gmail.com
```

---

## 📊 Results

### Model Performance
| Model | Accuracy | Precision | Recall | F1-Score |
|-------|---------|-----------|--------|---------|
| MLP Neural Network | **100%** | 1.00 | 1.00 | 1.00 |

### Approach Comparison
| Aspect | Rule-Based | MLP Neural Network |
|--------|-----------|-------------------|
| Accuracy | Moderate | **100%** |
| Speed | Very Fast | Moderate |
| Explainability | **High** | Lower |
| Adaptability | Fixed | **Learns from data** |
| Arabic Support | ✅ Manual rules | ✅ Trained data |

---

## 🧠 AI Concepts Used

| Concept | Implementation |
|---------|---------------|
| Neural Network | MLP Classifier (128 → 64 → Output) |
| Rule-Based AI | 18+ weighted detection rules |
| Feature Extraction | TF-IDF (3,000 features) |
| Agents & Environments | Security agent analyzing email environment |
| Pattern Matching | Regex URL/IP/domain detection |

---

## 👥 Team

| Name | Student ID | Role |
|------|-----------|------|
| Galal Ahmed | 230103349 | AI / ML / Dataset |
| Omar Ahmed | 230105097 | Rule Engine / Testing |
| Moayad Ayman | 230105619 | Backend / Integration |
| Bavly Waghy | 230103983 | UI / Documentation |
| Marwan Hossam | 230104805 | Report / Presentation |

---

## 📦 Requirements

```
pandas
scikit-learn
numpy
streamlit
matplotlib
python-whois
reportlab
```

---

## ⚠️ Important Note

> This system is **strictly defensive** — built for detection and awareness only.
> It does not store, transmit, or misuse any email data.

---

<div align="center">

Made with ❤️ by Team PhishGuard — El Sewedy University of Technology 2025

</div>
