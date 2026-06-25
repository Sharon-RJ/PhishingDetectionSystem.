# 🛡️ PhishGuard — AI-Powered Phishing Detection Platform

![PhishGuard Banner](https://img.shields.io/badge/PhishGuard-AI%20Security-blue?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=flat-square&logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

A full-stack phishing detection platform that combines **ensemble machine learning**, **live threat intelligence feeds**, **WHOIS domain analysis**, and **visual AI brand impersonation detection** — all in under a second.

---

## ✨ Features

| Feature | Description |
|--------|-------------|
| 🔍 **URL Analysis** | Paste any URL and get an instant phishing verdict |
| 🖼️ **Screenshot Analysis** | Upload a website screenshot to detect visual brand impersonation |
| 🤖 **Ensemble ML** | XGBoost + heuristic scoring with 40+ URL features |
| 📡 **Live Threat Feeds** | Auto-refreshes OpenPhish every 12 hours |
| 🔎 **WHOIS Intel** | Real-time domain age, registrar, and MX record checks |
| 🧠 **Visual AI** | OpenCV ORB keypoint matching against brand templates |
| 🌐 **Chrome Extension** | Real-time protection while browsing |
| 📊 **Dashboard** | Beautiful dark-mode UI with scan history and stats |

---

## 🏗️ Architecture

```
PhishingDetection/
├── backend/                  # FastAPI Python backend
│   ├── app.py                # Main API server (endpoints)
│   ├── feature_extractor.py  # 40+ URL feature extraction + ML scoring
│   ├── visual_analyzer.py    # OpenCV visual brand impersonation engine
│   ├── train_model.py        # Train the Random Forest / XGBoost model
│   ├── train_visual.py       # (Optional) CNN visual model training blueprint
│   ├── download_openphish.py # Auto-download OpenPhish threat feed
│   ├── requirements.txt
│   └── data/
│       ├── whitelist.txt         # Custom safe domains
│       ├── top-10000.txt         # OpenDNS top 10,000 domains
│       └── brand_templates/      # Brand screenshot templates for visual matching
│
├── frontend/                 # Web dashboard (HTML/CSS/JS)
│   ├── index.html
│   ├── styles.css
│   └── app.js
│
└── extension/                # Chrome browser extension
    ├── manifest.json
    ├── background.js
    ├── popup.html
    └── popup.js
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.10+
- pip
- Google Chrome (for the extension)

### 1. Install Backend Dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 2. (Optional) Train the ML Model

Download the dataset from [Kaggle - Web page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset) and place `malicious_phish.csv` in `backend/data/`, then:

```bash
python train_model.py
```

This trains and saves `backend/models/phish_model.pkl`. The system works without it (falls back to heuristics).

### 3. Start the Backend

```bash
cd backend
python -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```

API docs available at: **http://127.0.0.1:8000/docs**

### 4. Start the Frontend

```bash
cd frontend
python -m http.server 8080
```

Open: **http://localhost:8080**

### 5. Load the Chrome Extension

1. Open Chrome → `chrome://extensions/`
2. Enable **Developer Mode** (top right)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. The PhishGuard icon will appear in your toolbar

---

## 🖼️ Screenshot Analysis Setup

For better visual brand impersonation detection, add real screenshots of brand login pages to:

```
backend/data/brand_templates/
```

Name them: `google.png`, `paypal.png`, `microsoft.png`, `netflix.png`, etc.

The system auto-generates placeholder templates if none exist.

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/analyze` | Analyze a URL for phishing |
| `POST` | `/api/analyze-screenshot` | Analyze a screenshot + optional URL |
| `GET`  | `/api/stats` | Get platform scan statistics |
| `POST` | `/api/feedback` | Submit verdict feedback |

### Example: Analyze a URL

```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "http://secure-paypal-login-verify.ru/signin"}'
```

### Example: Analyze a Screenshot

```bash
curl -X POST http://127.0.0.1:8000/api/analyze-screenshot \
  -F "file=@screenshot.png" \
  -F "url=http://suspicious-site.com"
```

---

## 🧠 How It Works

### URL Analysis Pipeline

1. **Feature Extraction** — 40+ lexical features (URL length, dots, hyphens, TLD, keywords, IP detection, shortener detection)
2. **WHOIS Lookup** — Domain age, registrar, MX records, DNS resolution
3. **Threat Intelligence** — Cross-references OpenPhish live feed + custom whitelist of 10,000+ trusted domains
4. **ML Scoring** — Random Forest model trained on labeled phishing/legitimate URL dataset
5. **Ensemble Verdict** — Weighted combination → Safe / Suspicious / Phishing

### Screenshot Analysis Pipeline

1. **Image Decoding** — PIL/OpenCV reads the uploaded image
2. **ORB Feature Detection** — Extracts keypoints from the screenshot
3. **Template Matching** — Compares against brand templates in `data/brand_templates/`
4. **URL Fusion** — If a URL is provided, also runs the full URL threat pipeline
5. **Worst-Case Verdict** — Takes the more severe verdict from visual + URL analysis

---

## 📦 Requirements

```
fastapi
uvicorn[standard]
pydantic
python-multipart
requests
tldextract
python-whois
dnspython
scikit-learn
xgboost
pandas
numpy
joblib
opencv-python-headless
Pillow
```

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m "Add my feature"`
4. Push to the branch: `git push origin feature/my-feature`
5. Open a Pull Request

---

## 📄 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

## 🙏 Credits

- [OpenPhish](https://openphish.com/) — Live phishing threat intelligence
- [OpenDNS](https://www.opendns.com/) — Top 10,000 domain whitelist
- [tldextract](https://github.com/john-kurkowski/tldextract) — Domain parsing
- [FastAPI](https://fastapi.tiangolo.com/) — Backend framework
- [OpenCV](https://opencv.org/) — Computer vision library

---

*Built as a cybersecurity research project demonstrating real-world phishing detection techniques.*
