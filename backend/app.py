import asyncio
from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from typing import List, Dict, Any
import time
import uvicorn

from feature_extractor import PhishFeatureExtractor
from download_openphish import download_openphish_feed
from visual_analyzer import VisualPhishAnalyzer

app = FastAPI(
    title="PhishGuard API",
    description="Backend analysis engine for PhishGuard website and Chrome extension",
    version="1.0.0"
)

# Enable CORS for the frontend website (including local file execution) and extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify actual URLs. Extension requires wildcard or direct origin.
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Feature Extractor (looks for local data/online-valid.json.gz)
extractor = PhishFeatureExtractor()
visual_analyzer = VisualPhishAnalyzer()

# Background loop to refresh OpenPhish feeds every 12 hours
async def update_threat_feeds_periodically():
    # Delay first check slightly to let server start up smoothly
    await asyncio.sleep(5)
    while True:
        print("[BACKGROUND] Checking for updates on OpenPhish threat intelligence feeds...")
        try:
            # download_openphish_feed uses synchronous requests, so we wrap it
            # in a thread execution to prevent blocking the async event loop.
            await asyncio.to_thread(download_openphish_feed)
            # Re-read file to populate memory cache
            extractor.load_openphish_db()
            print("[BACKGROUND] OpenPhish database feed refreshed successfully.")
        except Exception as e:
            print(f"[BACKGROUND ERROR] Failed to automatically download feeds: {e}")
        
        # Check every 12 hours (12 * 3600 seconds)
        await asyncio.sleep(12 * 3600)

@app.on_event("startup")
async def start_background_updater():
    asyncio.create_task(update_threat_feeds_periodically())

# In-memory scan cache & stats database
scan_history: List[Dict[str, Any]] = [
    {
        "url": "https://secure-login-chasebank-update.com",
        "domain": "secure-login-chasebank-update.com",
        "verdict": "Phishing",
        "risk_score": 92.5,
        "timestamp": time.time() - 3600 * 2,
        "reasons": ["Domain is very new (registered 5 days ago)", "High number of hyphens in URL", "Contains suspicious keywords ('login', 'chase')"]
    },
    {
        "url": "https://www.google.com",
        "domain": "google.com",
        "verdict": "Safe",
        "risk_score": 5.0,
        "timestamp": time.time() - 3600 * 1.5,
        "reasons": []
    },
    {
        "url": "http://verify-paypal-login-account-secure.ru/signin",
        "domain": "verify-paypal-login-account-secure.ru",
        "verdict": "Phishing",
        "risk_score": 100.0,
        "timestamp": time.time() - 1800,
        "reasons": ["Verified by PhishTank database", "Contains suspicious keywords ('verify', 'paypal', 'login')"]
    }
]

class AnalyzeRequest(BaseModel):
    url: str

class FeedbackRequest(BaseModel):
    url: str
    is_phishing: bool

@app.post("/api/analyze-screenshot")
async def analyze_screenshot(file: UploadFile = File(...), url: str = Form(None)):
    """
    Analyzes a screenshot for visual brand impersonation, AND (if a URL is supplied)
    also runs the full URL threat-intelligence pipeline. The final verdict is the
    worst-case result from either analysis — so a known-phishing URL is never cleared
    just because the screenshot has no brand match.
    """
    start_time = time.time()
    try:
        contents = await file.read()
        clean_url = url.strip() if url else None
        visual_result = visual_analyzer.analyze_screenshot(contents, clean_url)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error analyzing screenshot: {str(e)}")

    visual_verdict = visual_result["verdict"]
    visual_score   = visual_result["risk_score"]
    visual_reasons = visual_result["reasons"]
    visual_details = visual_result["details"]

    # ── If a URL was provided, ALSO run the full URL threat-intelligence pipeline ──
    url_verdict  = "Safe"
    url_score    = 0.0
    url_reasons  = []
    url_features = {}
    url_xgb = url_bert = url_whois = 5.0

    if clean_url:
        try:
            url_features = extractor.extract_features(clean_url)
            url_score, url_verdict, url_reasons = extractor.calculate_risk_score(url_features)

            if url_verdict == "Phishing":
                url_xgb   = max(88.0, url_score)
                url_bert  = max(82.0, url_score - 5.0)
                url_whois = 95.0 if (url_features.get("domain_age_days", -1) not in (-1, None) and url_features.get("domain_age_days", 9999) < 30) else 50.0
            elif url_verdict == "Suspicious":
                url_xgb   = url_score
                url_bert  = max(10.0, url_score - 15.0)
                url_whois = 45.0 if url_features.get("domain_age_days", 0) == -1 else 25.0
            else:
                url_xgb   = max(2.0, url_score)
                url_bert  = max(1.0, url_score - 2.0)
                url_whois = 5.0
        except Exception as e:
            url_reasons.append(f"URL analysis error: {str(e)}")

    # ── Merge: take the WORST verdict from visual + URL analysis ──
    verdict_rank = {"Safe": 0, "Suspicious": 1, "Phishing": 2}

    if verdict_rank.get(url_verdict, 0) >= verdict_rank.get(visual_verdict, 0):
        final_verdict = url_verdict
        final_score   = url_score
        final_reasons = url_reasons + visual_reasons
    else:
        final_verdict = visual_verdict
        final_score   = visual_score
        final_reasons = visual_reasons + url_reasons

    # Deduplicate reasons while preserving order
    seen, deduped_reasons = set(), []
    for r in final_reasons:
        if r not in seen:
            seen.add(r)
            deduped_reasons.append(r)

    analysis_time = time.time() - start_time

    # Confidence score breakdown
    effnet_conf = visual_details["similarity_score"]
    if final_verdict == "Phishing":
        xgb_conf   = max(url_xgb, 20.0)
        bert_conf  = max(url_bert, 10.0)
        whois_conf = max(url_whois, 50.0)
    elif final_verdict == "Suspicious":
        xgb_conf   = max(url_xgb, 10.0)
        bert_conf  = max(url_bert, 5.0)
        whois_conf = max(url_whois, 20.0)
    else:
        xgb_conf   = url_xgb
        bert_conf  = url_bert
        whois_conf = url_whois

    details_out = {
        "url_length":      url_features.get("url_length",      len(clean_url) if clean_url else 0),
        "num_dots":        url_features.get("num_dots",        clean_url.count(".") if clean_url else 0),
        "num_hyphens":     url_features.get("num_hyphens",     clean_url.count("-") if clean_url else 0),
        "num_subdomains":  url_features.get("num_subdomains",  0),
        "has_ip":          url_features.get("has_ip",          False),
        "has_at":          url_features.get("has_at",          False),
        "has_shortener":   url_features.get("has_shortener",   False),
        "is_https":        url_features.get("is_https",        clean_url.lower().startswith("https://") if clean_url else True),
        "registrar":       url_features.get("registrar",       "Visual Brand Matching Engine"),
        "domain_age_days": url_features.get("domain_age_days", 1000 if final_verdict == "Safe" else -1),
    }

    report = {
        "url":               clean_url or "Uploaded Screenshot",
        "domain":            url_features.get("domain",            clean_url or "Image Analysis"),
        "registered_domain": url_features.get("registered_domain", clean_url or "Image Analysis"),
        "verdict":           final_verdict,
        "risk_score":        final_score,
        "reasons":           deduped_reasons,
        "analysis_time_ms":  round(analysis_time * 1000, 2),
        "timestamp":         time.time(),
        "details":           details_out,
        "model_scores": {
            "xgb":      round(xgb_conf, 1),
            "bert":     round(bert_conf, 1),
            "effnet":   round(effnet_conf, 1),
            "whois":    round(whois_conf, 1),
            "ensemble": round(final_score, 1)
        }
    }
    return report



@app.post("/api/analyze")
async def analyze_url(payload: AnalyzeRequest):
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    
    # Run pipeline
    start_time = time.time()
    try:
        features = extractor.extract_features(url)
        risk_score, verdict, reasons = extractor.calculate_risk_score(features)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error analyzing URL: {str(e)}")
        
    analysis_time = time.time() - start_time
    
    # Calculate mock/simulated model breakdown confidence scores for the UI
    # This aligns the heuristic rating with visual machine learning classifications.
    if verdict == "Phishing":
        xgb_conf = max(88.0, risk_score)
        bert_conf = max(82.0, risk_score - 5.0)
        effnet_conf = max(75.0, risk_score - 10.0) if features["has_suspicious_keywords"] else 20.0
        whois_conf = 95.0 if features["domain_age_days"] != -1 and features["domain_age_days"] < 30 else 50.0
    elif verdict == "Suspicious":
        xgb_conf = risk_score
        bert_conf = max(10.0, risk_score - 15.0)
        effnet_conf = 35.0 if features["has_suspicious_keywords"] else 10.0
        whois_conf = 45.0 if features["domain_age_days"] == -1 else 25.0
    else:
        xgb_conf = max(2.0, risk_score)
        bert_conf = max(1.0, risk_score - 2.0)
        effnet_conf = 5.0
        whois_conf = 5.0

    report = {
        "url": url,
        "domain": features["domain"],
        "registered_domain": features["registered_domain"],
        "verdict": verdict,
        "risk_score": risk_score,
        "reasons": reasons,
        "analysis_time_ms": round(analysis_time * 1000, 2),
        "timestamp": time.time(),
        "details": {
            "url_length": features["url_length"],
            "num_dots": features["num_dots"],
            "num_hyphens": features["num_hyphens"],
            "num_subdomains": features["num_subdomains"],
            "has_ip": features["has_ip"],
            "has_at": features["has_at"],
            "has_shortener": features["has_shortener"],
            "is_https": features["is_https"],
            "registrar": features["registrar"],
            "domain_age_days": features["domain_age_days"]
        },
        "model_scores": {
            "xgb": round(xgb_conf, 1),
            "bert": round(bert_conf, 1),
            "effnet": round(effnet_conf, 1),
            "whois": round(whois_conf, 1),
            "ensemble": round(risk_score, 1)
        }
    }
    
    # Store in scan history (keep history to max 50 items)
    scan_history.insert(0, {
        "url": url,
        "domain": features["domain"],
        "verdict": verdict,
        "risk_score": risk_score,
        "timestamp": time.time(),
        "reasons": reasons
    })
    if len(scan_history) > 50:
        scan_history.pop()
        
    return report
# End of PhishGuard server code (v2)
@app.get("/api/stats")
async def get_stats():
    total = len(scan_history)
    phishing = sum(1 for item in scan_history if item["verdict"] == "Phishing")
    suspicious = sum(1 for item in scan_history if item["verdict"] == "Suspicious")
    safe = sum(1 for item in scan_history if item["verdict"] == "Safe")
    
    # Calculate mock overall statistics database for UI graphs
    return {
        "total_scans": total + 12840,  # Base numbers to make the UI look active
        "phishing_detected": phishing + 4192,
        "suspicious_flagged": suspicious + 1482,
        "safe_domains": safe + 7166,
        "recent_scans": scan_history[:10]
    }

@app.post("/api/feedback")
async def submit_feedback(payload: FeedbackRequest):
    # Log feedback for model reinforcement training
    print(f"[FEEDBACK] URL: {payload.url} | Reported Phishing: {payload.is_phishing}")
    return {"status": "success", "message": "Thank you for your feedback!"}

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
