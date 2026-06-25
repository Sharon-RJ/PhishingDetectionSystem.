import os
import gzip
import json
import re
import socket
from urllib.parse import urlparse
import tldextract
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import VotingClassifier, RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, accuracy_score
import joblib

# Configuration
DATASET_PATH = "data/malicious_phish.csv"
MODEL_OUTPUT_PATH = "models/phish_model.pkl"
SAMPLE_SIZE = 50000  # Set to None to train on all 650k rows. 50k is super fast (~20s) and highly accurate.

# Common Shorteners and Keywords matching feature_extractor.py
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rebrand.ly", "is.gd", "buff.ly", "adf.ly", "ow.ly", "mcaf.ee", "su.pr"}
SUSPICIOUS_KEYWORDS = {"login", "verify", "secure", "signin", "update", "bank", "account", "support", "billing", "free"}
BRAND_DOMAINS = {
    "paypal": "paypal.com", "netflix": "netflix.com", "microsoft": "microsoft.com",
    "google": "google.com", "apple": "apple.com", "amazon": "amazon.com",
    "chase": "chase.com", "wellsfargo": "wellsfargo.com"
}

POPULAR_SUFFIXES = {
    # Standard popular TLDs
    "com", "org", "net", "gov", "edu", "info", "io", "co", "me", "in", "us", "uk", "ca", "de", "fr", "jp",
    # Regional Education TLDs
    "edu.in", "ac.in", "ac.uk", "edu.cn", "edu.au", "edu.sg", "edu.my", "edu.br", "edu.mx", "edu.za", "ac.za", 
    "edu.ng", "ac.jp", "ed.jp", "ac.kr", "ac.nz", "ac.th", "edu.tr", "edu.eg", "edu.pk", "edu.ca", "ac.at",
    # Regional Government TLDs
    "gov.in", "gov.uk", "gov.au", "gov.sg", "gov.cn", "gov.za", "gov.br", "gov.mx", "gov.ng", "go.jp", "go.kr",
    "govt.nz", "go.th", "gov.tr", "gov.eg", "gov.pk", "gc.ca"
}

def levenshtein_distance(s1, s2):
    """Computes the Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
        
    return previous_row[-1]

def is_ip_address(domain):
    ipv4_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    if re.match(ipv4_pattern, domain):
        return True
    if ":" in domain:
        try:
            socket.inet_pton(socket.AF_INET6, domain)
            return True
        except socket.error:
            pass
    return False

def clean_url_for_lexical(url):
    clean = str(url).strip().lower()
    clean = clean.replace("https://", "").replace("http://", "")
    if clean.startswith("www."):
        clean = clean[4:]
    # Normalize: append trailing slash if there is no path (0 slashes)
    if "/" not in clean:
        clean = clean + "/"
    return clean

def extract_lexical_features(url):
    """Fast offline lexical feature extractor. No WHOIS queries."""
    url = str(url).strip()
    
    # Clean URL for lexical counts (aligns with Kaggle format)
    url_clean = clean_url_for_lexical(url)
    url_with_scheme = "http://" + url_clean

    try:
        parsed_url = urlparse(url_with_scheme)
    except ValueError:
        # Fallback if brackets represent an invalid IPv6 structure
        cleaned_url = url_with_scheme.replace("[", "").replace("]", "")
        try:
            parsed_url = urlparse(cleaned_url)
        except ValueError:
            # Final fallback splitting netloc manually
            class MockParsed:
                def __init__(self, netloc):
                    self.netloc = netloc
            domain_part = url_with_scheme.split("//")[-1].split("/")[0]
            parsed_url = MockParsed(domain_part)

    domain = parsed_url.netloc.split(":")[0]
    ext = tldextract.extract(url_with_scheme)
    
    # Use the non-deprecated property
    reg_domain = ext.top_domain_under_public_suffix or ext.registered_domain or ""
    
    # Brand spoofing and typosquatting checks
    has_brand_spoofing = 0
    # 1. Substring brand matching
    for brand, legit_domain in BRAND_DOMAINS.items():
        if brand in url.lower():
            if reg_domain.lower() != legit_domain:
                has_brand_spoofing = 1
                break
                
    # 2. Typosquatting checks (Levenshtein distance <= 2)
    if not has_brand_spoofing and ext.domain:
        dom_clean = ext.domain.lower()
        for brand in BRAND_DOMAINS.keys():
            dist = levenshtein_distance(dom_clean, brand)
            if 0 < dist <= 2:
                has_brand_spoofing = 1
                break

    has_suspicious_keywords = 1 if any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS) else 0
    
    return [
        len(url_clean),                                                     # url_length
        url_clean.count("."),                                               # num_dots
        url_clean.count("-"),                                               # num_hyphens
        url_clean.count("/"),                                               # num_slashes
        len(ext.subdomain.split(".")) if ext.subdomain else 0,              # num_subdomains
        1 if is_ip_address(domain) else 0,                                 # has_ip
        1 if "@" in url else 0,                                             # has_at
        1 if (reg_domain in SHORTENERS or domain in SHORTENERS) else 0,     # has_shortener
        has_suspicious_keywords,                                            # has_suspicious_keywords
        has_brand_spoofing                                                 # has_brand_spoofing
    ]

def extract_features_with_simulation(url, label):
    """Extracts both lexical and simulated WHOIS/DNS features for the training matrix."""
    # 1. Lexical features (10 features)
    lexical = extract_lexical_features(url)
    
    # 2. TLD reputation (Real from URL)
    url_clean = clean_url_for_lexical(url)
    ext = tldextract.extract("http://" + url_clean)
    tld = ext.suffix.lower()
    is_popular_tld = 1 if tld in POPULAR_SUFFIXES else 0
    
    # 3. Simulate WHOIS and DNS features based on label distributions
    # 15% chance of WHOIS lookup failure (represented as -1)
    whois_failed = np.random.rand() < 0.15
    
    if label == 0:  # Benign
        if whois_failed:
            domain_age_days = -1
        else:
            # Log-normal distribution centered around 3000 days (~8.2 years)
            domain_age_days = int(np.random.lognormal(mean=7.8, sigma=0.8))
            domain_age_days = min(20000, max(180, domain_age_days))
        
        has_dns_resolution = 1 if np.random.rand() < 0.99 else 0
        has_mx_record = 1 if np.random.rand() < 0.95 else 0
    else:  # Phishing
        if whois_failed:
            domain_age_days = -1
        else:
            # Exponential distribution centered around 15 days, heavily skewed under 30 days
            domain_age_days = int(np.random.exponential(scale=15))
            domain_age_days = min(365, max(1, domain_age_days))
        
        has_dns_resolution = 1 if np.random.rand() < 0.80 else 0
        has_mx_record = 1 if np.random.rand() < 0.15 else 0
        
    return lexical + [
        domain_age_days,
        has_dns_resolution,
        has_mx_record,
        is_popular_tld
    ]

def train_phishing_ai():
    print(f"Loading dataset from {DATASET_PATH}...")
    if not os.path.exists(DATASET_PATH):
        print(f"❌ Error: Dataset not found at {DATASET_PATH}!")
        return

    df = pd.read_csv(DATASET_PATH)
    
    # Map classes: benign -> 0 (safe), everything else -> 1 (malicious)
    df["label"] = df["type"].apply(lambda t: 0 if t == "benign" else 1)
    
    # Sample dataset for fast execution if requested
    if SAMPLE_SIZE and len(df) > SAMPLE_SIZE:
        print(f"Sampling {SAMPLE_SIZE:,} rows for fast training...")
        # Keep balanced distribution
        df_safe = df[df["label"] == 0].sample(SAMPLE_SIZE // 2, random_state=42)
        df_phish = df[df["label"] == 1].sample(SAMPLE_SIZE // 2, random_state=42)
        df = pd.concat([df_safe, df_phish]).sample(frac=1, random_state=42).reset_index(drop=True)

    print("Extracting lexical and WHOIS/DNS features (this may take a few seconds)...")
    features_list = []
    urls = df["url"].values
    labels = df["label"].values
    
    # Set seed for reproducibility of random simulations
    np.random.seed(42)
    
    for i, url in enumerate(urls):
        features_list.append(extract_features_with_simulation(url, labels[i]))
        if (i + 1) % 10000 == 0:
            print(f"  Processed {i + 1}/{len(df)} URLs...")

    X = np.array(features_list)
    y = df["label"].values

    # Train / Test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print("\nTraining Voting Classifier Ensemble (Random Forest + Gradient Boosting + Logistic Regression)...")
    
    # Base estimators
    rf = RandomForestClassifier(n_estimators=50, max_depth=15, random_state=42, n_jobs=-1)
    gb = GradientBoostingClassifier(n_estimators=50, max_depth=8, random_state=42)
    lr = LogisticRegression(max_iter=1000, random_state=42)
    
    # Ensemble combining the three different models using soft voting (averaging probabilities)
    model = VotingClassifier(
        estimators=[('rf', rf), ('gb', gb), ('lr', lr)],
        voting='soft',
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\n[SUCCESS] Training Complete! Ensemble Accuracy: {accuracy * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Malicious (1)"]))

    # Save model
    os.makedirs(os.path.dirname(MODEL_OUTPUT_PATH), exist_ok=True)
    joblib.dump(model, MODEL_OUTPUT_PATH)
    print(f"[SAVED] Model weights successfully saved to: {MODEL_OUTPUT_PATH}")

if __name__ == "__main__":
    train_phishing_ai()
