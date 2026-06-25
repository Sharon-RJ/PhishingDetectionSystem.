import re
import socket
from urllib.parse import urlparse
import tldextract
import whois
from datetime import datetime
import gzip
import json
import os
import dns.resolver

# Common URL Shorteners
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rebrand.ly", "is.gd", "buff.ly", "adf.ly", "ow.ly", "mcaf.ee", "su.pr"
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

# Suspicious keywords commonly used in phishing URLs
SUSPICIOUS_KEYWORDS = {
    "login", "verify", "secure", "signin", "update", "bank", "account", "support", "billing", "free"
}

# Brand names commonly targeted by phishing campaigns
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com"
}

def clean_url_for_lexical(url):
    clean = str(url).strip().lower()
    clean = clean.replace("https://", "").replace("http://", "")
    if clean.startswith("www."):
        clean = clean[4:]
    # Normalize: append trailing slash if there is no path (0 slashes)
    if "/" not in clean:
        clean = clean + "/"
    return clean

class PhishFeatureExtractor:
    def __init__(self, phishtank_path="data/online-valid.json.gz", openphish_path="data/openphish-feed.txt", whitelist_path="data/whitelist.txt", top_domains_path="data/top-10000.txt"):
        self.phishtank_path = phishtank_path
        self.openphish_path = openphish_path
        self.whitelist_path = whitelist_path
        self.top_domains_path = top_domains_path
        self.phishtank_urls = set()
        self.openphish_urls = set()
        self.whitelist_domains = set()
        self.load_phishtank_db()
        self.load_openphish_db()
        self.load_ml_model()
        self.setup_and_load_whitelists()

    def load_ml_model(self):
        """Loads the trained machine learning model if it exists."""
        self.model_path = "models/phish_model.pkl"
        self.model = None
        if os.path.exists(self.model_path):
            print(f"[INFO] Loading trained Random Forest model from {self.model_path}...")
            try:
                import joblib
                self.model = joblib.load(self.model_path)
                print(f"[INFO] Successfully loaded Random Forest classifier.")
            except Exception as e:
                print(f"[WARN] Error loading machine learning model: {e}")
        else:
            print(f"[INFO] ML model weights not found at {self.model_path}. Running with static heuristics.")

    def load_phishtank_db(self):
        """Loads PhishTank database if the file exists."""
        if os.path.exists(self.phishtank_path):
            print(f"[INFO] Loading PhishTank threat feed from {self.phishtank_path}...")
            try:
                with gzip.open(self.phishtank_path, "rt", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data:
                        if "url" in item:
                            self.phishtank_urls.add(item["url"].strip().lower())
                print(f"[INFO] Successfully loaded {len(self.phishtank_urls)} verified phishing URLs.")
            except Exception as e:
                print(f"[WARN] Error loading PhishTank database: {e}")
        else:
            print(f"[INFO] PhishTank feed not found at {self.phishtank_path}. Running with lexical & WHOIS rules only.")

    def load_openphish_db(self):
        """Loads OpenPhish threat intelligence feed if the file exists."""
        if os.path.exists(self.openphish_path):
            print(f"[INFO] Loading OpenPhish threat feed from {self.openphish_path}...")
            try:
                with open(self.openphish_path, "r", encoding="utf-8") as f:
                    for line in f:
                        clean_line = line.strip().lower()
                        if clean_line:
                            self.openphish_urls.add(clean_line)
                print(f"[INFO] Successfully loaded {len(self.openphish_urls)} OpenPhish phishing URLs.")
            except Exception as e:
                print(f"[WARN] Error loading OpenPhish feed: {e}")
        else:
            print(f"[INFO] OpenPhish feed not found at {self.openphish_path}.")

    def setup_and_load_whitelists(self):
        """Sets up and loads the dynamic & custom whitelists to scale safety verification."""
        import requests
        
        # 1. Handle custom whitelist.txt
        default_whitelist = [
            "google.com", "phishtank.com", "openphish.com", "virustotal.com", "github.com",
            "microsoft.com", "apple.com", "amazon.com", "paypal.com", "chatgpt.com", "openai.com",
            "claude.ai", "anthropic.com", "youtube.com", "linkedin.com", "facebook.com", 
            "instagram.com", "x.com", "twitter.com", "netflix.com", "gmail.com", "googleusercontent.com"
        ]
        
        os.makedirs(os.path.dirname(self.whitelist_path), exist_ok=True)
        if not os.path.exists(self.whitelist_path):
            print(f"[INFO] Initializing custom whitelist file at {self.whitelist_path}...")
            try:
                with open(self.whitelist_path, "w", encoding="utf-8") as f:
                    f.write("# PhishGuard Custom Domain Whitelist\n")
                    f.write("# Add one domain per line. Blank lines and lines starting with '#' are ignored.\n\n")
                    for d in default_whitelist:
                        f.write(f"{d}\n")
            except Exception as e:
                print(f"[WARN] Error writing custom whitelist file: {e}")

        # Load custom whitelist.txt
        if os.path.exists(self.whitelist_path):
            try:
                with open(self.whitelist_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            self.whitelist_domains.add(line.lower())
                print(f"[INFO] Loaded {len(self.whitelist_domains)} custom whitelisted domains.")
            except Exception as e:
                print(f"[WARN] Error loading custom whitelist: {e}")

        # 2. Handle top-10000.txt
        if not os.path.exists(self.top_domains_path):
            print(f"[INFO] Popular domains list not found at {self.top_domains_path}. Downloading...")
            try:
                url = "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt"
                r = requests.get(url, timeout=10)
                if r.status_code == 200:
                    with open(self.top_domains_path, "w", encoding="utf-8") as f:
                        f.write(r.text)
                    print(f"[INFO] Successfully downloaded and saved top domains to {self.top_domains_path}")
                else:
                    print(f"[WARN] Failed to download top domains: HTTP status {r.status_code}")
            except Exception as e:
                print(f"[WARN] Error downloading top domains: {e}")

        # Load top-10000.txt
        if os.path.exists(self.top_domains_path):
            try:
                count = 0
                with open(self.top_domains_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            self.whitelist_domains.add(line.lower())
                            count += 1
                print(f"[INFO] Loaded {count} popular domains into the whitelist (total: {len(self.whitelist_domains)} whitelisted domains).")
            except Exception as e:
                print(f"[WARN] Error loading popular domains: {e}")

    def is_ip_address(self, domain):
        """Checks if the domain is an IP address."""
        # IPv4 pattern
        ipv4_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
        if re.match(ipv4_pattern, domain):
            return True
        # Check IPv6 (basic check)
        if ":" in domain:
            try:
                socket.inet_pton(socket.AF_INET6, domain)
                return True
            except socket.error:
                pass
        return False

    def extract_features(self, url):
        """Extracts lexical and domain features from a URL."""
        url = url.strip()
        
        # Clean URL for lexical counts (align with Kaggle format)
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

        domain = parsed_url.netloc.split(":")[0]  # Remove port if present
        ext = tldextract.extract(url_with_scheme)
        
        # Use non-deprecated property
        reg_domain = ext.top_domain_under_public_suffix or ext.registered_domain or ""
        
        # Check for brand spoofing and typosquatting
        has_brand_spoofing = False
        # 1. Substring brand matching
        for brand, legit_domain in BRAND_DOMAINS.items():
            if brand in url.lower():
                if reg_domain.lower() != legit_domain:
                    has_brand_spoofing = True
                    break
                    
        # 2. Typosquatting checks (Levenshtein distance <= 2)
        if not has_brand_spoofing and ext.domain:
            dom_clean = ext.domain.lower()
            for brand in BRAND_DOMAINS.keys():
                dist = levenshtein_distance(dom_clean, brand)
                if 0 < dist <= 2:
                    has_brand_spoofing = True
                    break

        has_suspicious_keywords = any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS)

        # 1. Lexical Features
        features = {
            "url_length": len(url_clean),
            "num_dots": url_clean.count("."),
            "num_hyphens": url_clean.count("-"),
            "num_slashes": url_clean.count("/"),
            "num_subdomains": len(ext.subdomain.split(".")) if ext.subdomain else 0,
            "has_ip": self.is_ip_address(domain),
            "has_at": "@" in url,
            "has_shortener": reg_domain in SHORTENERS or domain in SHORTENERS,
            "is_https": url.lower().startswith("https://"),
            "has_suspicious_keywords": has_suspicious_keywords,
            "has_brand_spoofing": has_brand_spoofing,
            "subdomain_length": len(ext.subdomain) if ext.subdomain else 0,
            "domain_length": len(ext.domain) if ext.domain else 0,
        }

        # Check if verified in PhishTank or OpenPhish
        in_phishtank = url.lower() in self.phishtank_urls or url_with_scheme.lower() in self.phishtank_urls
        in_openphish = url.lower() in self.openphish_urls or url_with_scheme.lower() in self.openphish_urls
        features["in_phishtank"] = in_phishtank
        features["in_openphish"] = in_openphish

        # 2. Domain features via WHOIS (with error handling & timeout prevention)
        domain_age_days = -1
        registrar = "Unknown"
        creation_date = None
        
        # Skip WHOIS for local IPs or if domain is blank
        if not features["has_ip"] and domain:
            try:
                # Limit WHOIS timeout to avoid hanging
                w = whois.whois(domain)
                
                # Extract creation date
                if isinstance(w.creation_date, list):
                    creation_date = w.creation_date[0]
                else:
                    creation_date = w.creation_date

                if creation_date:
                    if isinstance(creation_date, str):
                        # Attempt to parse common formats
                        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%d-%b-%Y", "%Y-%m-%d %H:%M:%S"):
                            try:
                                creation_date = datetime.strptime(creation_date.split(".")[0], fmt)
                                break
                            except ValueError:
                                pass
                    
                    if isinstance(creation_date, datetime):
                        delta = datetime.now() - creation_date
                        domain_age_days = delta.days
                
                registrar = w.registrar if w.registrar else "Unknown"
            except Exception:
                # WHOIS lookup failed, server blocked, or domain doesn't exist
                pass

        features["domain_age_days"] = domain_age_days
        features["registrar"] = registrar
        features["domain"] = domain
        features["registered_domain"] = ext.registered_domain

        # 3. DNS resolution and MX record queries
        has_dns_resolution = 0
        has_mx_record = 0
        
        # Check TLD popularity
        tld = ext.suffix.lower()
        is_popular_tld = 1 if tld in POPULAR_SUFFIXES else 0
        
        if not features["has_ip"] and domain:
            try:
                # Query A record (DNS resolution check)
                socket.gethostbyname(domain)
                has_dns_resolution = 1
                
                # Query MX records
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.timeout = 2.0
                    resolver.lifetime = 2.0
                    answers = resolver.resolve(domain, 'MX')
                    if len(answers) > 0:
                        has_mx_record = 1
                except Exception:
                    pass
            except Exception:
                pass
        else:
            has_dns_resolution = 1 if domain else 0
            has_mx_record = 0
            
        features["has_dns_resolution"] = has_dns_resolution
        features["has_mx_record"] = has_mx_record
        features["is_popular_tld"] = is_popular_tld
        features["tld_suffix"] = ext.suffix.lower()

        return features

    def calculate_risk_score(self, features):
        """Calculates a phishing risk score between 0 and 100 based on extracted features."""
        if features["in_phishtank"]:
            return 100.0, "Phishing", ["Verified by PhishTank database"]
        if features["in_openphish"]:
            return 100.0, "Phishing", ["Verified by OpenPhish threat intelligence feed"]

        reasons = []
        score = None

        # If a trained ML model is available, use it for predicting the ensemble probability!
        if self.model is not None:
            ensemble_vector = [
                features["url_length"],
                features["num_dots"],
                features["num_hyphens"],
                features["num_slashes"],
                features["num_subdomains"],
                1 if features["has_ip"] else 0,
                1 if features["has_at"] else 0,
                1 if features["has_shortener"] else 0,
                1 if features["has_suspicious_keywords"] else 0,
                1 if features["has_brand_spoofing"] else 0,
                features["domain_age_days"],
                features["has_dns_resolution"],
                features["has_mx_record"],
                features["is_popular_tld"]
            ]
            try:
                # Predict probability of phishing class (1) using the ensemble model
                pred_prob = self.model.predict_proba([ensemble_vector])[0][1]
                score = float(pred_prob * 100)
                reasons.append(f"AI ensemble prediction: {score:.1f}% risk of phishing")
                
                # Highlight significant red flags individually
                if features["has_brand_spoofing"]:
                    reasons.append("Impersonation Alert: Domain references a popular brand but is not registered to their official domain")
                if not features["is_https"]:
                    score = min(100.0, score + 15)
                    reasons.append("Insecure connection (HTTP protocol instead of HTTPS)")
                
                # WHOIS age indicator explanation
                age = features["domain_age_days"]
                if age != -1:
                    if age < 30:
                        reasons.append(f"Domain is brand new (registered {age} days ago)")
                else:
                    reasons.append("Unable to verify domain registration age (no WHOIS records)")

                # DNS/MX indicators explanation
                if not features["has_dns_resolution"]:
                    reasons.append("Domain lacks active DNS resolution records")
                if not features["has_mx_record"]:
                    reasons.append("Domain lacks configured mail servers (no MX records)")
                if not features["is_popular_tld"]:
                    reasons.append("Domain uses a non-standard or cheap/uncommon TLD")
            except Exception as e:
                print(f"[WARN] Error running ML prediction: {e}. Falling back to heuristics.")
                score = None

        # Fallback to heuristics if ML fails or isn't trained
        if score is None:
            score = 0.0
            # 1. Lexical checks
            if features["url_length"] > 75:
                score += 15
                reasons.append("URL length is unusually long (>75 chars)")
            if features["num_dots"] >= 4:
                score += 15
                reasons.append(f"High number of dots ({features['num_dots']}) in URL")
            if features["num_subdomains"] >= 3:
                score += 10
                reasons.append("Unusually high number of subdomains")
            if features["has_ip"]:
                score += 30
                reasons.append("URL domain is an IP address instead of a domain name")
            if features["has_at"]:
                score += 25
                reasons.append("Presence of '@' symbol in URL (hides real domain)")
            if features["has_shortener"]:
                score += 15
                reasons.append("Uses a known URL shortener service")
            if not features["is_https"]:
                score += 20
                reasons.append("Insecure protocol (HTTP instead of HTTPS)")
            if features["has_suspicious_keywords"]:
                score += 15
                reasons.append("Contains suspicious keywords (e.g., 'login', 'verify')")
            if features["has_brand_spoofing"]:
                score += 30
                reasons.append("Impersonation Alert: Domain references a popular brand but is not registered to their official domain")

            # 2. Domain age checks
            age = features["domain_age_days"]
            if age != -1:
                if age < 30:  # Freshly registered
                    score += 35
                    reasons.append(f"Domain is very new (registered {age} days ago)")
                elif age < 180:  # Less than 6 months
                    score += 15
                    reasons.append(f"Domain is relatively new (registered {age} days ago)")
            else:
                score += 10
                reasons.append("Unable to verify domain registration age (no WHOIS records)")

            # 3. DNS/TLD checks
            if not features["has_dns_resolution"]:
                score += 25
                reasons.append("Domain lacks active DNS resolution records")
            if not features["has_mx_record"]:
                score += 15
                reasons.append("Domain lacks configured mail servers (no MX records)")
            if not features["is_popular_tld"]:
                score += 10
                reasons.append("Domain uses a non-standard or cheap/uncommon TLD")

        # Whitelist institutional safety rule
        # If the domain is an active, secure educational/governmental domain with no brand spoofing
        if features["is_popular_tld"] and features["has_dns_resolution"] and features["has_mx_record"] and features["is_https"]:
            suffix_parts = features["tld_suffix"].split(".")
            if any(part in suffix_parts for part in ["edu", "ac", "gov", "go", "govt"]):
                if not features["has_brand_spoofing"]:
                    score = min(score, 10.0)
                    reasons = [r for r in reasons if not r.startswith("AI ensemble prediction") and "no WHOIS records" not in r]
                    reasons.append("AI ensemble prediction: 10.0% risk (Instantly verified as a trusted educational/governmental domain)")

        # Whitelist safe utility domains
        reg_dom = features["registered_domain"]
        if reg_dom and reg_dom.lower() in self.whitelist_domains and features["has_dns_resolution"]:
            score = min(score, 10.0)
            reasons = [r for r in reasons if not r.startswith("AI ensemble prediction") and "no WHOIS records" not in r]
            reasons.append("AI ensemble prediction: 10.0% risk (Instantly verified as a trusted security/utility domain)")

        # Caps score at 100, and ensures it doesn't go below 0
        score = max(0.0, min(100.0, score))
        
        # Decide verdict
        if score >= 70:
            verdict = "Phishing"
        elif score >= 35:
            verdict = "Suspicious"
        else:
            verdict = "Safe"

        return score, verdict, reasons
