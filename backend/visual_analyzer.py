import os
import cv2
import numpy as np
import tldextract
from PIL import Image

BRAND_OFFICIAL_DOMAINS = {
    "google": {"google.com", "gmail.com", "googleusercontent.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office365.com", "office.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com", "paypalobjects.com"},
    "chatgpt": {"openai.com", "chatgpt.com"},
    "claude": {"claude.ai", "anthropic.com"},
    "github": {"github.com"}
}

class VisualPhishAnalyzer:
    def __init__(self, templates_dir="data/brand_templates"):
        self.templates_dir = templates_dir
        self.orb = cv2.ORB_create(nfeatures=1000)
        self.generate_default_templates()

    def generate_default_templates(self):
        """Generates simple login template images for testing if none exist."""
        os.makedirs(self.templates_dir, exist_ok=True)
        
        # We try to use a simple drawer if templates are missing
        try:
            from PIL import ImageDraw
            
            brands = ["google", "paypal", "microsoft", "netflix"]
            for brand in brands:
                path = os.path.join(self.templates_dir, f"{brand}.png")
                if not os.path.exists(path):
                    print(f"[INFO] Generating mock template for {brand} at {path}...")
                    # Create a mock 800x600 dark login-form screenshot
                    img = Image.new("RGB", (800, 600), color=(15, 22, 38))
                    draw = ImageDraw.Draw(img)
                    
                    # Draw a mock login box
                    draw.rectangle([250, 100, 550, 500], fill=(23, 33, 56), outline=(59, 130, 246), width=2)
                    # Text header (using lines to represent text structure dynamically for keypoints)
                    draw.rectangle([300, 160, 500, 190], fill=(59, 130, 246)) # Logo/Header bar
                    
                    # Inputs
                    draw.rectangle([280, 260, 520, 300], fill=(7, 11, 19), outline=(75, 85, 99), width=1) # Email input
                    draw.rectangle([280, 330, 520, 370], fill=(7, 11, 19), outline=(75, 85, 99), width=1) # Password input
                    
                    # Button
                    draw.rectangle([280, 410, 520, 450], fill=(168, 85, 247)) # Submit button
                    
                    img.save(path)
        except Exception as e:
            print(f"[WARN] Failed to generate default mock templates: {e}")

    def analyze_screenshot(self, image_bytes: bytes, url: str = None) -> dict:
        """
        Analyzes a screenshot by matching keypoints against official templates.
        Checks if domain matches the matching brand's official domains.
        """
        # Convert raw bytes to grayscale image
        nparr = np.frombuffer(image_bytes, np.uint8)
        img1 = cv2.imdecode(nparr, cv2.IMREAD_GRAYSCALE)
        if img1 is None:
            return {
                "verdict": "Safe",
                "risk_score": 0.0,
                "reasons": ["Uploaded image is invalid or could not be decoded."],
                "details": {"best_match_brand": "none", "similarity_score": 0.0}
            }

        best_brand = None
        best_score = 0.0
        best_matches_count = 0

        # Scan template files in folder
        if os.path.exists(self.templates_dir):
            for file in os.listdir(self.templates_dir):
                if file.endswith((".png", ".jpg", ".jpeg")):
                    brand_name = os.path.splitext(file)[0].lower()
                    template_path = os.path.join(self.templates_dir, file)
                    
                    img2 = cv2.imread(template_path, cv2.IMREAD_GRAYSCALE)
                    if img2 is None:
                        continue

                    # Resize template to match uploaded dimensions to align features structurally
                    # (helps matching coordinates when user uploads standard resolution)
                    h1, w1 = img1.shape[:2]
                    h2, w2 = img2.shape[:2]
                    if abs(w1 - w2) > 100 or abs(h1 - h2) > 100:
                        img2_resized = cv2.resize(img2, (w1, h1))
                    else:
                        img2_resized = img2

                    # Detect features
                    kp1, des1 = self.orb.detectAndCompute(img1, None)
                    kp2, des2 = self.orb.detectAndCompute(img2_resized, None)

                    if des1 is None or des2 is None:
                        continue

                    # Match
                    bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
                    matches = bf.match(des1, des2)
                    
                    # Filter good matches
                    good_matches = [m for m in matches if m.distance < 52]
                    
                    # Compute match ratio
                    # Match score relative to template complexity
                    ratio = len(good_matches) / max(len(kp2) * 0.40, 1)
                    score = min(100.0, ratio * 100.0)

                    if score > best_score:
                        best_score = score
                        best_brand = brand_name
                        best_matches_count = len(good_matches)

        # Classify verdict based on visual similarity
        verdict = "Safe"
        risk_score = 10.0
        reasons = []
        
        # Threshold: if visual similarity exceeds 65%, we consider it a brand match
        SIM_THRESHOLD = 65.0

        if best_brand and best_score >= SIM_THRESHOLD:
            # We identified visual impersonation. Verify the domain.
            is_legit = False
            domain_name = "unknown"
            
            if url:
                # Extract registered domain
                ext = tldextract.extract(url)
                reg_dom = ext.top_domain_under_public_suffix or ext.registered_domain or ""
                domain_name = reg_dom.lower()
                
                # Check official list
                official_domains = BRAND_OFFICIAL_DOMAINS.get(best_brand, set())
                if reg_dom in official_domains:
                    is_legit = True

            if is_legit:
                verdict = "Safe"
                risk_score = 10.0
                reasons.append(f"Visual Analysis: Instantly verified as legitimate {best_brand.capitalize()} page ({best_score:.1f}% layout match)")
            else:
                verdict = "Phishing"
                risk_score = 100.0
                reasons.append(f"Visual Impersonation: Screen matches official {best_brand.capitalize()} login page ({best_score:.1f}% similarity) but is hosted on an unofficial domain ({domain_name})!")
        else:
            reasons.append("Visual Analysis: Screenshot matches no high-profile brand login layouts (Clean).")
            risk_score = 15.0

        return {
            "verdict": verdict,
            "risk_score": risk_score,
            "reasons": reasons,
            "details": {
                "best_match_brand": best_brand or "none",
                "similarity_score": round(best_score, 1),
                "features_matched": best_matches_count
            }
        }
