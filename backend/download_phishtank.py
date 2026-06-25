import os
import requests

def download_phishtank_db(dest_path="data/online-valid.json.gz"):
    url = "http://data.phishtank.com/data/online-valid.json.gz"
    
    # PhishTank requires a descriptive User-Agent or it will block the request
    headers = {
        "User-Agent": "phishtank/PhishGuard_Detection_App_Sharon"
    }
    
    # Ensure destination directory exists
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    
    print(f"Starting download from {url}...")
    try:
        response = requests.get(url, headers=headers, stream=True)
        if response.status_code == 200:
            with open(dest_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)
            print(f"[SUCCESS] Database downloaded and saved to: {dest_path}")
            print(f"File size: {os.path.getsize(dest_path) / (1024 * 1024):.2f} MB")
        elif response.status_code == 509:
            print("[FAIL] Rate Limit Exceeded (509). PhishTank limits database downloads without an API key.")
            print("Please register a free developer account on PhishTank and try again, or download manually in your browser.")
        else:
            print(f"[FAIL] Failed to download. Status code: {response.status_code}")
            print(response.text[:200])
    except Exception as e:
        print(f"[ERROR] Error downloading: {e}")

if __name__ == "__main__":
    download_phishtank_db()
