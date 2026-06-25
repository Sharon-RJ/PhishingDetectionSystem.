import os
import requests

def download_openphish_feed(dest_path="data/openphish-feed.txt"):
    url = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    
    # Ensure destination directory exists
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    
    print(f"Starting download of OpenPhish feed from {url}...")
    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            with open(dest_path, "w", encoding="utf-8") as f:
                f.write(response.text)
            
            lines_count = len(response.text.splitlines())
            print(f"[SUCCESS] OpenPhish feed downloaded successfully.")
            print(f"Saved to: {dest_path}")
            print(f"Loaded {lines_count} active phishing URLs.")
        else:
            print(f"[FAIL] Failed to download. Status code: {response.status_code}")
    except Exception as e:
        print(f"[ERROR] Error downloading: {e}")

if __name__ == "__main__":
    download_openphish_feed()
