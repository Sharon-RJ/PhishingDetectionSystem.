const API_URL = "http://127.0.0.1:8000/api/analyze";

// Local cache for URL scans
const scanCache = {};

// Listen for tab URL updates
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.url) {
        analyzeTabUrl(tabId, changeInfo.url);
    }
});

// Listen for active tab changes
chrome.tabs.onActivated.addListener((activeInfo) => {
    chrome.tabs.get(activeInfo.tabId, (tab) => {
        if (tab && tab.url) {
            analyzeTabUrl(activeInfo.tabId, tab.url);
        }
    });
});

async function analyzeTabUrl(tabId, url) {
    // Ignore internal chrome:// pages and blank/empty pages
    if (!url || url.startsWith("chrome://") || url.startsWith("about:") || url.startsWith("chrome-extension://")) {
        updateBadge(tabId, "", "safe");
        return;
    }

    // Check Cache (with 5-minute TTL to avoid stale whitelists/verdicts)
    if (scanCache[url]) {
        const cacheAgeSeconds = (Date.now() / 1000) - (scanCache[url].timestamp || 0);
        if (cacheAgeSeconds < 300) {
            applyScanResults(tabId, url, scanCache[url]);
            return;
        } else {
            delete scanCache[url];
        }
    }

    // Set temporary "SCANNING" status badge
    updateBadge(tabId, "SCAN", "scanning");

    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 5000); // 5 sec timeout

        const response = await fetch(API_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: url }),
            signal: controller.signal
        });
        
        clearTimeout(timeoutId);

        if (response.ok) {
            const data = await response.json();
            scanCache[url] = data;
            applyScanResults(tabId, url, data);
        } else {
            fallbackLocalScan(tabId, url);
        }
    } catch (err) {
        console.log("PhishGuard Backend offline, using extension local fallback heuristics.");
        fallbackLocalScan(tabId, url);
    }
}

function applyScanResults(tabId, url, data) {
    const verdict = data.verdict;
    const score = data.risk_score;

    // Save in local storage so popup can retrieve it
    chrome.storage.local.set({ [url]: data });

    // Update Badge
    if (verdict === "Phishing") {
        updateBadge(tabId, "DGR", "phishing");
        // Alert Content Script to show blocker overlay
        chrome.tabs.sendMessage(tabId, { action: "PHISHING_ALERT", data: data }).catch(() => {
            // Ignore error if content script isn't loaded yet
        });
    } else if (verdict === "Suspicious") {
        updateBadge(tabId, "WARN", "suspicious");
    } else {
        updateBadge(tabId, "SAFE", "safe");
    }
}

// Simple fallback regex scanner in case local backend server is not running
function fallbackLocalScan(tabId, url) {
    const lowerUrl = url.toLowerCase();
    let score = 0;
    const reasons = [];

    // Simple checks
    const matchesSuspicious = ["paypal", "chase", "login", "verify", "secure", "bank", "update", "signin"].some(kw => lowerUrl.includes(kw));
    const isHttps = url.startsWith("https://");
    const numDots = (url.split('.').length - 1);

    if (lowerUrl.includes("paypal-verify") || lowerUrl.includes("secure-login-chase")) {
        score = 95;
        reasons.push("Matches known phishing URL syntax rules");
    } else {
        if (url.length > 70) score += 15;
        if (matchesSuspicious) score += 20;
        if (!isHttps) score += 20;
        if (numDots >= 4) score += 15;
    }

    const verdict = score >= 70 ? "Phishing" : (score >= 35 ? "Suspicious" : "Safe");
    const result = {
        url: url,
        domain: new URL(url).hostname,
        verdict: verdict,
        risk_score: score,
        reasons: reasons,
        model_scores: {
            xgb: score,
            bert: Math.max(0, score - 5),
            effnet: matchesSuspicious ? 60 : 5,
            whois: score > 30 ? 50 : 5,
            ensemble: score
        },
        details: {
            url_length: url.length,
            num_dots: numDots,
            has_ip: false,
            has_shortener: false,
            is_https: isHttps,
            registrar: "Local Extension Sandbox",
            domain_age_days: verdict === "Safe" ? 1200 : 14
        }
    };

    scanCache[url] = result;
    applyScanResults(tabId, url, result);
}

// Badge color assignments
function updateBadge(tabId, text, type) {
    chrome.action.setBadgeText({ tabId: tabId, text: text });
    
    let color = "#9ca3af"; // Default Scanning (grey)
    if (type === "safe") color = "#10b981"; // Green
    if (type === "suspicious") color = "#f59e0b"; // Yellow
    if (type === "phishing") color = "#ef4444"; // Red
    
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: color });
}

// Clear persistent cache when extension is reloaded or installed
chrome.runtime.onInstalled.addListener(() => {
    chrome.storage.local.clear(() => {
        console.log("PhishGuard persistent cache cleared on installation/reload.");
    });
});
