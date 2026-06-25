document.addEventListener("DOMContentLoaded", () => {
    // Get active tab URL and lookup results
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs[0] && tabs[0].url) {
            const currentTab = tabs[0];
            const url = currentTab.url;
            
            // Set Domain Text
            try {
                const domain = new URL(url).hostname;
                document.getElementById("current-domain").textContent = domain;
            } catch (e) {
                document.getElementById("current-domain").textContent = url;
            }

            // Retrieve cached scan data
            chrome.storage.local.get([url], (result) => {
                if (result[url]) {
                    renderPopupData(result[url]);
                } else {
                    // No cached data found (it may still be scanning in background.js)
                    showScanningState();
                }
            });

            // Set up Full Report button link
            document.getElementById("btn-full-report").addEventListener("click", () => {
                const dashboardUrl = `file:///d:/PhishingDetection/frontend/index.html?url=${encodeURIComponent(url)}`;
                chrome.tabs.create({ url: dashboardUrl });
            });
        }
    });
});

function renderPopupData(data) {
    const verdict = data.verdict;
    const score = data.risk_score;

    // Verdict badge
    const badge = document.getElementById("verdict-badge");
    badge.className = `verdict-badge ${verdict.toLowerCase()}`;
    badge.textContent = verdict;

    // Verdict description
    const desc = document.getElementById("verdict-description");
    if (verdict === "Phishing") {
        desc.textContent = "High phishing probability! Leave this site immediately.";
        desc.style.color = "var(--phish-color)";
    } else if (verdict === "Suspicious") {
        desc.textContent = "Potential risk detected. Avoid entering sensitive info.";
        desc.style.color = "var(--warn-color)";
    } else {
        desc.textContent = "This site appears safe to visit.";
        desc.style.color = "var(--safe-color)";
    }

    // Risk score gauge
    document.getElementById("risk-score").textContent = `${Math.round(score)}%`;
    const ring = document.getElementById("ring-progress");
    const radius = ring.r.baseVal.value;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference - (score / 100) * circumference;
    ring.style.strokeDasharray = `${circumference}`;
    ring.style.strokeDashoffset = offset;

    // Ring colors
    if (verdict === "Phishing") {
        ring.style.stroke = "var(--phish-color)";
    } else if (verdict === "Suspicious") {
        ring.style.stroke = "var(--warn-color)";
    } else {
        ring.style.stroke = "var(--safe-color)";
    }

    // ML Confidence bars
    updateProgressBar("xgb", data.model_scores.xgb, verdict);
    updateProgressBar("bert", data.model_scores.bert, verdict);
    updateProgressBar("effnet", data.model_scores.effnet, verdict);

    // Mini checklist of flags
    const flagsList = document.getElementById("flags-list");
    flagsList.innerHTML = "";
    
    const details = data.details;
    const flags = [
        { label: "Secure Connection (HTTPS)", isOk: details.is_https },
        { label: "Shortener Domain Free", isOk: !details.has_shortener },
        { label: "Normal Character Obfuscation", isOk: !details.has_ip && !details.has_at },
        { label: "Established Registration Age", isOk: details.domain_age_days === -1 || details.domain_age_days >= 30 }
    ];

    flags.forEach(flag => {
        const li = document.createElement("li");
        if (flag.isOk) {
            li.innerHTML = `<i class="fa-solid fa-circle-check text-success"></i> <span>${flag.label}</span>`;
        } else {
            li.innerHTML = `<i class="fa-solid fa-circle-xmark text-danger"></i> <span>${flag.label}</span>`;
        }
        flagsList.appendChild(li);
    });
}

function updateProgressBar(id, value, verdict) {
    const valEl = document.getElementById(`val-${id}`);
    const barEl = document.getElementById(`bar-${id}`);
    
    valEl.textContent = `${value}%`;
    barEl.style.width = `${value}%`;
    
    barEl.className = "bar-fill";
    if (value >= 70) {
        barEl.classList.add("phishing");
    } else if (value >= 35) {
        barEl.classList.add("suspicious");
    } else {
        barEl.classList.add("safe");
    }
}

function showScanningState() {
    const badge = document.getElementById("verdict-badge");
    badge.className = "verdict-badge scanning";
    badge.textContent = "Scanning";
    document.getElementById("verdict-description").textContent = "Analyzing domain characteristics...";
    document.getElementById("risk-score").textContent = "--";
    
    const ring = document.getElementById("ring-progress");
    ring.style.strokeDashoffset = ring.r.baseVal.value * 2 * Math.PI; // empty
}
