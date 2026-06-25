// Listen for messages from background script
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "PHISHING_ALERT") {
        injectPhishingWarning(message.data);
    }
});

function injectPhishingWarning(data) {
    // Prevent duplicate overlays
    if (document.getElementById("phishguard-warning-overlay")) return;

    // Create container
    const overlay = document.createElement("div");
    overlay.id = "phishguard-warning-overlay";
    overlay.style.cssText = `
        position: fixed !important;
        top: 0 !important;
        left: 0 !important;
        width: 100vw !important;
        height: 100vh !important;
        background-color: #0b0202 !important;
        background-image: radial-gradient(circle at center, #2d0404 0%, #0b0202 100%) !important;
        color: #f3f4f6 !important;
        font-family: 'Outfit', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
        z-index: 2147483647 !important; /* Top-most possible z-index */
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
        padding: 2rem !important;
        box-sizing: border-box !important;
    `;

    // Inject FontAwesome and Google Fonts if not loaded on host page
    if (!document.querySelector("link[href*='Outfit']")) {
        const fontLink = document.createElement("link");
        fontLink.rel = "stylesheet";
        fontLink.href = "https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap";
        document.head.appendChild(fontLink);
    }
    
    if (!document.querySelector("link[href*='font-awesome']")) {
        const faLink = document.createElement("link");
        faLink.rel = "stylesheet";
        faLink.href = "https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css";
        document.head.appendChild(faLink);
    }

    // HTML Structure
    overlay.innerHTML = `
        <div style="max-width: 600px; width: 100%; text-align: center; background: rgba(30, 10, 10, 0.4); backdrop-filter: blur(12px); border: 1px solid rgba(239, 68, 68, 0.25); border-radius: 20px; padding: 3rem; box-shadow: 0 10px 40px rgba(0,0,0,0.6);">
            <div style="width: 80px; height: 80px; background: rgba(239, 68, 68, 0.1); border: 2px solid #ef4444; border-radius: 50%; display: flex; align-items: center; justify-content: center; margin: 0 auto 1.5rem auto; box-shadow: 0 0 20px rgba(239, 68, 68, 0.35);">
                <i class="fa-solid fa-triangle-exclamation" style="font-size: 2.5rem; color: #ef4444;"></i>
            </div>
            
            <h1 style="font-size: 2.2rem; font-weight: 700; margin-bottom: 1rem; font-family: 'Space Grotesk', sans-serif; letter-spacing: -0.5px; color: #f9fafb;">Deceptive Site Ahead</h1>
            
            <p style="font-size: 1rem; color: #d1d5db; line-height: 1.6; margin-bottom: 2rem;">
                PhishGuard has flagged <strong style="color: #f3f4f6; word-break: break-all;">${data.domain}</strong> as a phishing website. 
                Attackers on this site may attempt to trick you into revealing personal information like passwords, emails, or credit cards.
            </p>

            <div style="background: rgba(239, 68, 68, 0.05); border: 1px solid rgba(239, 68, 68, 0.15); border-radius: 12px; padding: 1.25rem; text-align: left; margin-bottom: 2rem;">
                <h3 style="font-size: 0.95rem; font-weight: 600; color: #ef4444; margin-top: 0; margin-bottom: 0.75rem; display: flex; align-items: center; gap: 0.5rem;">
                    <i class="fa-solid fa-list-check"></i> Security Indicators Found (Risk: ${Math.round(data.risk_score)}%)
                </h3>
                <ul style="list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 0.5rem; font-size: 0.85rem; color: #9ca3af;">
                    ${data.reasons.map(r => `<li style="display: flex; align-items: flex-start; gap: 0.5rem;"><i class="fa-solid fa-circle-xmark" style="color: #ef4444; margin-top: 2px;"></i> <span>${r}</span></li>`).join("")}
                </ul>
            </div>

            <div style="display: flex; gap: 1rem; justify-content: center;">
                <button id="phishguard-btn-safe" style="background: #ef4444; color: white; border: none; font-family: 'Outfit', sans-serif; font-size: 0.95rem; font-weight: 600; padding: 0.75rem 1.75rem; border-radius: 8px; cursor: pointer; transition: background 0.2s; box-shadow: 0 4px 12px rgba(239, 68, 68, 0.25);">
                    Go Back to Safety
                </button>
                <button id="phishguard-btn-unsafe" style="background: transparent; color: #9ca3af; border: 1px solid rgba(255,255,255,0.15); font-family: 'Outfit', sans-serif; font-size: 0.85rem; padding: 0.75rem 1.25rem; border-radius: 8px; cursor: pointer; transition: all 0.2s;">
                    Proceed Anyway (Unsafe)
                </button>
            </div>
        </div>
    `;

    document.documentElement.appendChild(overlay);

    // Prevent scrolling behind warning overlay
    document.body.style.overflow = "hidden";

    // Bind Button Click Events
    document.getElementById("phishguard-btn-safe").addEventListener("click", () => {
        // Send user back to security (e.g. google home or close window)
        window.location.href = "https://www.google.com";
    });

    document.getElementById("phishguard-btn-unsafe").addEventListener("click", () => {
        // Hide warning and resume browsing
        overlay.remove();
        document.body.style.overflow = "";
    });
}
