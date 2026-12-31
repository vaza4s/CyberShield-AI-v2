(() => {
  const OVERLAY_HOST_ID = "safelink-ai-overlay-host";
  let currentHost = null;
  let activeRequestId = 0;
  let settings = {
    enabled: true,
    allowlist: [],
  };

  function normalizeDomainList(list) {
    if (!Array.isArray(list)) {
      return [];
    }
    return list
      .map((item) => String(item || "").trim().toLowerCase())
      .filter(Boolean);
  }

  function loadSettings() {
    if (!chrome.storage?.local) {
      return;
    }
    chrome.storage.local.get(
      { safelinkEnabled: true, safelinkAllowlist: [] },
      (items) => {
        settings.enabled = items.safelinkEnabled !== false;
        settings.allowlist = normalizeDomainList(items.safelinkAllowlist);
      }
    );
  }

  loadSettings();

  if (chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "local") {
        return;
      }
      if (changes.safelinkEnabled) {
        settings.enabled = changes.safelinkEnabled.newValue !== false;
      }
      if (changes.safelinkAllowlist) {
        settings.allowlist = normalizeDomainList(changes.safelinkAllowlist.newValue);
      }
    });
  }

  function isDomainAllowlisted(hostname) {
    const host = (hostname || "").toLowerCase();
    if (!host) {
      return false;
    }
    return settings.allowlist.some(
      (domain) => host === domain || host.endsWith(`.${domain}`)
    );
  }

  function addDomainToAllowlist(hostname) {
    const host = (hostname || "").trim().toLowerCase();
    if (!host || !chrome.storage?.local) {
      return;
    }
    if (!settings.allowlist.includes(host)) {
      const updated = [...settings.allowlist, host];
      settings.allowlist = updated;
      chrome.storage.local.set({ safelinkAllowlist: updated });
    }
  }

  function isSamePageAnchor(anchor, parsedUrl) {
    const rawHref = (anchor.getAttribute("href") || "").trim();
    if (!rawHref || rawHref.startsWith("#")) {
      return true;
    }

    return (
      parsedUrl.origin === window.location.origin &&
      parsedUrl.pathname === window.location.pathname &&
      parsedUrl.search === window.location.search &&
      parsedUrl.hash !== ""
    );
  }

  function extractHttpUrl(anchor) {
    const rawHref = (anchor.getAttribute("href") || "").trim();
    if (!rawHref) {
      return null;
    }

    let parsed;
    try {
      parsed = new URL(anchor.href, window.location.href);
    } catch (_error) {
      return null;
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }

    if (isSamePageAnchor(anchor, parsed)) {
      return null;
    }

    return parsed;
  }

  function closePopup() {
    activeRequestId += 1;
    if (currentHost) {
      currentHost.remove();
      currentHost = null;
    }
  }

  function openDestination(url, openInNewTab) {
    closePopup();
    if (openInNewTab) {
      window.open(url, "_blank", "noopener,noreferrer");
    } else {
      window.location.assign(url);
    }
  }

  function getTheme(riskLevel) {
    if (riskLevel === "HIGH") {
      return {
        accent: "#dc2626",
        badgeBg: "#fee2e2",
        badgeColor: "#991b1b",
        badgeText: "HIGH RISK — DO NOT PROCEED",
        heading: "Warning: High-Risk Link Detected",
      };
    }
    if (riskLevel === "MEDIUM") {
      return {
        accent: "#d97706",
        badgeBg: "#fef3c7",
        badgeColor: "#92400e",
        badgeText: "MEDIUM RISK — CAUTION",
        heading: "Caution: Suspicious Signals Found",
      };
    }
    if (riskLevel === "LOW") {
      return {
        accent: "#16a34a",
        badgeBg: "#dcfce7",
        badgeColor: "#166534",
        badgeText: "LOW RISK",
        heading: "No Major Risk Found",
      };
    }
    return {
      accent: "#4b5563",
      badgeBg: "#e5e7eb",
      badgeColor: "#1f2937",
      badgeText: "UNABLE TO VERIFY",
      heading: "Link Could Not Be Verified",
    };
  }

  function ensureOverlayShadow() {
    closePopup();

    const host = document.createElement("div");
    host.id = OVERLAY_HOST_ID;
    const shadow = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      .backdrop {
        position: fixed;
        inset: 0;
        background: rgba(15, 23, 42, 0.58);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
        z-index: 2147483647;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      .card {
        width: 100%;
        max-width: 480px;
        background: #ffffff;
        color: #111827;
        border-radius: 12px;
        border-top: 5px solid #2563eb;
        box-shadow: 0 22px 50px rgba(0, 0, 0, 0.28);
        padding: 20px;
        box-sizing: border-box;
      }
      .header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 10px;
      }
      .brand {
        font-size: 13px;
        font-weight: 700;
        color: #4b5563;
      }
      .badge {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 700;
      }
      .heading {
        font-size: 18px;
        font-weight: 700;
        margin: 0 0 10px 0;
      }
      .url-box {
        background: #f3f4f6;
        border-radius: 8px;
        padding: 10px;
        font-size: 12px;
        word-break: break-all;
        margin-bottom: 12px;
        color: #374151;
      }
      .meta {
        font-size: 13px;
        font-weight: 600;
        margin-bottom: 8px;
      }
      .reasons {
        margin: 0 0 12px 18px;
        padding: 0;
        font-size: 13px;
        color: #374151;
      }
      .reasons li {
        margin-bottom: 4px;
      }
      .recommendation {
        font-size: 13px;
        color: #1f2937;
        margin: 0 0 14px 0;
        line-height: 1.45;
      }
      .disclaimer {
        font-size: 11px;
        color: #6b7280;
        margin: 0 0 14px 0;
      }
      .guidance-box {
        background: #fef2f2;
        border: 1px solid #fecaca;
        border-radius: 8px;
        padding: 12px;
        margin-bottom: 14px;
        font-size: 12px;
        color: #7f1d1d;
      }
      .guidance-box ul {
        margin: 6px 0 0 16px;
        padding: 0;
      }
      .guidance-box li {
        margin-bottom: 4px;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        justify-content: flex-end;
        gap: 8px;
      }
      button {
        border: none;
        border-radius: 8px;
        padding: 9px 14px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
      }
      .btn-cancel {
        background: #e5e7eb;
        color: #111827;
      }
      .btn-primary {
        background: #2563eb;
        color: #ffffff;
      }
      .btn-safe {
        background: #16a34a;
        color: #ffffff;
      }
      .btn-warning {
        background: #d97706;
        color: #ffffff;
      }
      .btn-danger-solid {
        background: #dc2626;
        color: #ffffff;
      }
      .btn-subtle {
        background: transparent;
        color: #6b7280;
        border: 1px solid #d1d5db;
      }
      .btn-guidance {
        background: #fee2e2;
        color: #991b1b;
        margin-right: auto;
      }
    `;

    const backdrop = document.createElement("div");
    backdrop.className = "backdrop";

    const card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");

    backdrop.appendChild(card);
    shadow.appendChild(style);
    shadow.appendChild(backdrop);

    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop) {
        closePopup();
      }
    });

    (document.body || document.documentElement).appendChild(host);
    currentHost = host;
    return card;
  }

  function renderLoading(card, url) {
    card.textContent = "";
    card.style.borderTopColor = "#2563eb";

    const header = document.createElement("div");
    header.className = "header";

    const brand = document.createElement("span");
    brand.className = "brand";
    brand.textContent = "SafeLink AI";

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.style.background = "#dbeafe";
    badge.style.color = "#1e40af";
    badge.textContent = "SCANNING...";

    header.appendChild(brand);
    header.appendChild(badge);

    const urlBox = document.createElement("div");
    urlBox.className = "url-box";
    urlBox.textContent = url;

    const note = document.createElement("p");
    note.className = "recommendation";
    note.textContent = "Checking this link with CyberShield AI before opening...";

    const actions = document.createElement("div");
    actions.className = "actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.className = "btn-cancel";
    cancelBtn.type = "button";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", closePopup);

    actions.appendChild(cancelBtn);

    card.appendChild(header);
    card.appendChild(urlBox);
    card.appendChild(note);
    card.appendChild(actions);
  }

  function buildCybercrimeGuidanceBox() {
    const box = document.createElement("div");
    box.className = "guidance-box";

    const title = document.createElement("strong");
    title.textContent = "Safety & Reporting Guidance (India):";
    box.appendChild(title);

    const list = document.createElement("ul");
    const points = [
      "Never share your OTP, PIN, or CVV with anyone.",
      "If money or card details were shared, contact your bank through its official app immediately.",
      "Report cyber fraud at cybercrime.gov.in or call helpline 1930 (India).",
      "Save screenshots of the link and messages as evidence.",
    ];
    for (const point of points) {
      const li = document.createElement("li");
      li.textContent = point;
      list.appendChild(li);
    }
    box.appendChild(list);
    return box;
  }

  function renderResult(card, parsedUrl, openInNewTab, result) {
    card.textContent = "";

    const url = parsedUrl.href;
    const riskLevel = result?.risk_level || "UNABLE_TO_VERIFY";
    const theme = getTheme(riskLevel);
    card.style.borderTopColor = theme.accent;

    const header = document.createElement("div");
    header.className = "header";

    const brand = document.createElement("span");
    brand.className = "brand";
    brand.textContent = result?.cached ? "SafeLink AI (Cached)" : "SafeLink AI";

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.style.background = theme.badgeBg;
    badge.style.color = theme.badgeColor;
    badge.textContent = theme.badgeText;

    header.appendChild(brand);
    header.appendChild(badge);

    const heading = document.createElement("h2");
    heading.className = "heading";
    heading.textContent = theme.heading;

    const urlBox = document.createElement("div");
    urlBox.className = "url-box";
    urlBox.textContent = result?.scanned_url || url;

    const scoreEl = document.createElement("div");
    scoreEl.className = "meta";
    scoreEl.textContent =
      riskLevel === "UNABLE_TO_VERIFY"
        ? "Risk Score: Not verified"
        : `Risk Score: ${Number(result?.risk_score ?? 0).toFixed(2)} / 100`;

    const reasonsList = document.createElement("ul");
    reasonsList.className = "reasons";
    const reasons =
      Array.isArray(result?.reasons) && result.reasons.length
        ? result.reasons
        : ["No additional details returned."];
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = String(reason);
      reasonsList.appendChild(li);
    }

    const recommendation = document.createElement("p");
    recommendation.className = "recommendation";
    recommendation.textContent =
      result?.recommendation ||
      "Review the link carefully before deciding whether to open it.";

    const disclaimer = document.createElement("p");
    disclaimer.className = "disclaimer";
    disclaimer.textContent =
      "Note: Risk score is an AI aid, not a 100% safety guarantee.";

    const guidanceContainer = document.createElement("div");

    const actions = document.createElement("div");
    actions.className = "actions";

    if (riskLevel === "HIGH") {
      const guidanceBtn = document.createElement("button");
      guidanceBtn.className = "btn-guidance";
      guidanceBtn.type = "button";
      guidanceBtn.textContent = "Cybercrime Guidance";
      guidanceBtn.addEventListener("click", () => {
        if (guidanceContainer.childElementCount === 0) {
          guidanceContainer.appendChild(buildCybercrimeGuidanceBox());
          guidanceBtn.textContent = "Hide Guidance";
        } else {
          guidanceContainer.textContent = "";
          guidanceBtn.textContent = "Cybercrime Guidance";
        }
      });

      const proceedAnywayBtn = document.createElement("button");
      proceedAnywayBtn.className = "btn-subtle";
      proceedAnywayBtn.type = "button";
      proceedAnywayBtn.textContent = "Proceed anyway";
      proceedAnywayBtn.addEventListener("click", () => {
        openDestination(url, openInNewTab);
      });

      const cancelBtn = document.createElement("button");
      cancelBtn.className = "btn-danger-solid";
      cancelBtn.type = "button";
      cancelBtn.textContent = "Cancel (Recommended)";
      cancelBtn.addEventListener("click", closePopup);

      actions.appendChild(guidanceBtn);
      actions.appendChild(proceedAnywayBtn);
      actions.appendChild(cancelBtn);
    } else if (riskLevel === "MEDIUM") {
      const cancelBtn = document.createElement("button");
      cancelBtn.className = "btn-cancel";
      cancelBtn.type = "button";
      cancelBtn.textContent = "Cancel";
      cancelBtn.addEventListener("click", closePopup);

      const proceedBtn = document.createElement("button");
      proceedBtn.className = "btn-warning";
      proceedBtn.type = "button";
      proceedBtn.textContent = "Proceed Carefully";
      proceedBtn.addEventListener("click", () => {
        openDestination(url, openInNewTab);
      });

      actions.appendChild(cancelBtn);
      actions.appendChild(proceedBtn);
    } else if (riskLevel === "LOW") {
      const trustBtn = document.createElement("button");
      trustBtn.className = "btn-subtle";
      trustBtn.type = "button";
      trustBtn.textContent = `Trust ${parsedUrl.hostname}`;
      trustBtn.addEventListener("click", () => {
        addDomainToAllowlist(parsedUrl.hostname);
        openDestination(url, openInNewTab);
      });

      const cancelBtn = document.createElement("button");
      cancelBtn.className = "btn-cancel";
      cancelBtn.type = "button";
      cancelBtn.textContent = "Cancel";
      cancelBtn.addEventListener("click", closePopup);

      const proceedBtn = document.createElement("button");
      proceedBtn.className = "btn-safe";
      proceedBtn.type = "button";
      proceedBtn.textContent = "Proceed";
      proceedBtn.addEventListener("click", () => {
        openDestination(url, openInNewTab);
      });

      actions.appendChild(trustBtn);
      actions.appendChild(cancelBtn);
      actions.appendChild(proceedBtn);
    } else {
      const cancelBtn = document.createElement("button");
      cancelBtn.className = "btn-cancel";
      cancelBtn.type = "button";
      cancelBtn.textContent = "Cancel";
      cancelBtn.addEventListener("click", closePopup);

      const retryBtn = document.createElement("button");
      retryBtn.className = "btn-primary";
      retryBtn.type = "button";
      retryBtn.textContent = "Retry Scan";
      retryBtn.addEventListener("click", () => {
        startScan(parsedUrl, openInNewTab, true);
      });

      actions.appendChild(cancelBtn);
      actions.appendChild(retryBtn);
    }

    card.appendChild(header);
    card.appendChild(heading);
    card.appendChild(urlBox);
    card.appendChild(scoreEl);
    card.appendChild(reasonsList);
    card.appendChild(recommendation);
    card.appendChild(disclaimer);
    if (riskLevel === "HIGH") {
      card.appendChild(guidanceContainer);
    }
    card.appendChild(actions);
  }

  function startScan(parsedUrl, openInNewTab, bypassCache = false) {
    const url = parsedUrl.href;
    const card = ensureOverlayShadow();
    const requestId = activeRequestId;
    renderLoading(card, url);

    chrome.runtime.sendMessage(
      { type: "SAFELINK_SCAN_URL", url, bypassCache },
      (response) => {
        if (requestId !== activeRequestId) {
          return;
        }

        if (chrome.runtime.lastError || !response) {
          renderResult(card, parsedUrl, openInNewTab, {
            risk_level: "UNABLE_TO_VERIFY",
            risk_score: 0.0,
            reasons: [
              chrome.runtime.lastError?.message ||
                "Extension background service did not respond.",
            ],
            scanned_url: url,
            recommendation:
              "Unable to verify this link right now. Retry the scan or cancel before opening.",
          });
          return;
        }

        renderResult(card, parsedUrl, openInNewTab, response);
      }
    );
  }

  document.addEventListener(
    "click",
    (event) => {
      if (!settings.enabled || event.defaultPrevented || event.button !== 0) {
        return;
      }

      const target = event.target;
      if (!(target instanceof Element)) {
        return;
      }

      if (target.closest(`#${OVERLAY_HOST_ID}`)) {
        return;
      }

      const anchor = target.closest("a[href]");
      if (!anchor) {
        return;
      }

      const parsedUrl = extractHttpUrl(anchor);
      if (!parsedUrl) {
        return;
      }

      if (isDomainAllowlisted(parsedUrl.hostname)) {
        return;
      }

      event.preventDefault();
      event.stopPropagation();

      const openInNewTab =
        anchor.target === "_blank" ||
        event.ctrlKey ||
        event.metaKey ||
        event.shiftKey;

      startScan(parsedUrl, openInNewTab, false);
    },
    true
  );

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && currentHost) {
      closePopup();
    }
  });
})();
