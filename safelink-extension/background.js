importScripts("config.js");

const scanCache = new Map();

function buildUnableToVerify(url, reason) {
  return {
    status: "error",
    risk_level: "UNABLE_TO_VERIFY",
    risk_score: 0.0,
    reasons: [reason],
    scanned_url: url,
    recommendation:
      "Unable to verify this link right now. Retry the scan or cancel before opening.",
  };
}

function getCachedScan(url) {
  const entry = scanCache.get(url);
  if (!entry) {
    return null;
  }
  if (Date.now() > entry.expiresAt) {
    scanCache.delete(url);
    return null;
  }
  return { ...entry.data, cached: true };
}

function setCachedScan(url, data) {
  if (!data || data.status !== "ok" || data.risk_level === "UNABLE_TO_VERIFY") {
    return;
  }
  scanCache.set(url, {
    data,
    expiresAt: Date.now() + SAFELINK_CONFIG.CACHE_TTL_MS,
  });
}

async function scanUrlWithBackend(url, bypassCache = false) {
  if (!bypassCache) {
    const cached = getCachedScan(url);
    if (cached) {
      return cached;
    }
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(
    () => controller.abort(),
    SAFELINK_CONFIG.REQUEST_TIMEOUT_MS
  );

  try {
    const response = await fetch(`${SAFELINK_CONFIG.API_BASE_URL}/scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url }),
      signal: controller.signal,
    });

    let data = null;
    try {
      data = await response.json();
    } catch (_parseError) {
      return buildUnableToVerify(url, "Invalid response received from backend.");
    }

    if (!data || !data.risk_level) {
      return buildUnableToVerify(url, "Incomplete scan result from backend.");
    }

    if (!response.ok && data.risk_level !== "UNABLE_TO_VERIFY") {
      return buildUnableToVerify(
        url,
        data.message || `Backend returned HTTP ${response.status}.`
      );
    }

    setCachedScan(url, data);
    return data;
  } catch (error) {
    if (error && error.name === "AbortError") {
      return buildUnableToVerify(url, "Scan timed out while contacting the backend.");
    }
    return buildUnableToVerify(
      url,
      "Could not reach the SafeLink AI backend. Is the server running?"
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.type !== "SAFELINK_SCAN_URL") {
    return false;
  }

  scanUrlWithBackend(message.url, Boolean(message.bypassCache))
    .then((result) => sendResponse(result))
    .catch(() =>
      sendResponse(
        buildUnableToVerify(message.url, "Unexpected error while scanning link.")
      )
    );

  return true;
});
