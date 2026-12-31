// Single place to configure the SafeLink AI backend URL.
// Switch between localhost, ngrok, or a deployed URL by changing API_BASE_URL.
const SAFELINK_CONFIG = {
  API_BASE_URL: "http://127.0.0.1:8000",
  REQUEST_TIMEOUT_MS: 6000,
  CACHE_TTL_MS: 5 * 60 * 1000,
};
