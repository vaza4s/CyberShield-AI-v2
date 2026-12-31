const toggleBtn = document.getElementById("toggleBtn");
const addForm = document.getElementById("addForm");
const domainInput = document.getElementById("domainInput");
const allowlistEl = document.getElementById("allowlist");
const emptyMsg = document.getElementById("emptyMsg");

let enabled = true;
let allowlist = [];

function render() {
  toggleBtn.textContent = enabled ? "ON" : "OFF";
  toggleBtn.className = `toggle-btn ${enabled ? "on" : "off"}`;

  allowlistEl.textContent = "";
  emptyMsg.style.display = allowlist.length === 0 ? "block" : "none";

  for (const domain of allowlist) {
    const li = document.createElement("li");

    const label = document.createElement("span");
    label.textContent = domain;

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn-remove";
    removeBtn.textContent = "Remove";
    removeBtn.addEventListener("click", () => {
      allowlist = allowlist.filter((item) => item !== domain);
      chrome.storage.local.set({ safelinkAllowlist: allowlist }, render);
    });

    li.appendChild(label);
    li.appendChild(removeBtn);
    allowlistEl.appendChild(li);
  }
}

chrome.storage.local.get(
  { safelinkEnabled: true, safelinkAllowlist: [] },
  (items) => {
    enabled = items.safelinkEnabled !== false;
    allowlist = Array.isArray(items.safelinkAllowlist)
      ? items.safelinkAllowlist
      : [];
    render();
  }
);

toggleBtn.addEventListener("click", () => {
  enabled = !enabled;
  chrome.storage.local.set({ safelinkEnabled: enabled }, render);
});

addForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const raw = domainInput.value.trim().toLowerCase();
  const cleaned = raw.replace(/^https?:\/\//, "").split("/")[0];
  if (!cleaned || !cleaned.includes(".")) {
    return;
  }
  if (!allowlist.includes(cleaned)) {
    allowlist = [...allowlist, cleaned];
    chrome.storage.local.set({ safelinkAllowlist: allowlist }, render);
  }
  domainInput.value = "";
});
