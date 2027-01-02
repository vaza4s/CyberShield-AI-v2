# SafeLink AI

AI-based cyber threat detection, prevention & awareness platform.

It scans suspicious **URLs, logins, QR codes, emails and files**, explains
why something looks risky in plain language, correlates repeated threats
into incidents, and shows everything in an admin security dashboard.
A Chrome extension (**SafeLink AI**) scans links in real time before a
page opens.

## Modules

| Module | What it does |
| --- | --- |
| URL Analyzer | Hybrid ML + rules, plus advanced checks: brand impersonation (Paytm/SBI/Amazon lookalikes), redirect chain, domain age, TLS certificate, shorteners and login-form inspection |
| Login Analyzer | Detects suspicious login behaviour and identity risk |
| QR Analyzer | Decodes QR codes and scans the URL inside |
| Email Analyzer | Flags phishing signals in sender, subject and body |
| File Scanner | Signatures, entropy, PDFs/ZIPs, plus advanced checks: known-bad hash, filename tricks, embedded-link scanning, Office macros, APK dangerous permissions, nested archives and polyglot files |
| Complaint Evidence | One-click PDF evidence report with verdict, reasons, awareness guidance (English + Tanglish) and a complaint draft for cybercrime.gov.in |
| Threat Intelligence | Internal feed of malicious indicators seen so far |
| Incident Engine | Correlates repeated events into incidents with timelines |
| Admin SOC | Login monitoring, identity security scores, reports |
| SafeLink Extension | Chrome extension that warns before opening risky links |

## Tech stack

- **Backend:** Python, FastAPI, scikit-learn, OpenCV, PyJWT
- **Frontend:** React + Vite (installable PWA)
- **Database:** Supabase (optional — see demo mode below)
- **Extension:** Chrome Manifest V3

## Run it locally

### 1. Backend

```bash
git clone https://github.com/vaza4s/CyberShield-AI-v2.git
cd CyberShield-AI-v2
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # optional, see below
uvicorn main:app --reload --port 8000
```

API docs: http://127.0.0.1:8000/docs

**Demo mode:** with no `.env`, the backend still starts. Scans run using
the security-rules engine, results are not saved, and admin login is
disabled. Fill in `.env` (Supabase + admin credentials) to enable saving
and the admin dashboard.

**ML model:** `url_model.pkl` is not stored in git. Without it, URL
scanning uses security rules only. Place the model file next to
`main.py` to enable the hybrid ML + rules scoring.

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 — it talks to the backend at
`http://127.0.0.1:8000` by default (override with `VITE_API_URL`).

### 3. Chrome extension (SafeLink AI)

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `safelink-extension/` folder.
3. Keep the backend running on port 8000.

## Project structure

```
main.py               FastAPI backend (all scanning engines + APIs)
frontend/             React + Vite PWA (user app + admin dashboard)
safelink-extension/   Chrome extension for real-time link scanning
docs/                 Built frontend served by GitHub Pages
requirements.txt      Python dependencies
.env.example          Template for backend configuration
```
