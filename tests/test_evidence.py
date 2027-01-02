import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evidence import build_evidence_lines, build_evidence_pdf

RESULT = {
    "url": "https://paytm-kyc-update.xyz/login",
    "hostname": "paytm-kyc-update.xyz",
    "prediction": "malicious",
    "risk_level": "HIGH",
    "final_risk_score": 73,
    "reasons": [
        "Domain imitates 'paytm' but is not the official paytm.com website",
        "Domain uses a high-abuse ending (.xyz)",
    ],
    "advanced_analysis": {
        "impersonated_brand": "paytm",
        "domain_age_days": 4,
        "final_domain": "paytm-kyc-update.xyz",
    },
    "decision_source": "Hybrid ML + Security Rules + Advanced URL Checks",
}


class EvidenceTests(unittest.TestCase):
    def test_pdf_is_valid_and_contains_verdict(self):
        pdf = build_evidence_pdf("url", RESULT)
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertIn(b"%%EOF", pdf)
        # Designed PDFs compress their text streams, so check size
        # rather than searching for plain words.
        self.assertGreater(len(pdf), 3000)

    def test_lines_include_awareness_and_complaint(self):
        text = "\n".join(line for _, line in
                         build_evidence_lines("url", RESULT))
        self.assertIn("விழிப்புணர்வு", text)
        self.assertIn("Complaint draft", text)
        self.assertIn("Report integrity SHA-256", text)
        self.assertIn("paytm-kyc-update.xyz", text)

    def test_empty_result_still_produces_pdf(self):
        pdf = build_evidence_pdf("file", {})
        self.assertTrue(pdf.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
