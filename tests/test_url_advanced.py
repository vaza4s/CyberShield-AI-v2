import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from url_advanced import (
    advanced_url_analysis,
    check_brand_impersonation,
    check_login_form,
    pure_url_checks,
    registrable_domain,
)


class BrandImpersonationTests(unittest.TestCase):
    def test_official_domain_is_clean(self):
        points, reason, _ = check_brand_impersonation("www.paytm.com")
        self.assertEqual(points, 0)
        self.assertIsNone(reason)

    def test_brand_inside_fake_domain(self):
        points, reason, brand = check_brand_impersonation("paytm-secure-login.xyz")
        self.assertGreaterEqual(points, 30)
        self.assertEqual(brand, "paytm")
        self.assertIn("paytm.com", reason)

    def test_homoglyph_lookalike(self):
        points, _, brand = check_brand_impersonation("amaz0n.in")
        self.assertGreaterEqual(points, 30)
        self.assertEqual(brand, "amazon")

    def test_brand_in_subdomain_only(self):
        points, reason, brand = check_brand_impersonation("sbi.verify-account.top")
        self.assertGreaterEqual(points, 30)
        self.assertEqual(brand, "sbi")

    def test_unrelated_domain_is_clean(self):
        points, reason, _ = check_brand_impersonation("nationalcollege.ac.in")
        self.assertEqual(points, 0)
        self.assertIsNone(reason)


class PureCheckTests(unittest.TestCase):
    def test_registrable_domain_two_part_suffix(self):
        self.assertEqual(
            registrable_domain("login.sbi.co.in"), "sbi.co.in")
        self.assertEqual(
            registrable_domain("a.b.example.com"), "example.com")

    def test_shortener_flagged(self):
        points, reasons, details = pure_url_checks("https://bit.ly/abc123")
        self.assertGreater(points, 0)
        self.assertTrue(details["url_shortener"])

    def test_open_redirect_parameter(self):
        points, reasons, details = pure_url_checks(
            "https://example.com/go?url=https://evil-site.xyz/login")
        self.assertGreaterEqual(points, 15)
        self.assertEqual(details["redirect_parameter_target"], "evil-site.xyz")

    def test_embedded_credentials(self):
        points, _, _ = pure_url_checks("https://google.com@evil-site.xyz/")
        self.assertGreaterEqual(points, 15)

    def test_clean_url_scores_low(self):
        points, reasons, _ = pure_url_checks("https://www.wikipedia.org/wiki/India")
        self.assertEqual(points, 0)
        self.assertEqual(reasons, [])


class LoginFormTests(unittest.TestCase):
    def test_password_and_otp(self):
        html = b'<form><input type="password">Enter OTP</form>'
        points, reasons, details = check_login_form(html, "https://x.xyz/login")
        self.assertTrue(details["password_field"])
        self.assertTrue(details["otp_mention"])
        self.assertGreater(points, 0)

    def test_form_posts_to_other_domain(self):
        html = b'<form action="https://collector.evil.xyz/save"></form>'
        points, _, details = check_login_form(html, "https://bank-login.xyz/")
        self.assertEqual(details["form_action_domain"], "collector.evil.xyz")
        self.assertGreaterEqual(points, 20)


class AdvancedAnalysisOfflineTests(unittest.TestCase):
    def test_offline_mode_still_catches_impersonation(self):
        points, reasons, details = advanced_url_analysis(
            "https://paytm-kyc-update.xyz/login", network=False)
        self.assertGreaterEqual(points, 40)
        self.assertFalse(details["network_checked"])
        self.assertTrue(any("paytm" in r for r in reasons))


if __name__ == "__main__":
    unittest.main()
