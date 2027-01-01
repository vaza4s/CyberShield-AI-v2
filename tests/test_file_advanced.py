import io
import os
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from file_advanced import advanced_file_analysis


def make_zip(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


class AdvancedFileTests(unittest.TestCase):
    def test_eicar_known_bad(self):
        points, reasons, details = advanced_file_analysis(EICAR, "eicar.txt")
        self.assertGreaterEqual(points, 60)
        self.assertIn("known_bad_hash", details)

    def test_clean_text_file(self):
        points, reasons, _ = advanced_file_analysis(
            b"Hello, this is a normal college note.", "notes.txt")
        self.assertEqual(points, 0)
        self.assertEqual(reasons, [])

    def test_rtlo_filename(self):
        points, reasons, details = advanced_file_analysis(
            b"MZ" + b"\x00" * 100, "invoice\u202egnp.exe")
        self.assertTrue(details.get("rtlo_filename"))
        self.assertGreaterEqual(points, 30)

    def test_embedded_brand_link(self):
        content = b"Your KYC is pending. Verify at https://paytm-kyc.xyz/login now"
        points, reasons, details = advanced_file_analysis(content, "notice.txt")
        # Must reach MEDIUM (>=40) on its own: the fake link is the attack.
        self.assertGreaterEqual(points, 40)
        self.assertTrue(details.get("suspicious_embedded_links"))

    def test_office_macro(self):
        content = make_zip({
            "[Content_Types].xml": "<Types/>",
            "word/document.xml": "<document/>",
            "word/vbaProject.bin": b"\x00\x01macro-code",
        })
        points, reasons, details = advanced_file_analysis(content, "report.docm")
        self.assertGreaterEqual(points, 30)
        self.assertTrue(details.get("macro_members"))

    def test_apk_dangerous_permissions(self):
        manifest = (
            "android.permission.READ_SMS\x00"
            "android.permission.BIND_ACCESSIBILITY_SERVICE\x00"
            "android.permission.INTERNET\x00"
        ).encode("utf-16-le")
        content = make_zip({
            "AndroidManifest.xml": manifest,
            "classes.dex": b"dex\n035\x00 sendTextMessage DexClassLoader",
        })
        points, reasons, details = advanced_file_analysis(content, "free-offer.apk")
        self.assertTrue(details.get("is_apk"))
        self.assertEqual(len(details.get("dangerous_permissions", [])), 2)
        self.assertGreaterEqual(points, 30)

    def test_nested_archive_hides_exe(self):
        inner = make_zip({"setup.exe": b"MZ" + b"\x00" * 50})
        content = make_zip({"photos.zip": inner, "readme.txt": "hi"})
        points, reasons, details = advanced_file_analysis(content, "photos.zip")
        self.assertGreaterEqual(points, 20)
        self.assertTrue(details.get("nested_dangerous_files"))

    def test_path_traversal_entry(self):
        content = make_zip({"../../evil.txt": "x", "ok.txt": "y"})
        points, reasons, details = advanced_file_analysis(content, "a.zip")
        self.assertTrue(details.get("path_traversal_entries"))
        self.assertGreaterEqual(points, 20)

    def test_polyglot_image_hides_exe(self):
        content = b"\xff\xd8\xff\xe0" + b"\x00" * 200 + b"MZ\x90\x00" + b"\x00" * 100
        points, reasons, details = advanced_file_analysis(content, "photo.jpg")
        self.assertGreaterEqual(points, 25)
        self.assertTrue(details.get("hidden_content"))

    def test_obfuscated_script(self):
        content = b"var x='" + b"QUJDREVGR0hJSg==" * 30 + b"'; eval(x);"
        points, reasons, _ = advanced_file_analysis(content, "run.js")
        self.assertGreaterEqual(points, 14)


class WiringTests(unittest.TestCase):
    def test_advanced_pass_is_inside_scan_file(self):
        main_path = os.path.join(os.path.dirname(__file__), "..", "main.py")
        with open(main_path) as handle:
            source = handle.read()
        scan_file_at = source.index('@app.post("/scan-file")')
        call_at = source.index("advanced_file_analysis(content, file_name)")
        self.assertGreater(call_at, scan_file_at)


if __name__ == "__main__":
    unittest.main()
