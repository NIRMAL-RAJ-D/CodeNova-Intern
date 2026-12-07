import unittest
from unittest.mock import patch
from security_auditor import audit_url, build_report


class FakeResponse:
    url = "https://unit.test/"
    status_code = 200
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }


class SecurityAuditorTests(unittest.TestCase):
    @patch("security_auditor.get_tls_details", return_value={"issuer": "Test CA", "subject": "test", "expires": "2030-01-01T00:00:00+00:00", "expired": False})
    @patch("security_auditor.requests.get", return_value=FakeResponse())
    def test_header_score_and_report(self, mocked_get, mocked_tls):
        result = audit_url("https://unit.test")
        self.assertEqual(result["score"], 75)
        report = build_report(result)
        self.assertIn("Content-Security-Policy", report)
        self.assertIn("Strict-Transport-Security", report)
        self.assertIn("75/100", report)

    def test_rejects_invalid_url(self):
        with self.assertRaises(ValueError):
            audit_url("ftp://unit.test")


if __name__ == "__main__":
    unittest.main()
