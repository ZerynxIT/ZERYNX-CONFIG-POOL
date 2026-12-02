import base64
import json
import subprocess
from unittest.mock import patch
import unittest
from engine.main import special_name_count, identity, rename_uri, URI_RE, probe

class EngineTests(unittest.TestCase):
    def test_special_name_thresholds(self):
        self.assertEqual(special_name_count(50), 15)
        self.assertEqual(special_name_count(69), 15)
        self.assertEqual(special_name_count(70), 40)
        self.assertEqual(special_name_count(99), 40)
        self.assertEqual(special_name_count(100), 55)
        self.assertEqual(special_name_count(200), 55)

    def test_dedup_ignores_display_fragment(self):
        a = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#one"
        b = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#two"
        self.assertEqual(identity(a), identity(b))

    def test_vmess_dedup_ignores_embedded_display_name(self):
        base = {
            "v": "2", "add": "example.com", "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0", "net": "tcp", "type": "none", "tls": "tls"
        }
        first = dict(base, ps="old-name")
        second = dict(base, ps="different-name")
        a = "vmess://" + base64.urlsafe_b64encode(json.dumps(first).encode()).decode().rstrip("=")
        b = "vmess://" + base64.urlsafe_b64encode(json.dumps(second).encode()).decode().rstrip("=")
        self.assertEqual(identity(a), identity(b))

    def test_name_replacement(self):
        uri = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#old"
        result = rename_uri(uri, "ZERYNX 🇩🇪-1")
        self.assertTrue(result.endswith("ZERYNX%20%F0%9F%87%A9%F0%9F%87%AA-1"))

    def test_uri_regex(self):
        self.assertTrue(URI_RE.fullmatch("vless://id@example.com:443?security=tls"))

    def test_html_escaped_uri_parameters_are_normalized(self):
        import html
        uri = "vless://id@example.com:443?security=tls&amp;type=ws"
        self.assertIn("&type=ws", html.unescape(uri))

    def test_invalid_configuration_has_separate_probe_status(self):
        with patch("engine.main.build_outbound", side_effect=ValueError("bad config")):
            self.assertEqual(probe("vless://broken", 7), (None, "invalid_config"))

    def test_probe_uses_fallback_endpoint_after_primary_failure(self):
        completed = [
            subprocess.CompletedProcess(args=["curl"], returncode=28, stdout="", stderr="timeout"),
            subprocess.CompletedProcess(args=["curl"], returncode=0, stdout="204", stderr=""),
        ]
        with (
            patch("engine.main.build_outbound", return_value={"type": "vless", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main.subprocess.run", side_effect=completed),
        ):
            popen.return_value.poll.return_value = None
            latency, outcome = probe(
                "vless://id@example.com:443", 7,
                ["https://primary.invalid/generate_204", "https://fallback.invalid/generate_204"]
            )
            self.assertIsNotNone(latency)
            self.assertEqual(outcome, "ok_fallback")

    def test_probe_timeout_is_not_reported_as_invalid_config(self):
        with patch("engine.main.build_outbound", return_value={"type": "vless", "tag": "proxy"}), \
             patch("engine.main.subprocess.Popen") as popen, \
             patch("engine.main.socket.create_connection"), \
             patch("engine.main.subprocess.run", side_effect=subprocess.TimeoutExpired("curl", 8)):
            popen.return_value.poll.return_value = None
            self.assertEqual(probe("vless://id@example.com:443", 7), (None, "timeout"))

if __name__ == "__main__":
    unittest.main()
