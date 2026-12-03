import base64
import json
from unittest.mock import patch
import unittest

from engine.main import (
    special_name_count, identity, rename_uri, URI_RE,
    probe, summarize_rounds,
)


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

    def test_summarize_rounds_uses_median_and_jitter(self):
        summary = summarize_rounds([100, 300, 200], required_successes=2)
        self.assertEqual(summary["latency_ms"], 200)
        self.assertEqual(summary["successful_rounds"], 3)
        self.assertEqual(summary["jitter_ms"], 200)

    def test_summarize_rounds_requires_minimum_successes(self):
        self.assertIsNone(summarize_rounds([100, None, None], required_successes=2))

    def test_invalid_configuration_has_separate_probe_status(self):
        with patch("engine.main.build_outbound", side_effect=ValueError("bad config")):
            self.assertEqual(probe("vless://broken", 5), (None, "invalid_config"))

    def test_probe_uses_fallback_and_three_independent_rounds(self):
        from engine.main import probe_detailed
        results = [
            (None, "unreachable"), (120, "ok"),
            (100, "ok"),
            (80, "ok"),
        ]
        with (
            patch("engine.main.build_outbound", return_value={"type": "vless", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", side_effect=results) as curl_probe,
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "vless://id@example.com:443", 5,
                ["https://one.invalid/generate_204", "https://two.invalid/generate_204"],
                rounds=3, required_successes=2,
            )
            self.assertEqual(summary["latency_ms"], 110)
            self.assertEqual(summary["successful_rounds"], 2)
            self.assertEqual(outcome, "ok_2of3")
            self.assertEqual(curl_probe.call_count, 3)

    def test_probe_timeout_does_not_stack_a_fallback_timeout(self):
        from engine.main import probe_detailed
        with (
            patch("engine.main.build_outbound", return_value={"type": "vless", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", side_effect=[
                (None, "timeout"), (100, "ok"), (80, "ok")
            ]) as curl_probe,
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "vless://id@example.com:443", 5,
                ["https://one.invalid/generate_204", "https://two.invalid/generate_204",
                 "https://three.invalid/generate_204"],
                rounds=3, required_successes=2,
            )
            self.assertEqual(summary["latency_ms"], 90)
            self.assertEqual(summary["successful_rounds"], 2)
            self.assertEqual(outcome, "ok_2of3")
            self.assertEqual(curl_probe.call_count, 3)

    def test_tcp_preflight_rejects_dead_endpoint_before_sing_box(self):
        from engine.main import probe_detailed
        with (
            patch("engine.main.build_outbound", return_value={
                "type": "vless", "tag": "proxy", "server": "dead.example", "server_port": 443
            }),
            patch("engine.main.socket.create_connection", side_effect=TimeoutError("connect timed out")),
            patch("engine.main.subprocess.Popen") as popen,
        ):
            summary, outcome = probe_detailed(
                "vless://id@dead.example:443", 2.2,
                ["https://one.invalid/generate_204"], rounds=3, required_successes=2,
            )
            self.assertIsNone(summary)
            self.assertEqual(outcome, "preflight_no_connect")
            popen.assert_not_called()

    def test_probe_stops_after_two_failed_rounds_when_two_successes_are_required(self):
        from engine.main import probe_detailed
        with (
            patch("engine.main.build_outbound", return_value={"type": "hysteria2", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", side_effect=[
                (None, "timeout"), (None, "timeout"), (90, "ok")
            ]) as curl_probe,
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "hysteria2://pass@example.com:443", 2.2,
                ["https://one.invalid/generate_204", "https://two.invalid/generate_204",
                 "https://three.invalid/generate_204"],
                rounds=3, required_successes=2,
            )
            self.assertIsNone(summary)
            self.assertEqual(outcome, "unstable")
            self.assertEqual(curl_probe.call_count, 2)

    def test_probe_rejects_unstable_node(self):
        from engine.main import probe_detailed
        with (
            patch("engine.main.build_outbound", return_value={"type": "vless", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", return_value=(None, "timeout")),
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "vless://id@example.com:443", 5,
                ["https://one.invalid/generate_204"],
                rounds=3, required_successes=2,
            )
            self.assertIsNone(summary)
            self.assertEqual(outcome, "unstable")


if __name__ == "__main__":
    unittest.main()
