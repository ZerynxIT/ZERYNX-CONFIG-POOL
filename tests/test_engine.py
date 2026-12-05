import base64
import json
from unittest.mock import patch
import unittest

from engine.main import (
    special_name_count, identity, rename_uri, URI_RE,
    probe, summarize_rounds,
)


class EngineTests(unittest.TestCase):
    def test_pool_settings_enforce_subscription_quality_bounds(self):
        from engine.main import load_settings
        _, settings = load_settings()
        self.assertEqual(settings.get("min_pool"), 50)
        self.assertEqual(settings.get("max_pool"), 400)
        self.assertEqual(settings.get("max_latency_ms"), 2000)
        self.assertEqual(settings.get("max_timeout_attempts"), 1800)
        self.assertEqual(settings.get("previous_pool_timeout_attempts"), 150)
        self.assertEqual(settings.get("preflight_timeout_seconds"), 1.5)
        self.assertEqual(settings.get("probe_timeout_seconds"), 2.8)
        self.assertEqual(settings.get("preflight_workers"), 128)
        self.assertEqual(settings.get("max_preflight_candidates"), 10000)
        self.assertEqual(settings.get("max_deep_candidates_per_run"), 3000)
        self.assertEqual(settings.get("probe_rounds"), 3)
        self.assertEqual(settings.get("min_successful_rounds"), 2)
        self.assertGreaterEqual(settings.get("probe_timeout_seconds"), settings.get("max_latency_ms") / 1000)


    def test_candidate_intake_has_no_per_source_truncation(self):
        from engine.main import load_settings
        _, settings = load_settings()
        self.assertEqual(settings.get("max_candidates"), 0)  # zero means no global candidate truncation
        self.assertNotIn("per_source_candidate_cap", settings)

    def test_tcp_preflight_measures_handshake_latency(self):
        from engine.main import preflight_candidate
        with (
            patch("engine.main.build_outbound", return_value={
                "type": "vless", "server": "example.com", "server_port": 443
            }),
            patch("engine.main.socket.create_connection"),
            patch("engine.main.time.monotonic", side_effect=[10.0, 10.123]),
        ):
            latency, outcome = preflight_candidate("vless://id@example.com:443")
        self.assertEqual(latency, 123)
        self.assertEqual(outcome, "tcp_reachable")

    def test_udp_preflight_defers_to_real_proxy_probe(self):
        from engine.main import preflight_candidate
        with patch("engine.main.build_outbound", return_value={
            "type": "hysteria2", "server": "example.com", "server_port": 443
        }):
            self.assertEqual(preflight_candidate("hysteria2://pass@example.com:443"), (None, "udp_deferred"))

    def test_extract_clash_yaml_proxy_types(self):
        from engine.main import extract_configurations
        payload = """
proxies:
  - name: test-vless
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: example.com
  - name: test-trojan
    type: trojan
    server: example.org
    port: 443
    password: secret
    sni: example.org
    tls: true
proxy-groups:
  - name: AUTO
    type: url-test
    url: https://www.gstatic.com/generate_204
    proxies:
      - test-vless
"""
        links = extract_configurations(payload)
        self.assertEqual(len(links), 2)
        self.assertTrue(links[0].startswith("vless://"))
        self.assertTrue(links[1].startswith("trojan://"))

    def test_extract_base64_subscription(self):
        from engine.main import extract_configurations
        raw = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls"
        encoded = base64.b64encode(raw.encode()).decode()
        self.assertEqual(extract_configurations(encoded), [raw])


    def test_extract_hiddify_metadata_base64_subscription(self):
        from engine.main import extract_configurations
        raw = "trojan://secret@example.com:443?sni=example.com"
        encoded = base64.b64encode(raw.encode()).decode()
        feed = "#profile-title: ZERYNX\n#profile-update-interval: 1\n" + encoded
        self.assertEqual(extract_configurations(feed), [raw])

    def test_singbox_json_outbound_conversion(self):
        from engine.main import extract_configurations
        payload = json.dumps({"outbounds": [{
            "type": "vless", "tag": "node", "server": "example.com",
            "server_port": 443, "uuid": "11111111-1111-4111-8111-111111111111",
            "tls": {"enabled": True, "server_name": "example.com"}
        }]})
        links = extract_configurations(payload)
        self.assertEqual(len(links), 1)
        self.assertTrue(links[0].startswith("vless://"))

    def test_http_and_socks_protocols_are_buildable(self):
        from engine.main import build_outbound
        self.assertEqual(build_outbound("socks5://user:pass@example.com:1080")["type"], "socks")
        self.assertEqual(build_outbound("http://user:pass@example.com:8080")["type"], "http")

    def test_hysteria_and_anytls_protocols_are_buildable(self):
        from engine.main import build_outbound
        self.assertEqual(build_outbound("hysteria://token@example.com:443")["type"], "hysteria")
        self.assertEqual(build_outbound("anytls://secret@example.com:443")["type"], "anytls")


    def test_shadowtls_snell_and_ssh_protocols_are_buildable(self):
        from engine.main import build_outbound
        self.assertEqual(build_outbound("shadowtls://secret@example.com:443?version=3")["type"], "shadowtls")
        self.assertEqual(build_outbound("snell://secret@example.com:443?version=3")["type"], "snell")
        self.assertEqual(build_outbound("ssh://user:pass@example.com:22")["type"], "ssh")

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
            self.assertEqual(summary["latency_ms"], 100)
            self.assertEqual(summary["successful_rounds"], 3)
            self.assertEqual(outcome, "ok_3of3")
            self.assertEqual(curl_probe.call_count, 4)

    def test_three_of_five_successes_are_published_despite_two_timeouts(self):
        from engine.main import probe_detailed
        with (
            patch("engine.main.build_outbound", return_value={"type": "vless", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", side_effect=[
                (100, "ok"), (None, "timeout"), (90, "ok"),
                (None, "timeout"), (110, "ok"),
            ]) as curl_probe,
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "vless://id@example.com:443", 5,
                ["https://one.invalid/generate_204", "https://two.invalid/generate_204",
                 "https://three.invalid/generate_204"],
                rounds=5, required_successes=3,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary["successful_rounds"], 3)
            self.assertEqual(summary["latency_ms"], 100)
            self.assertEqual(outcome, "ok_3of5")
            self.assertEqual(curl_probe.call_count, 5)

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
            self.assertEqual(outcome, "preflight_no_response")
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
            self.assertEqual(outcome, "timeout")
            self.assertEqual(curl_probe.call_count, 2)



    def test_app_subscription_protocol_filtering(self):
        from engine.main import make_app_subscription
        selected = [
            "vless://id@example.com:443?security=tls",
            "hysteria2://pass@example.net:443",
            "anytls://pass@example.org:443",
            "ssh://root@example.io:22",
        ]
        npv = make_app_subscription(selected, "NPV-TUNNEL")
        v2box = make_app_subscription(selected, "V2BOX")
        v2rayng = make_app_subscription(selected, "V2RAYNG")
        self.assertEqual(len(npv), 3)
        self.assertEqual(len(v2box), 3)
        self.assertEqual(len(v2rayng), 2)
        self.assertTrue(all(URI_RE.fullmatch(uri) for uri in npv + v2box + v2rayng))


    def test_tcp_preflight_no_response_does_not_consume_ping_timeout_budget(self):
        from engine.main import probe_detailed, TimeoutBudget
        budget = TimeoutBudget(1)
        with (
            patch("engine.main.build_outbound", return_value={
                "type": "vless", "tag": "proxy", "server": "dead.example", "server_port": 443
            }),
            patch("engine.main.socket.create_connection", side_effect=TimeoutError("connect timed out")) as connect,
        ):
            _, first = probe_detailed(
                "vless://id@dead.example:443", 2.2, timeout_budget=budget
            )
            _, second = probe_detailed(
                "vless://id@dead.example:443", 2.2, timeout_budget=budget
            )
            self.assertEqual(first, "preflight_no_response")
            self.assertEqual(second, "preflight_no_response")
            self.assertEqual(budget.timeouts, 0)
            self.assertEqual(connect.call_count, 2)

    def test_timeout_budget_stops_after_limit(self):
        from engine.main import probe_detailed, TimeoutBudget
        budget = TimeoutBudget(1)
        with (
            patch("engine.main.build_outbound", return_value={"type": "hysteria2", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", return_value=(None, "timeout")) as curl_probe,
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "hysteria2://pass@example.com:443", 2.2,
                ["https://one.invalid/generate_204", "https://two.invalid/generate_204"],
                rounds=3, required_successes=2, timeout_budget=budget,
            )
            self.assertIsNone(summary)
            self.assertEqual(outcome, "timeout_budget_exhausted")
            self.assertEqual(budget.timeouts, 1)
            self.assertEqual(curl_probe.call_count, 1)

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
            self.assertEqual(outcome, "timeout")


    def test_timeout_only_fails_its_round_and_three_successes_pass(self):
        from engine.main import probe_detailed
        with (
            patch("engine.main.build_outbound", return_value={"type": "hysteria2", "tag": "proxy"}),
            patch("engine.main.subprocess.Popen") as popen,
            patch("engine.main.socket.create_connection"),
            patch("engine.main._curl_probe", side_effect=[
                (100, "ok"), (None, "timeout"), (80, "ok"),
                (None, "timeout"), (90, "ok"),
            ]) as curl_probe,
        ):
            popen.return_value.poll.return_value = None
            summary, outcome = probe_detailed(
                "hysteria2://pass@example.com:443", 1.8,
                ["https://one.invalid/generate_204", "https://two.invalid/generate_204",
                 "https://three.invalid/generate_204"],
                rounds=5, required_successes=3,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary["successful_rounds"], 3)
            self.assertEqual(outcome, "ok_3of5")
            self.assertEqual(curl_probe.call_count, 5)

    def test_source_catalog_has_at_least_100_enabled_unique_urls(self):
        from pathlib import Path
        catalog = json.loads((Path(__file__).resolve().parents[1] / "sources" / "sources.json").read_text())
        enabled = [source for source in catalog["sources"] if source.get("enabled")]
        self.assertGreaterEqual(len(enabled), 100)
        self.assertEqual(len({source["url"] for source in enabled}), len(enabled))



    def test_new_public_sources_are_enabled(self):
        from pathlib import Path
        catalog = json.loads((Path(__file__).resolve().parents[1] / "sources" / "sources.json").read_text())
        enabled_urls = {item["url"] for item in catalog["sources"] if item.get("enabled")}
        expected = [
            "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
            "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Iran.txt",
            "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Germany.txt",
            "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
            "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/merged.txt",
            "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/subs.txt",
            "https://raw.githubusercontent.com/looomix/Node-Configs/main/configs/protocols/AllProtocols.txt",
            "https://raw.githubusercontent.com/mohammadaz2/v2rayConfigsForYou/main/configs.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0001.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0002.txt",
            "https://raw.githubusercontent.com/ninjastrikers/nexus-nodes/main/configs/all.txt",
            "https://raw.githubusercontent.com/ninjastrikers/nexus-nodes/main/configs/light.txt",
            "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_Sub.txt",
            "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/Base64/Sub1_base64.txt",
            "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/Base64/Sub2_base64.txt",
        ]
        for url in expected:
            self.assertIn(url, enabled_urls)

    def test_barry_far_subscription_catalog_contains_all_57_upstream_files(self):
        from pathlib import Path
        catalog = json.loads((Path(__file__).resolve().parents[1] / "sources" / "sources.json").read_text())
        links = catalog.get("subscription_links", [])
        self.assertEqual(len(links), 57)
        self.assertEqual(len({item["url"] for item in links}), 57)
        self.assertTrue(any(item["url"].endswith("/All_Configs_Sub.txt") for item in links))
        self.assertTrue(any("/Base64/Sub34_base64.txt" in item["url"] for item in links))
        self.assertTrue(any("/Sub18.txt" in item["url"] for item in links))

    def test_barry_far_aggregate_feeds_and_embedded_collector_feeds_are_enabled(self):
        from pathlib import Path
        catalog = json.loads((Path(__file__).resolve().parents[1] / "sources" / "sources.json").read_text())
        enabled_urls = {item["url"] for item in catalog["sources"] if item.get("enabled")}
        self.assertIn("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_base64_Sub.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/app/sub.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub4.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/all.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/vless.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/hysteria2.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/q31r/Qode-free-v2ray-proxy/main/nodes_full.txt", enabled_urls)
        self.assertIn("https://raw.githubusercontent.com/q31r/Qode-free-v2ray-proxy/main/nodes_curated.txt", enabled_urls)
        for sub in (5, 6, 7):
            self.assertIn(f"https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub{sub}.txt", enabled_urls)
        for bad in ("batch_001.txt", "batch_003.txt", "batch_007.txt", "batch_008.txt", "batch_010.txt", "batch_011.txt", "batch_013.txt", "batch_014.txt", "batch_015.txt"):
            self.assertFalse(any(url.endswith(bad) for url in enabled_urls))
        self.assertNotIn("https://raw.githubusercontent.com/Everyday-VPN/Everyday-VPN/main/subscription/main.txt", enabled_urls)



if __name__ == "__main__":
    unittest.main()
