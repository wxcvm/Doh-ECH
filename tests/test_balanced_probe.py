import importlib.util
import io
import json
import sys
import pathlib
import struct
import unittest
from unittest.mock import patch
from email.message import Message

spec = importlib.util.spec_from_file_location("probe", pathlib.Path(__file__).resolve().parents[1] / "scripts/balanced-probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class Reply(io.BytesIO):
    def __init__(self, data, content_type="application/dns-message"):
        super().__init__(data)
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self.headers["X-Cache"] = "INTERNATIONAL_HIT"
        self.headers["X-DNS-Route"] = "international"


class ProbeTests(unittest.TestCase):
    def test_outcome_counts_keep_endpoints_and_failure_types_separate(self):
        rows = [
            {"type": 1, "endpoint": "target", "outcome": "noerror"},
            {"type": 28, "endpoint": "target", "outcome": "nodata"},
            {"type": 65, "endpoint": "target", "http_status": 429,
             "error": "private diagnostic"},
            {"type": 1, "endpoint": "baseline", "outcome": "servfail"},
            {"type": 28, "endpoint": "baseline", "outcome": "dns_error", "rcode_low4": 5},
            {"type": 65, "endpoint": "baseline", "error": "private diagnostic"},
            {"type": "doh_https", "endpoint": "baseline", "http_status": 503},
        ]
        with patch("sys.stderr", new_callable=io.StringIO) as out:
            probe.report_dns_outcomes(rows)
        log = out.getvalue()
        self.assertNotIn("private diagnostic", log)
        self.assertEqual(json.loads(log.removeprefix("DoH outcome counts: ")), {
            "target": {"noerror": 1, "nodata": 1, "http_429": 1},
            "baseline": {"servfail": 1, "dns_error_5": 1, "transport_or_parse_error": 1},
        })

    def test_outcome_counts_default_endpoint_and_unknown(self):
        with patch("sys.stderr", new_callable=io.StringIO) as out:
            probe.report_dns_outcomes([{"type": 1}, {"type": 65, "outcome": "nodata"}])
        self.assertEqual(json.loads(out.getvalue().removeprefix("DoH outcome counts: ")),
                         {"target": {"unknown": 1, "nodata": 1}})

    def test_custom_hosts_without_network(self):
        argv = ["probe", "--url", "https://example.com/ech", "--rounds", "1",
                "--hosts", "www.jd.com, www.cloudflare.com."]
        with patch.object(sys, "argv", argv), \
             patch.object(probe, "dns_probe", return_value={"ms": 1, "rcode_low4": 0}) as dns, \
             patch.object(probe, "https_probe", return_value={"tls_ms": 1}), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            probe.main()
        rows = json.loads(out.getvalue())["samples"]
        self.assertEqual({r["host"] for r in rows}, {"www.jd.com", "www.cloudflare.com"})
        self.assertEqual(dns.call_count, 6)

    def test_interleaved_baseline_preserves_target_address_and_default(self):
        argv = ["probe", "--url", "https://target.example/ech", "--baseline-url",
                "https://baseline.example/dns-query", "--hosts", "www.jd.com",
                "--rounds", "2", "--dns-only", "--doh-connect"]
        def fake_dns(url, host, kind, timeout, method):
            return {"ms": 1, "rcode_low4": 0,
                    "addresses": ["203.0.113.1"] if url.startswith("https://target") and kind == 1 else
                                 ["198.51.100.2"] if kind == 1 else []}
        with patch.object(sys, "argv", argv), \
             patch.object(probe, "dns_probe", side_effect=fake_dns) as dns, \
             patch.object(probe, "https_probe", side_effect=AssertionError("website probe called")), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            probe.main()
        rows = json.loads(out.getvalue())["samples"]
        self.assertEqual(dns.call_count, 12)
        self.assertEqual([r["endpoint"] for r in rows],
                         ["target", "baseline", "baseline", "target"] * 3)
        self.assertEqual({r["host"] for r in rows}, {"www.jd.com"})

    def test_doh_connect_compares_both_endpoints(self):
        argv = ["probe", "--url", "https://target.example/ech", "--baseline-url",
                "https://baseline.example/dns-query", "--hosts", "www.jd.com",
                "--rounds", "1", "--doh-connect"]
        def fake_dns(url, host, kind, timeout, method):
            addresses = {
                ("https://target.example/ech", 1): ["203.0.113.1"],
                ("https://baseline.example/dns-query", 1): ["198.51.100.2"],
                ("https://baseline.example/dns-query", 28): ["2001:db8::2"],
            }
            return {"addresses": addresses.get((url, kind), [])}
        with patch.object(sys, "argv", argv), \
             patch.object(probe, "dns_probe", side_effect=fake_dns), \
             patch.object(probe, "https_probe", return_value={"tls_ms": 1}) as https, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            probe.main()
        rows = json.loads(out.getvalue())["samples"]
        self.assertEqual({(r["endpoint"], r["family"], r["address"])
                          for r in rows if r["type"] == "doh_https"},
                         {("target", 1, "203.0.113.1"),
                          ("baseline", 1, "198.51.100.2"),
                          ("baseline", 28, "2001:db8::2")})
        self.assertEqual(https.call_count, 4)

    def test_reject_non_https_baseline(self):
        with patch.object(sys, "argv", ["probe", "--url", "https://example.com/ech",
                                        "--baseline-url", "http://insecure.example/dns-query"]):
            with self.assertRaises(SystemExit) as error:
                probe.main()
        self.assertEqual(error.exception.code, 2)

    def test_dns_only_skips_website_connections(self):
        argv = ["probe", "--url", "https://example.com/ech", "--rounds", "2",
                "--hosts", "www.jd.com", "--dns-only", "--doh-connect"]
        with patch.object(sys, "argv", argv), \
             patch.object(probe, "dns_probe", return_value={"ms": 1, "rcode_low4": 0}) as dns, \
             patch.object(probe, "https_probe", side_effect=AssertionError("website probe called")), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            probe.main()
        rows = json.loads(out.getvalue())["samples"]
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(isinstance(row["type"], int) for row in rows))
        self.assertEqual(dns.call_count, 6)

    def test_reject_invalid_custom_host(self):
        with patch.object(sys, "argv", ["probe", "--url", "https://example.com/ech",
                                         "--hosts", "valid.example,invalid_domain"]):
            with self.assertRaises(SystemExit) as error:
                probe.main()
        self.assertEqual(error.exception.code, 2)

    def test_query(self):
        for kind in (1, 28, 65):
            packet = probe.query("example.com", kind)
            self.assertEqual(struct.unpack("!5H", packet[2:12]), (256, 1, 0, 0, 0))
            self.assertEqual(packet[12:], b"\x07example\x03com\x00" + struct.pack("!HH", kind, 1))

    def test_explicit_user_agent_for_get_and_post(self):
        def respond(req, timeout):
            self.assertEqual(req.get_header("User-agent"), "Doh-ECH-DoH-Probe/1.0")
            if req.data is None:
                encoded = probe.urllib.parse.parse_qs(probe.urllib.parse.urlsplit(req.full_url).query)["dns"][0]
                packet = probe.base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            else:
                packet = req.data
            return Reply(packet[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + packet[12:])

        with patch.object(probe.urllib.request, "urlopen", side_effect=respond):
            for method in ("POST", "GET"):
                result = probe.dns_probe("https://example.com/ech?enhance=balanced", "example.com", 1, 1, method)
                self.assertEqual(result["rcode_low4"], 0)
                self.assertEqual(result["outcome"], "nodata")

    def test_response(self):
        def respond(req, timeout):
            packet = req.data
            return Reply(packet[:2] + struct.pack("!5H", 0x8383, 1, 0, 0, 0) + packet[12:])
        with patch.object(probe.urllib.request, "urlopen", side_effect=respond):
            result = probe.dns_probe("https://example.com/ech", "example.com", 65, 1)
        self.assertEqual(result["rcode_low4"], 3)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["cache"], "INTERNATIONAL_HIT")
        self.assertEqual(result["route"], "international")
        self.assertEqual(result["outcome"], "truncated")

    def test_dns_error_is_not_reported_as_success(self):
        for flags, expected in ((0x8182, "servfail"), (0x8183, "nxdomain"),
                                (0x8181, "dns_error"), (0x8380, "truncated")):
            def respond(req, timeout):
                packet = req.data
                return Reply(packet[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + packet[12:])
            with patch.object(probe.urllib.request, "urlopen", side_effect=respond):
                result = probe.dns_probe("https://example.com/ech", "example.com", 1, 1)
            self.assertEqual(result["outcome"], expected)
            self.assertEqual(result["addresses"], [])

    def test_reject_non_query_opcode_even_with_matching_question(self):
        def respond(req, timeout):
            packet = req.data
            # Opcode=2 is not a standard query response.
            return Reply(packet[:2] + struct.pack("!5H", 0x9180, 1, 0, 0, 0) + packet[12:])
        with patch.object(probe.urllib.request, "urlopen", side_effect=respond):
            result = probe.measure(probe.dns_probe, "https://example.com/ech", "example.com", 1, 1)
        self.assertIn("error", result)

    def test_missing_route_and_cache_are_unknown(self):
        def respond(req, timeout):
            packet = req.data
            reply = Reply(packet[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + packet[12:])
            del reply.headers["X-Cache"]
            del reply.headers["X-DNS-Route"]
            return reply
        with patch.object(probe.urllib.request, "urlopen", side_effect=respond):
            result = probe.dns_probe("https://example.com/ech", "example.com", 1, 1)
        self.assertIsNone(result["cache"])
        self.assertIsNone(result["route"])
        self.assertEqual(result["outcome"], "nodata")

    def test_addresses(self):
        for kind, raw, expected in ((1, bytes([203, 0, 113, 7]), "203.0.113.7"),
                                    (28, bytes.fromhex("20010db8000000000000000000000001"), "2001:db8::1")):
            def respond(req, timeout):
                packet = req.data
                rr = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(raw)) + raw
                return Reply(packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:] + rr)
            with patch.object(probe.urllib.request, "urlopen", side_effect=respond):
                result = probe.dns_probe("https://example.com/ech", "example.com", kind, 1)
            self.assertEqual(result["addresses"], [expected])
            self.assertEqual(result["outcome"], "noerror")
        with self.assertRaises(ValueError):
            probe.answer_addresses(b"\xc0", 0, 1, 1)
        with self.assertRaisesRegex(ValueError, "truncated DNS compression pointer"):
            probe.answer_addresses(b"\x00\xc0", 1, 1, 1)
        with self.assertRaisesRegex(ValueError, "truncated DNS label"):
            probe.answer_addresses(b"\x03ab", 0, 1, 1)

    def test_invalid_response(self):
        for reply in (Reply(b"short"), Reply(b"short", "text/html")):
            with patch.object(probe.urllib.request, "urlopen", return_value=reply):
                result = probe.measure(probe.dns_probe, "https://example.com/ech", "example.com", 1, 1)
            self.assertIn("error", result)

    def test_https_probe_reports_http_status_without_conflating_ttfb(self):
        class FakeTLS:
            def __init__(self, reply):
                self.reply = iter(reply)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def sendall(self, data):
                self.sent = data
            def recv(self, count):
                try:
                    return bytes([next(self.reply)])
                except StopIteration:
                    return b""
            def getpeername(self):
                return ("203.0.113.7", 443)
        class FakeRaw:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
        class FakeContext:
            def __init__(self, reply):
                self.reply = reply
            def wrap_socket(self, raw, server_hostname):
                self.hostname = server_hostname
                return FakeTLS(self.reply)
        for line, expected in ((b"HTTP/1.1 200 OK\r\n", 200),
                               (b"HTTP/1.1 503 Unavailable\r\n", 503)):
            with patch.object(probe.socket, "create_connection", return_value=FakeRaw()), \
                 patch.object(probe.ssl, "create_default_context", return_value=FakeContext(line)):
                result = probe.https_probe("example.com", 1)
            self.assertEqual(result["http_status"], expected)
            self.assertIn("ttfb_after_tls_ms", result)
        with patch.object(probe.socket, "create_connection", return_value=FakeRaw()), \
             patch.object(probe.ssl, "create_default_context", return_value=FakeContext(b"BAD\r\n")):
            self.assertIn("error", probe.measure(probe.https_probe, "example.com", 1))

    def test_timeout(self):
        with patch.object(probe.urllib.request, "urlopen", side_effect=TimeoutError("timeout")):
            self.assertEqual(probe.measure(probe.dns_probe, "https://example.com/ech", "example.com", 1, 1), {"error": "timeout"})


# Include global analytics regression tests in the existing benchmark CI job.
_summary_spec = importlib.util.spec_from_file_location(
    "global_summary_tests", pathlib.Path(__file__).resolve().parents[1] / "scripts" / "test-global-dns-summary.py")
_summary_tests = importlib.util.module_from_spec(_summary_spec)
_summary_spec.loader.exec_module(_summary_tests)
SummaryTests = _summary_tests.SummaryTests

if __name__ == "__main__":
    unittest.main()
