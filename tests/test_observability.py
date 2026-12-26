"""Structured logging, Prometheus metrics, health/readiness probes."""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from blurex.observability import (  # noqa: E402
    MetricsRegistry, StructuredLogger, health_payload, metrics_payload,
    readiness_payload, redact_text, redact_value)

FAKE_SECRET = "sk-" + "A" * 24  # shape only, not a real credential


class RedactionTests(unittest.TestCase):
    def test_sensitive_keys_and_nested_values(self):
        cleaned = redact_value({
            "agent_id": "agent-1",
            "api_key": FAKE_SECRET,
            "nested": {"password": "hunter2", "note": "fine"},
            "items": [{"authorization": "Bearer abcdefghijklmnop"}],
        })
        text = json.dumps(cleaned)
        self.assertNotIn(FAKE_SECRET, text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertEqual(cleaned["agent_id"], "agent-1")
        self.assertEqual(cleaned["nested"]["note"], "fine")

    def test_secret_shapes_in_free_text(self):
        self.assertNotIn(FAKE_SECRET,
                         redact_text(f"key was {FAKE_SECRET} ok"))
        self.assertNotIn("hunter2", redact_text("password=hunter2"))
        self.assertNotIn("s3cr3t",
                         redact_text("https://user:s3cr3t@example.test/x"))
        self.assertIn("normal log line", redact_text("normal log line"))


class StructuredLoggerTests(unittest.TestCase):
    def test_json_lines_with_redaction(self):
        stream = io.StringIO()
        logger = StructuredLogger(stream=stream, clock=lambda: 123.0)
        self.assertTrue(logger.info(
            "request_handled", agent_id="agent-1", api_key=FAKE_SECRET,
            detail=f"used {FAKE_SECRET}"))
        record = json.loads(stream.getvalue())
        self.assertEqual(record["event"], "request_handled")
        self.assertEqual(record["level"], "info")
        self.assertEqual(record["agent_id"], "agent-1")
        self.assertNotIn(FAKE_SECRET, stream.getvalue())

    def test_level_filter_and_broken_stream_never_raise(self):
        stream = io.StringIO()
        logger = StructuredLogger(stream=stream, min_level="warning")
        self.assertFalse(logger.info("quiet"))
        self.assertEqual(stream.getvalue(), "")

        class Broken:
            def write(self, _text):
                raise OSError("disk full")

            def flush(self):
                raise OSError("disk full")

        broken = StructuredLogger(stream=Broken())
        self.assertFalse(broken.error("boom"))  # swallowed, not raised
        self.assertEqual(broken.dropped, 1)


class MetricsTests(unittest.TestCase):
    def test_prometheus_text_shape_and_detection_rate(self):
        registry = MetricsRegistry()
        registry.record_request("GET", 200, duration_seconds=0.03)
        registry.record_request("POST", 403, duration_seconds=0.4)
        registry.record_request("GET", 200, duration_seconds=3.0)
        registry.record_block("waf_rule")
        registry.record_detection(True, "hostile")
        registry.record_detection(False, "clear")
        registry.record_detection(False, "clear")
        registry.record_detection(False, "clear")
        self.assertAlmostEqual(registry.detection_rate(), 0.25)
        text = registry.render_prometheus()
        self.assertIn("# TYPE blurex_requests_total counter", text)
        self.assertIn('blurex_requests_total{method="GET",'
                      'status_class="2xx"} 2', text)
        self.assertIn('blurex_blocks_total{reason="waf_rule"} 1', text)
        self.assertIn("blurex_detection_rate 0.250000", text)
        self.assertIn('blurex_request_latency_seconds_bucket{le="0.05"} 1',
                      text)
        self.assertIn('blurex_request_latency_seconds_bucket{le="+Inf"} 3',
                      text)
        self.assertIn("blurex_request_latency_seconds_count 3", text)

    def test_latency_buckets_are_cumulative(self):
        registry = MetricsRegistry()
        for duration in (0.001, 0.2, 20.0):
            registry.observe_latency(duration)
        text = registry.render_prometheus()
        self.assertIn('blurex_request_latency_seconds_bucket{le="0.005"} 1',
                      text)
        self.assertIn('blurex_request_latency_seconds_bucket{le="0.25"} 2',
                      text)
        self.assertIn('blurex_request_latency_seconds_bucket{le="+Inf"} 3',
                      text)
        registry.observe_latency(-1)          # ignored, never raises
        registry.observe_latency(float("nan"))
        self.assertIn("blurex_request_latency_seconds_count 3",
                      registry.render_prometheus())

    def test_label_cardinality_capped_and_secrets_not_labels(self):
        registry = MetricsRegistry(max_series_per_metric=8)
        for i in range(50):
            registry.record_block(f"reason-{i}")
        registry.record_block(FAKE_SECRET)
        text = registry.render_prometheus()
        block_lines = [line for line in text.splitlines()
                       if line.startswith("blurex_blocks_total{")]
        self.assertLessEqual(len(block_lines), 9)  # cap + overflow series
        self.assertNotIn(FAKE_SECRET, text)

    def test_metrics_payload_content_type(self):
        status, content_type, body = metrics_payload(MetricsRegistry())
        self.assertEqual(status, 200)
        self.assertIn("text/plain", content_type)
        self.assertIn("blurex_requests_total", body)


class ProbeTests(unittest.TestCase):
    def test_health_discloses_status_only(self):
        status, payload = health_payload()
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"status": "ok"})

    def test_readiness_booleans_only_no_config_or_errors(self):
        status, payload = readiness_payload({
            "store": True, "feed": lambda: True})
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ready")

        def explode():
            raise RuntimeError("connection string with secret inside")

        status, payload = readiness_payload(
            {"store": True, "feed": explode})
        self.assertEqual(status, 503)
        self.assertEqual(payload["checks"], {"store": True,
                                             "feed": False})
        self.assertNotIn("secret", json.dumps(payload))

    def test_readiness_without_checks_is_ready(self):
        status, payload = readiness_payload()
        self.assertEqual((status, payload["status"]), (200, "ready"))


if __name__ == "__main__":
    unittest.main()
