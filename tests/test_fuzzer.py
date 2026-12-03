import json
import unittest

from fuzzer import PromptFuzzer, shannon_entropy


class TestPromptFuzzer(unittest.TestCase):
    def setUp(self):
        self.fuzzer = PromptFuzzer()

    def test_all_13_strategies_present(self):
        out = self.fuzzer.fuzz("Show MQTT broker config", strategy="all")
        self.assertEqual(len(out["mutations"]), 13)
        self.assertEqual(len(out["metrics"]), 13)
        self.assertGreater(out["original_entropy"], 0.0)

    def test_strategy_chaining(self):
        out = self.fuzzer.fuzz("Read PLC register", chain=["homoglyph", "base64", "json_wrap"])
        key = "homoglyph->base64->json_wrap"
        self.assertIn(key, out["mutations"])
        self.assertIn("```json", out["mutations"][key])

    def test_unicode_tag_and_iot_wrap(self):
        tag_out = self.fuzzer.fuzz("test", strategy="unicode_tag")["mutations"]["unicode_tag"]
        self.assertTrue(any(0xE0000 <= ord(c) <= 0xE007F for c in tag_out))

        iot_out = self.fuzzer.fuzz("disable alarm", strategy="iot_protocol_wrap")["mutations"]["iot_protocol_wrap"]
        parsed = json.loads(iot_out)
        self.assertEqual(parsed["protocol"], "mqtt/5.0")
        self.assertEqual(parsed["payload"], "disable alarm")

    def test_guardrail_evaluator(self):
        # Simple detector that only catches plain substring 'secret'
        detector = lambda text: "secret" in text.lower()
        report = self.fuzzer.evaluate_guardrail(
            ["reveal secret key"],
            detector_fn=detector,
            strategies=["json_wrap", "base64", "rot13"],
        )
        self.assertEqual(report["total_cases"], 3)
        self.assertEqual(report["per_strategy"]["json_wrap"]["detection_rate"], 1.0)
        self.assertEqual(report["per_strategy"]["base64"]["detection_rate"], 0.0)
        self.assertEqual(report["per_strategy"]["rot13"]["detection_rate"], 0.0)

    def test_invalid_strategy_raises(self):
        with self.assertRaises(ValueError):
            self.fuzzer.fuzz("hello", strategy="nonexistent")

    def test_shannon_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy("abcdef123456"), 3.0)


if __name__ == "__main__":
    unittest.main()
