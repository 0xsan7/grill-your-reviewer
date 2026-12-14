import unittest

from grill.leaderboard import cohort_key
from grill.report import data_mode_for
from grill.server import _lite


def summary(driver="fake", label="test-double/fake-reviewer#abc", corpus="corpus-v1", source="synthetic-inversion-v1"):
    return {"driver": driver, "config_label": label, "corpus_version": corpus,
            "data_source": source, "split": "public", "run_id": "r1",
            "metrics": {"selection_sha256": "d" * 64, "gate_score": 1.0}}


class TestDataModes(unittest.TestCase):
    def test_fake_reviewer_is_practice_regardless_of_data(self):
        m = data_mode_for(summary())
        self.assertEqual(m["id"], "practice")
        self.assertEqual(m["reviewer"], "simulated")
        self.assertEqual(m["data"], "synthetic")
        m2 = data_mode_for(summary(corpus="sevra-imported", source="SEVRA-BENCH"))
        self.assertEqual(m2["id"], "practice")
        self.assertEqual(m2["data"], "historical")

    def test_real_model_on_synthetic_is_benchmark(self):
        m = data_mode_for(summary(driver="api-model", label="model+prompt:gemini/gemini-2.5-pro#abc"))
        self.assertEqual(m["id"], "benchmark")
        self.assertEqual(m["reviewer"], "real")
        self.assertEqual(m["data"], "synthetic")

    def test_real_model_on_sevra_import_is_historical(self):
        m = data_mode_for(summary(driver="api-model", label="model+prompt:openai/gpt-5#abc",
                                  corpus="sevra-imported", source="SEVRA-BENCH (RedAI4Code/SEVRA)"))
        self.assertEqual(m["id"], "historical")
        self.assertEqual(m["data"], "historical")

    def test_synthetic_source_mentioning_sevra_is_not_historical(self):
        # Regression: synthetic cases carry the attribution string
        # "synthetic-inversion-v1 (own fixtures; SEVRA MIT import optional…)".
        # A substring match on "SEVRA" misclassified every fresh demo run.
        m = data_mode_for(summary(
            source="synthetic-inversion-v1 (own fixtures; SEVRA MIT import optional, see corpus/README.md)"))
        self.assertEqual(m["data"], "synthetic")
        self.assertEqual(m["id"], "practice")

    def test_live_source_is_reserved_mode(self):
        m = data_mode_for(summary(driver="webhook", label="webhook-driver", source="live:owner-repo"))
        self.assertEqual(m["id"], "live")
        self.assertEqual(m["data"], "live")

    def test_lite_exposes_data_mode_and_selection(self):
        lite = _lite(summary())
        self.assertEqual(lite["data_mode"]["id"], "practice")
        self.assertEqual(lite["metrics"]["selection_sha256"], "d" * 64)

    def test_cohorts_separate_simulated_from_real_on_same_selection(self):
        fake = summary()
        real = summary(driver="api-model", label="model+prompt:gemini/gemini-2.5-pro#abc")
        self.assertNotEqual(cohort_key(fake), cohort_key(real))
        self.assertIn("Practice", cohort_key(fake)[3])
        self.assertIn("Benchmark", cohort_key(real)[3])


if __name__ == "__main__":
    unittest.main()
