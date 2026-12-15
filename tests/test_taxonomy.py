"""Unit tests for src/common/taxonomy.py."""

import unittest

from src.common.taxonomy import (
    ALL_CLASS_IDS,
    ALL_CLASS_NAMES,
    PRECEDENCE_ORDER,
    BehaviorClass,
    id_to_label,
    label_to_id,
    resolve_multi_labels,
    validate_label,
)


class TestTaxonomy(unittest.TestCase):
    def test_six_classes_complete(self) -> None:
        self.assertEqual(ALL_CLASS_IDS, (0, 1, 2, 3, 4, 5))
        self.assertEqual(
            ALL_CLASS_NAMES,
            (
                "recon_scan",
                "brute_force",
                "malware_delivery",
                "automated_bot",
                "human_interactive",
                "llm_agent",
            ),
        )
        self.assertEqual(set(PRECEDENCE_ORDER), set(ALL_CLASS_IDS))

    def test_bidirectional_mapping(self) -> None:
        for cid in ALL_CLASS_IDS:
            name = id_to_label(cid)
            self.assertEqual(label_to_id(name), cid)
            self.assertEqual(label_to_id(name.upper()), cid)
            self.assertTrue(validate_label(cid))
            self.assertTrue(validate_label(name))

    def test_invalid_labels_rejected(self) -> None:
        self.assertFalse(validate_label(6))
        self.assertFalse(validate_label(-1))
        self.assertFalse(validate_label("ddos"))
        with self.assertRaises(ValueError):
            label_to_id("unknown_class")

    def test_numpy_ints_accepted(self) -> None:
        import numpy as np

        self.assertEqual(label_to_id(np.int64(2)), 2)
        self.assertEqual(id_to_label(np.int8(5)), "llm_agent")
        self.assertTrue(validate_label(np.int64(0)))

    def test_precedence_tie_breaking(self) -> None:
        # Brute-force + scripted bot + payload download -> malware_delivery wins
        self.assertEqual(
            resolve_multi_labels(["brute_force", "automated_bot", "malware_delivery"]),
            BehaviorClass.MALWARE_DELIVERY,
        )
        # Brute-force + scripted commands without payload download -> automated_bot wins
        self.assertEqual(
            resolve_multi_labels([1, 3]),
            BehaviorClass.AUTOMATED_BOT,
        )
        # Verified LLM agent session even if it downloads files -> keep llm_agent
        self.assertEqual(
            resolve_multi_labels(["malware_delivery", "llm_agent"]),
            BehaviorClass.LLM_AGENT,
        )
        # Recon + brute-force -> brute_force wins
        self.assertEqual(
            resolve_multi_labels(["recon_scan", "brute_force"]),
            BehaviorClass.BRUTE_FORCE,
        )


if __name__ == "__main__":
    unittest.main()
