"""Shared 6-class behavior taxonomy for T15.

Keep all class IDs and label names here so every module (M1 -> M5)
uses the exact same mapping without typos.
"""

from __future__ import annotations

from enum import IntEnum
from numbers import Integral
from typing import Iterable


class BehaviorClass(IntEnum):
    """Fixed integer IDs for the 6 session behavior classes."""

    RECON_SCAN = 0
    BRUTE_FORCE = 1
    MALWARE_DELIVERY = 2
    AUTOMATED_BOT = 3
    HUMAN_INTERACTIVE = 4
    LLM_AGENT = 5


ID_TO_LABEL: dict[int, str] = {
    BehaviorClass.RECON_SCAN: "recon_scan",
    BehaviorClass.BRUTE_FORCE: "brute_force",
    BehaviorClass.MALWARE_DELIVERY: "malware_delivery",
    BehaviorClass.AUTOMATED_BOT: "automated_bot",
    BehaviorClass.HUMAN_INTERACTIVE: "human_interactive",
    BehaviorClass.LLM_AGENT: "llm_agent",
}

LABEL_TO_ID: dict[str, int] = {name: int(cid) for cid, name in ID_TO_LABEL.items()}

# Priority order when a single session matches multiple behaviors (high -> low):
# llm_agent (5) > malware_delivery (2) > human_interactive (4) > automated_bot (3) > brute_force (1) > recon_scan (0)
PRECEDENCE_ORDER: tuple[int, ...] = (
    int(BehaviorClass.LLM_AGENT),
    int(BehaviorClass.MALWARE_DELIVERY),
    int(BehaviorClass.HUMAN_INTERACTIVE),
    int(BehaviorClass.AUTOMATED_BOT),
    int(BehaviorClass.BRUTE_FORCE),
    int(BehaviorClass.RECON_SCAN),
)

ALL_CLASS_IDS: tuple[int, ...] = tuple(sorted(ID_TO_LABEL.keys()))
ALL_CLASS_NAMES: tuple[str, ...] = tuple(ID_TO_LABEL[cid] for cid in ALL_CLASS_IDS)


def label_to_id(label: str | int) -> int:
    """Convert a label name or class ID into a valid int ID in [0..5]."""
    # Integral also covers numpy ints coming from pandas
    if isinstance(label, Integral):
        if int(label) in ID_TO_LABEL:
            return int(label)
        raise ValueError(f"Invalid class ID: {label}. Expected one of {ALL_CLASS_IDS}.")

    normalized = label.strip().lower()
    if normalized in LABEL_TO_ID:
        return LABEL_TO_ID[normalized]
    raise ValueError(
        f"Invalid label name: '{label}'. Expected one of {ALL_CLASS_NAMES}."
    )


def id_to_label(class_id: int | str) -> str:
    """Convert a class ID (or label string) into its canonical snake_case name."""
    cid = label_to_id(class_id)
    return ID_TO_LABEL[cid]


def validate_label(label: str | int) -> bool:
    """Return True if the given ID or label name belongs to the 6 valid classes."""
    try:
        label_to_id(label)
        return True
    except ValueError:
        return False


def resolve_multi_labels(candidates: Iterable[str | int]) -> int:
    """Pick a single class ID using PRECEDENCE_ORDER when behaviors overlap.

    Example: brute_force (1) + malware_delivery (2) -> returns 2 (malware_delivery).
    """
    candidate_ids = {label_to_id(c) for c in candidates}
    if not candidate_ids:
        raise ValueError("Candidate label list cannot be empty.")

    for priority_id in PRECEDENCE_ORDER:
        if priority_id in candidate_ids:
            return priority_id

    raise RuntimeError(f"Could not resolve label from candidates: {candidate_ids}")
