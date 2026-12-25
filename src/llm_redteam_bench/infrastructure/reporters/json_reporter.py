"""Structured JSON report renderer."""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
import json
from typing import Any


def _normalize(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return _normalize(asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _normalize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize(v) for v in obj]
    return obj


class JsonReporter:
    """Serializes CampaignReport, MultiTurnReport, or QuantizationDriftReport to JSON."""

    def render(self, report: object) -> str:
        if not is_dataclass(report) or isinstance(report, type):
            raise TypeError(f"JsonReporter expects a dataclass report, got {type(report).__name__}")
        return json.dumps(_normalize(report), indent=2, ensure_ascii=False)
