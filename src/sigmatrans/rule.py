"""Load and represent a Sigma rule's logsource + detection."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Dict
import yaml


@dataclass
class SigmaRule:
    title: str
    logsource: Dict[str, str]
    detection: Dict[str, Any]   # named selections + "condition"
    level: str = "medium"

    @property
    def condition(self) -> str:
        return str(self.detection.get("condition", ""))

    def selections(self) -> Dict[str, Any]:
        return {k: v for k, v in self.detection.items() if k != "condition"}


def load_rule(text: str) -> SigmaRule:
    data = yaml.safe_load(text)
    return SigmaRule(
        title=data.get("title", "Untitled"),
        logsource=data.get("logsource", {}),
        detection=data.get("detection", {}),
        level=data.get("level", "medium"),
    )
