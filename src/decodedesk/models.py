"""Shared data models for DecodeDesk."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class XORCandidate:
    key: int
    output: str
    entropy: float
    printable: float
    english: float
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": f"0x{self.key:02x}",
            "key_decimal": self.key,
            "output": self.output,
            "entropy": round(self.entropy, 4),
            "printable_ratio": round(self.printable, 4),
            "english_likeness": round(self.english, 4),
            "confidence": round(self.confidence, 4),
        }


@dataclass
class Candidate:
    transform: str
    label: str
    data: bytes
    confidence: float
    detail: str = ""
    stop_after: bool = False
    xor_candidates: list[XORCandidate] = field(default_factory=list)
    powershell: dict[str, Any] | None = None
    consumed_b64: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class IOC:
    type: str
    value: str
    layers: list[str] = field(default_factory=list)
    first_seen: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "value": self.value, "layers": list(self.layers)}


@dataclass
class Node:
    id: str
    depth: int
    transform: str
    label: str
    detail: str
    data: bytes
    output: str
    output_encoding: str
    entropy: float
    printable_ratio: float
    english_likeness: float
    confidence: float
    local_confidence: float
    children: list["Node"] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    stop_reason: str | None = None
    xor_candidates: list[XORCandidate] = field(default_factory=list)
    powershell: dict[str, Any] | None = None
    consumed_b64: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "depth": self.depth,
            "transform": self.transform,
            "label": self.label,
            "detail": self.detail,
            "output": self.output,
            "output_encoding": self.output_encoding,
            "bytes": len(self.data),
            "entropy": round(self.entropy, 4),
            "printable_ratio": round(self.printable_ratio, 4),
            "english_likeness": round(self.english_likeness, 4),
            "confidence": round(self.confidence, 4),
            "local_confidence": round(self.local_confidence, 4),
            "stop_reason": self.stop_reason,
            "notes": list(self.notes),
            "iocs": [{"type": item.type, "value": item.value} for item in self.iocs],
            "children": [child.to_dict() for child in self.children],
        }
        if self.xor_candidates:
            payload["xor_candidates"] = [
                candidate.to_dict() for candidate in self.xor_candidates
            ]
        if self.powershell is not None:
            payload["powershell"] = self.powershell
        return payload


@dataclass
class Analysis:
    input_display: str
    root: Node
    iocs: list[IOC]
    entropy_summary: dict[str, Any]
    depth: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "input": self.input_display,
            "tree": self.root.to_dict(),
            "iocs": [item.to_dict() for item in self.iocs],
            "entropy_summary": dict(self.entropy_summary),
        }
