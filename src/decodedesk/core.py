"""Recursive decoding orchestration, IOC layering, and entropy summaries."""

from __future__ import annotations

from .decoders import TRANSFORM_ORDER, decode_candidates
from .entropy import (
    decode_text,
    display_bytes,
    english_likeness,
    entropy_collapsed,
    looks_like_hex,
    printable_ratio,
    shannon_entropy,
    text_printable_ratio,
)
from .iocs import extract_iocs, merge_iocs
from .models import Analysis, Candidate, IOC, Node
from .powershell import deobfuscate, looks_like_powershell

MAX_INPUT_BYTES = 1_000_000
DEFAULT_DEPTH = 4
DEFAULT_MAX_NODES = 300
MAX_BRANCHES = 4
MIN_CANDIDATE_CONFIDENCE = 0.33


class _Builder:
    def __init__(self, max_depth: int, max_nodes: int, include_powershell: bool) -> None:
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.include_powershell = include_powershell
        self.node_count = 0
        self.truncated = False

    def build(
        self,
        data: bytes,
        depth: int,
        node_id: str,
        path: set[bytes],
        parent_confidence: float,
        transform: str,
        label: str,
        detail: str,
        local_confidence: float,
        candidate: Candidate | None = None,
    ) -> Node:
        self.node_count += 1
        text = decode_text(data)
        printable = (
            text_printable_ratio(text) if text is not None else printable_ratio(data)
        )
        english = english_likeness(text) if text is not None else 0.0
        output = display_bytes(data)
        output_encoding = "text" if text is not None else "binary"
        notes: list[str] = list(candidate.notes) if candidate else []
        powershell = candidate.powershell if candidate else None
        xor_candidates = candidate.xor_candidates if candidate else []
        consumed_b64 = candidate.consumed_b64 if candidate else []
        if xor_candidates:
            output = (
                f"[{len(xor_candidates)} XOR candidates ranked; none auto-selected]"
            )
            output_encoding = "text"
        node = Node(
            id=node_id,
            depth=depth,
            transform=transform,
            label=label,
            detail=detail,
            data=data,
            output=output,
            output_encoding=output_encoding,
            entropy=shannon_entropy(data),
            printable_ratio=printable,
            english_likeness=english,
            confidence=(
                1.0
                if depth == 0
                else local_confidence * (0.62 + 0.38 * parent_confidence)
            ),
            local_confidence=1.0 if depth == 0 else local_confidence,
            notes=notes,
            xor_candidates=xor_candidates,
            powershell=powershell,
            consumed_b64=consumed_b64,
        )

        if depth > 0 and entropy_collapsed(data):
            node.stop_reason = "entropy-collapse"
            return node
        if depth >= self.max_depth:
            node.stop_reason = "max-depth"
            return node
        if candidate is not None and candidate.stop_after:
            node.stop_reason = (
                "manual-review" if candidate.xor_candidates else "terminal-transform"
            )
            return node
        if self.node_count >= self.max_nodes:
            self.truncated = True
            node.stop_reason = "node-limit"
            node.notes.append("Global node limit reached; branch truncated.")
            return node

        candidates = self._candidates(data, text, depth)
        if not candidates:
            node.stop_reason = "no-further-transforms"
            return node

        cycle_detected = False
        selected: list[Candidate] = []
        seen_outputs: set[bytes] = set()
        for item in candidates:
            if not item.xor_candidates:
                if item.data in path:
                    cycle_detected = True
                    continue
                if item.data in seen_outputs:
                    continue
                seen_outputs.add(item.data)
            selected.append(item)
            if len(selected) >= MAX_BRANCHES:
                break

        if not selected:
            node.stop_reason = "cycle-detected" if cycle_detected else "no-further-transforms"
            if cycle_detected:
                node.notes.append(
                    "Every remaining transform would repeat an earlier layer."
                )
            return node

        if cycle_detected:
            node.notes.append("Cycle guard rejected at least one repeated layer.")

        for index, item in enumerate(selected):
            if self.node_count >= self.max_nodes:
                self.truncated = True
                node.notes.append("Global node limit reached; branch truncated.")
                break
            child = self.build(
                data=item.data,
                depth=depth + 1,
                node_id=f"{node_id}.{index + 1}",
                path=path | {item.data},
                parent_confidence=node.confidence,
                transform=item.transform,
                label=item.label,
                detail=item.detail,
                local_confidence=item.confidence,
                candidate=item,
            )
            node.children.append(child)
        return node

    def _candidates(
        self, data: bytes, text: str | None, depth: int
    ) -> list[Candidate]:
        candidates: list[Candidate] = []
        if (
            self.include_powershell
            and text is not None
            and looks_like_powershell(text)
        ):
            result = deobfuscate(text)
            if result.get("transformed"):
                cleaned = str(result["cleaned_script"])
                if cleaned != text:
                    metadata = {
                        key: value
                        for key, value in result.items()
                        if key != "consumed_base64"
                    }
                    candidates.append(
                        Candidate(
                            transform="powershell_deobfuscate",
                            label="PowerShell static cleanup",
                            data=cleaned.encode("utf-8"),
                            confidence=0.93,
                            detail=(
                                f"{len(result.get('transforms', []))} static transforms; "
                                "script not executed"
                            ),
                            stop_after=True,
                            powershell=metadata,
                            consumed_b64=list(result.get("consumed_base64", [])),
                            notes=list(result.get("warnings", [])),
                        )
                    )

        decoded_candidates = decode_candidates(data)
        best_other = max(
            (
                candidate.confidence
                for candidate in decoded_candidates
                if not candidate.xor_candidates
            ),
            default=0.0,
        )
        for candidate in decoded_candidates:
            if candidate.xor_candidates and (
                candidates or best_other >= 0.62
            ):
                continue
            if candidate.confidence >= MIN_CANDIDATE_CONFIDENCE:
                candidates.append(candidate)

        candidates.sort(
            key=lambda item: (
                -item.confidence,
                TRANSFORM_ORDER.get(item.transform, 50),
                item.label,
            )
        )
        return candidates


def _walk(node: Node) -> list[Node]:
    nodes = [node]
    for child in node.children:
        nodes.extend(_walk(child))
    return nodes


def main_path(root: Node) -> list[Node]:
    best_path: list[Node] = [root]
    best_key = (-1.0, -1)

    def visit(node: Node, path: list[Node]) -> None:
        nonlocal best_path, best_key
        if not node.children:
            key = (node.confidence, node.depth)
            if key > best_key:
                best_key = key
                best_path = list(path)
            return
        for child in node.children:
            visit(child, path + [child])

    visit(root, [root])
    return best_path


def _attach_iocs(root: Node) -> list[IOC]:
    entries: list[tuple[int, IOC]] = []
    position = 0
    for node in _walk(root):
        node_position = position
        position += 1
        if node.transform == "xor_bruteforce":
            node.iocs = []
            continue
        skip_base64: set[str] = set()
        skip_hashes = False
        text = decode_text(node.data)
        for child in node.children:
            for value in child.consumed_b64:
                skip_base64.add("".join(value.split()))
            if child.transform in {"base64", "base64url"}:
                if text is not None:
                    skip_base64.add("".join(text.split()))
            if child.transform == "hex" and text is not None and looks_like_hex(text):
                skip_hashes = True
        layer = f"{node.depth}:{node.transform}"
        found = extract_iocs(
            node.data,
            layer,
            skip_base64=skip_base64,
            skip_hashes=skip_hashes,
        )
        node.iocs = found
        for ioc in found:
            entries.append((node_position, ioc))
    return merge_iocs(entries)


def _entropy_summary(root: Node, iocs: list[IOC], truncated: bool) -> dict[str, object]:
    nodes = _walk(root)
    path = main_path(root)
    entropies = [node.entropy for node in nodes]
    initial = nodes[0].entropy
    final = path[-1].entropy
    return {
        "initial": round(initial, 4),
        "final": round(final, 4),
        "min": round(min(entropies), 4),
        "max": round(max(entropies), 4),
        "average": round(sum(entropies) / len(entropies), 4),
        "delta": round(final - initial, 4),
        "collapse_detected": any(
            node.stop_reason == "entropy-collapse" for node in nodes
        ),
        "truncated": truncated,
        "nodes": len(nodes),
        "transform_steps": len(nodes) - 1,
        "max_depth": max(node.depth for node in nodes),
        "ioc_count": len(iocs),
        "powershell_cleaned": any(node.powershell is not None for node in nodes),
        "main_chain": [node.transform for node in path],
        "layers": [
            {
                "depth": node.depth,
                "transform": node.transform,
                "entropy": round(node.entropy, 4),
                "confidence": round(node.confidence, 4),
            }
            for node in path
        ],
    }


def analyze(
    data: bytes,
    *,
    depth: int = DEFAULT_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
    include_powershell: bool = True,
) -> Analysis:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    payload = bytes(data)
    if len(payload) > MAX_INPUT_BYTES:
        raise ValueError(
            f"input is {len(payload)} bytes; limit is {MAX_INPUT_BYTES} bytes"
        )
    if depth < 0:
        raise ValueError("depth must be zero or greater")
    if depth > 10:
        raise ValueError("depth must be 10 or less")
    if max_nodes < 2:
        raise ValueError("max_nodes must be at least 2")
    builder = _Builder(
        max_depth=depth,
        max_nodes=max_nodes,
        include_powershell=include_powershell,
    )
    root = builder.build(
        data=payload,
        depth=0,
        node_id="0",
        path={payload},
        parent_confidence=1.0,
        transform="input",
        label="Input",
        detail=f"{len(payload)} input bytes",
        local_confidence=1.0,
    )
    iocs = _attach_iocs(root)
    summary = _entropy_summary(root, iocs, builder.truncated)
    return Analysis(
        input_display=display_bytes(payload),
        root=root,
        iocs=iocs,
        entropy_summary=summary,
        depth=depth,
    )


def analyze_text(
    text: str,
    *,
    depth: int = DEFAULT_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
    include_powershell: bool = True,
) -> Analysis:
    return analyze(
        text.encode("utf-8"),
        depth=depth,
        max_nodes=max_nodes,
        include_powershell=include_powershell,
    )


def find_powershell_node(root: Node) -> Node | None:
    for node in _walk(root):
        if node.powershell is not None:
            return node
    return None
