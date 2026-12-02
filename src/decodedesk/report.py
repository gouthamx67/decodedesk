"""Human-readable text, Markdown, and JSON reports."""

from __future__ import annotations

import html
import json
from typing import Iterable

from .core import main_path
from .models import Analysis, IOC, Node

WIDTH = 78
TEXT_PREVIEW = 900
MARKDOWN_PREVIEW = 500
IOC_PREVIEW = 220


def to_json(analysis: Analysis, *, indent: int = 2) -> str:
    return (
        json.dumps(
            analysis.to_dict(),
            indent=indent,
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )


def _walk(node: Node) -> Iterable[Node]:
    yield node
    for child in node.children:
        yield from _walk(child)


def _confidence_bar(value: float, width: int = 10) -> str:
    filled = max(0, min(width, round(value * width)))
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def _oneline(value: str, limit: int) -> str:
    flattened = " ".join(value.split())
    if len(flattened) > limit:
        return flattened[:limit] + "..."
    return flattened


def _truncate(value: str, limit: int) -> str:
    if len(value) > limit:
        return value[:limit] + "..."
    return value


def _indent_block(text: str, prefix: str, limit: int = TEXT_PREVIEW) -> list[str]:
    truncated = _truncate(text, limit)
    lines = truncated.splitlines() or [""]
    return [f"{prefix}{line}" for line in lines]


def _text_tree(node: Node, out: list[str]) -> None:
    indent = "  " * node.depth
    detail = f"  {node.detail}" if node.detail else ""
    out.append(
        f"{indent}[{node.id}] {node.label}  "
        f"conf={node.confidence:.2f} {_confidence_bar(node.confidence)}  "
        f"H={node.entropy:.2f}  {node.output_encoding}"
    )
    if detail:
        out.append(f"{indent}{detail.strip()}")
    out.extend(_indent_block(node.output, indent + "  | "))
    if node.stop_reason and node.stop_reason not in {"no-further-transforms"}:
        out.append(f"{indent}  stop: {node.stop_reason}")
    for note in node.notes:
        out.append(f"{indent}  note: {note}")
    if node.iocs:
        rendered = ", ".join(f"{ioc.type}={_oneline(ioc.value, 80)}" for ioc in node.iocs)
        out.append(f"{indent}  IOCs: {rendered}")
    if node.xor_candidates:
        out.append(
            f"{indent}  candidates (no winner selected; review manually):"
        )
        for candidate in node.xor_candidates:
            out.append(
                f"{indent}    key={candidate.key:#04x}  score={candidate.confidence:.3f}  "
                f"H={candidate.entropy:.2f}  printable={candidate.printable:.2f}  "
                f"english={candidate.english:.2f}"
            )
            out.extend(_indent_block(candidate.output, indent + "      > ", 180))
    for child in node.children:
        _text_tree(child, out)


def _text_iocs(iocs: list[IOC], out: list[str]) -> None:
    out.append("")
    out.append(f"IOCs  ({len(iocs)} unique)")
    out.append("-" * WIDTH)
    if not iocs:
        out.append("  No indicators extracted.")
        out.append("")
        return
    type_width = min(14, max(4, max(len(ioc.type) for ioc in iocs)))
    for ioc in iocs:
        value = _truncate(ioc.value, IOC_PREVIEW)
        out.append(f"  {ioc.type:<{type_width}}  {value}")
        out.append(f"  {'':<{type_width}}  layers: {', '.join(ioc.layers)}")
    out.append("")


def _text_powershell(analysis: Analysis, out: list[str]) -> None:
    powershell_nodes = [node for node in _walk(analysis.root) if node.powershell]
    if not powershell_nodes:
        return
    out.append("")
    out.append("POWERSHELL STATIC CLEANUP  (nothing was executed)")
    out.append("=" * WIDTH)
    for node in powershell_nodes:
        meta = node.powershell or {}
        out.append(f"Node {node.id}  ({len(meta.get('transforms', []))} transforms)")
        out.append("")
        out.append("Cleaned script:")
        for line in _truncate(str(meta.get("cleaned_script", node.output)), 20_000).splitlines() or [""]:
            out.append(f"  {line}")
        out.append("")
        out.append("Transforms undone:")
        for step in meta.get("transforms", []):
            out.append(
                f"  {step['step']}. {step['action']} - {step['explanation']}"
            )
            before = _oneline(str(step.get("before", "")), 150)
            after = _oneline(str(step.get("after", "")), 150)
            out.append(f"     before: {before}")
            out.append(f"     after:  {after}")
        warnings = meta.get("warnings") or []
        for warning in warnings:
            out.append(f"  warning: {warning}")
        out.append("")


def _text_entropy(analysis: Analysis, out: list[str]) -> None:
    summary = analysis.entropy_summary
    out.append("")
    out.append("ENTROPY SUMMARY")
    out.append("-" * WIDTH)
    out.append(
        f"  initial {summary['initial']:.4f} -> final {summary['final']:.4f}  "
        f"(delta {summary['delta']:+.4f})"
    )
    out.append(
        f"  min {summary['min']:.4f}  max {summary['max']:.4f}  "
        f"average {summary['average']:.4f}  nodes {summary['nodes']}  "
        f"transforms {summary['transform_steps']}"
    )
    out.append(
        f"  collapse={summary['collapse_detected']}  truncated={summary['truncated']}  "
        f"powershell_cleaned={summary['powershell_cleaned']}"
    )
    out.append("  main chain: " + " -> ".join(summary["main_chain"]))
    out.append("")


def render_text(analysis: Analysis) -> str:
    out: list[str] = []
    out.append("DecodeDesk  |  offline layered-string decoder")
    out.append("=" * WIDTH)
    out.append(
        f"Input: {analysis.entropy_summary['initial']:.4f} bits/byte  "
        f"({analysis.root.output_encoding}, {len(analysis.root.data)} bytes)"
    )
    out.extend(_indent_block(analysis.input_display, "  > ", TEXT_PREVIEW))
    out.append("")
    out.append("TRANSFORM TREE  (DFS order; confidence decays with depth)")
    out.append("-" * WIDTH)
    _text_tree(analysis.root, out)
    _text_powershell(analysis, out)
    _text_iocs(analysis.iocs, out)
    _text_entropy(analysis, out)
    out.append("No code was executed. All analysis is static and deterministic.")
    out.append("")
    return "\n".join(out)


def _md_escape(value: str) -> str:
    escaped = html.escape(value, quote=False)
    return escaped.replace("|", "&#124;").replace("\n", "&#10;")


def _md_code(value: str) -> str:
    escaped = html.escape(value, quote=False)
    return f"<code>{escaped.replace('|', '&#124;').replace(chr(10), '&#10;')}</code>"


def _fence(value: str, language: str = "text") -> list[str]:
    fence = "````" if "```" in value else "```"
    return [f"{fence}{language}", value, fence]


def _md_tree(node: Node, lines: list[str], level: int = 0) -> None:
    bullet = "  " * level + "-"
    lines.append(
        f"{bullet} **{node.depth}. {node.label}** - transform {_md_code(node.transform)}, "
        f"entropy {node.entropy:.4f}, confidence {node.confidence:.4f}"
    )
    if node.detail:
        lines.append(f"{'  ' * (level + 1)}- {_md_escape(node.detail)}")
    if node.stop_reason:
        lines.append(f"{'  ' * (level + 1)}- stop reason: {_md_code(str(node.stop_reason))}")
    for note in node.notes:
        lines.append(f"{'  ' * (level + 1)}- note: {_md_escape(note)}")
    if node.xor_candidates:
        lines.append(f"{'  ' * (level + 1)}- Candidates (no auto-selection):")
        for candidate in node.xor_candidates:
            lines.append(
                f"{'  ' * (level + 2)}- key {candidate.key:#04x}, "
                f"score {candidate.confidence:.4f}, entropy {candidate.entropy:.4f}, "
                f"printable {candidate.printable:.2f}, english {candidate.english:.2f}"
            )
            lines.append(f"{'  ' * (level + 3)}- output: {_md_code(_oneline(candidate.output, 220))}")
    else:
        preview = node.output
        if node.output_encoding == "text":
            preview = _truncate(preview, MARKDOWN_PREVIEW)
        lines.append("")
        lines.append("  " * (level + 1) + "\n".join(_fence(preview, "text")))
        lines.append("")
    if node.iocs:
        summary = ", ".join(f"{ioc.type}: {_md_code(ioc.value)}" for ioc in node.iocs)
        lines.append(f"{'  ' * (level + 1)}- IOCs: {summary}")
    for child in node.children:
        _md_tree(child, lines, level + 1)


def _md_powershell(analysis: Analysis, lines: list[str]) -> None:
    nodes = [node for node in _walk(analysis.root) if node.powershell]
    if not nodes:
        return
    lines.extend(["", "## PowerShell deobfuscation", ""])
    lines.append("Each script below is reconstructed statically. Nothing is executed.")
    for node in nodes:
        meta = node.powershell or {}
        lines.extend(["", f"### Node {node.id}", ""])
        lines.extend(_fence(str(meta.get("cleaned_script", node.output)), "powershell"))
        lines.extend(["", "#### Transforms undone", ""])
        for step in meta.get("transforms", []):
            lines.append(
                f"{step['step']}. **{_md_escape(str(step['action']))}** - "
                f"{_md_escape(str(step['explanation']))}"
            )
            lines.extend(
                [
                    "",
                    "   <details><summary>before / after</summary>",
                    "",
                    f"   - before: {_md_code(str(step.get('before', '')))}",
                    f"   - after: {_md_code(str(step.get('after', '')))}",
                    "",
                    "   </details>",
                    "",
                ]
            )
        for warning in meta.get("warnings") or []:
            lines.append(f"- Warning: {_md_escape(str(warning))}")


def _md_iocs(iocs: list[IOC], lines: list[str]) -> None:
    lines.extend(["", "## Indicators of compromise", ""])
    if not iocs:
        lines.append("No indicators were extracted.")
        return
    lines.append("| Type | Value | Layers |")
    lines.append("| --- | --- | --- |")
    for ioc in iocs:
        lines.append(
            f"| {ioc.type} | {_md_code(_truncate(ioc.value, IOC_PREVIEW * 2))} | "
            f"{_md_escape(', '.join(ioc.layers))} |"
        )


def render_markdown(analysis: Analysis) -> str:
    lines: list[str] = ["# DecodeDesk report", ""]
    summary = analysis.entropy_summary
    lines.extend(
        [
            f"- Input bytes: **{len(analysis.root.data)}**",
            f"- Initial entropy: **{summary['initial']:.4f}** bits/byte",
            f"- Final entropy: **{summary['final']:.4f}** bits/byte",
            f"- Transform steps: **{summary['transform_steps']}**",
            f"- Unique IOCs: **{len(analysis.iocs)}**",
            f"- PowerShell cleaned: **{summary['powershell_cleaned']}**",
            "",
            "## Input",
            "",
        ]
    )
    lines.extend(_fence(analysis.input_display, "text"))
    lines.extend(["", "## Transform chain", ""])
    path = main_path(analysis.root)
    lines.append("| Step | Transform | Entropy | Confidence | Output preview |")
    lines.append("| ---: | --- | ---: | ---: | --- |")
    for step_index, node in enumerate(path):
        lines.append(
            f"| {step_index} | {_md_code(node.transform)} | {node.entropy:.4f} | "
            f"{node.confidence:.4f} | {_md_code(_oneline(node.output, 90))} |"
        )
    lines.extend(["", "## Decode tree", ""])
    _md_tree(analysis.root, lines)
    _md_powershell(analysis, lines)
    _md_iocs(analysis.iocs, lines)
    lines.extend(["", "## Entropy summary", ""])
    lines.append("| Metric | Value |")
    lines.append("| --- | ---: |")
    for key in (
        "initial",
        "final",
        "min",
        "max",
        "average",
        "delta",
        "collapse_detected",
        "truncated",
        "nodes",
        "transform_steps",
        "max_depth",
        "ioc_count",
        "powershell_cleaned",
    ):
        lines.append(f"| {key} | {_md_escape(str(summary[key]))} |")
    lines.extend(
        [
            "",
            "Main chain: " + " -> ".join(f"`{item}`" for item in summary["main_chain"]),
            "",
            "---",
            "",
            "DecodeDesk performs static string transforms only. It never executes decoded content.",
            "",
        ]
    )
    return "\n".join(lines)


def render_report(analysis: Analysis, fmt: str) -> str:
    if fmt == "json":
        return to_json(analysis)
    if fmt == "markdown":
        return render_markdown(analysis)
    return render_text(analysis)
