"""DecodeDesk command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .core import DEFAULT_DEPTH, DEFAULT_MAX_NODES, MAX_INPUT_BYTES, analyze
from .report import render_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="decodedesk",
        description=(
            "Offline layered-string decoder and static PowerShell deobfuscator. "
            "Nothing is ever executed."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    decode = subparsers.add_parser(
        "decode",
        help="decode a string, file, or stdin",
        description="Recursively decode a layered/obfuscated string.",
    )
    decode.add_argument("input", nargs="?", help="literal input string")
    decode.add_argument("--file", metavar="PATH", help="read raw bytes from a file")
    decode.add_argument(
        "--stdin", action="store_true", help="read raw bytes from standard input"
    )
    decode.add_argument(
        "--depth",
        type=int,
        default=DEFAULT_DEPTH,
        choices=range(1, 11),
        metavar="N",
        help=f"maximum transform depth (default: {DEFAULT_DEPTH}, max: 10)",
    )
    decode.add_argument(
        "--json", action="store_true", help="emit one JSON object"
    )
    decode.add_argument(
        "--markdown", action="store_true", help="emit a Markdown report"
    )
    decode.add_argument(
        "--markdown-out",
        metavar="PATH",
        help="write a Markdown report to PATH",
    )
    decode.add_argument(
        "--no-powershell",
        action="store_true",
        help="disable the PowerShell deobfuscation pass",
    )
    decode.add_argument(
        "--max-nodes",
        type=int,
        default=DEFAULT_MAX_NODES,
        metavar="N",
        help=f"maximum tree nodes (default: {DEFAULT_MAX_NODES})",
    )

    serve = subparsers.add_parser(
        "serve",
        help="start the local web UI",
        description="Serve the single-page offline UI and JSON API.",
    )
    serve.add_argument("--host", default="127.0.0.1", help="bind address")
    serve.add_argument("--port", type=int, default=8000, help="bind port")
    return parser


def _read_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bytes:
    sources = int(args.file is not None) + int(args.stdin) + int(args.input is not None)
    if sources > 1:
        parser.error("choose only one of: literal input, --file, --stdin")
    if args.input is not None:
        data = args.input.encode("utf-8")
    elif args.file is not None:
        path = Path(args.file)
        try:
            data = path.read_bytes()
        except OSError as exc:
            parser.error(f"cannot read {path}: {exc}")
    elif args.stdin:
        data = sys.stdin.buffer.read()
    elif not sys.stdin.isatty():
        data = sys.stdin.buffer.read()
    else:
        parser.error("provide a string, --file PATH, or --stdin")
    if len(data) > MAX_INPUT_BYTES:
        parser.error(
            f"input is {len(data)} bytes; limit is {MAX_INPUT_BYTES} bytes"
        )
    if not data:
        parser.error("input is empty")
    return data


def _run_decode(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.json and args.markdown:
        parser.error("--json and --markdown are mutually exclusive")
    if args.max_nodes < 2:
        parser.error("--max-nodes must be at least 2")
    data = _read_input(args, parser)
    try:
        analysis = analyze(
            data,
            depth=args.depth,
            max_nodes=args.max_nodes,
            include_powershell=not args.no_powershell,
        )
    except (TypeError, ValueError) as exc:
        print(f"decodedesk: error: {exc}", file=sys.stderr)
        return 2

    if args.markdown_out:
        report = render_report(analysis, "markdown")
        try:
            Path(args.markdown_out).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"decodedesk: error: cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote Markdown report to {args.markdown_out}")
        return 0

    if args.json:
        format_name = "json"
    elif args.markdown:
        format_name = "markdown"
    else:
        format_name = "text"
    sys.stdout.write(render_report(analysis, format_name))
    return 0


def _run_serve(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    try:
        import uvicorn
    except ImportError:
        print(
            "decodedesk: error: uvicorn is not installed; run pip install decodedesk",
            file=sys.stderr,
        )
        return 2
    from .server import create_app

    print(f"DecodeDesk UI: http://{args.host}:{args.port}")
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "decode":
            return _run_decode(args, parser)
        if args.command == "serve":
            return _run_serve(args, parser)
        parser.error("unknown command")
        return 2
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
