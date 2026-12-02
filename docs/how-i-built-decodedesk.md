# How I Built DecodeDesk

DecodeDesk is a local workbench for understanding layered or obfuscated strings. Paste in a Base64 blob, an encoded PowerShell command, or a chain of encodings, and it shows every plausible layer, extracts indicators, and explains what it found without ever executing the payload.

This write-up covers the problem, the design decisions, the hard parts, and what I would improve next.

## The Problem

Security analysts and CTF players constantly encounter strings like:

```text
powershell.exe%20-WindowStyle%20Hidden%20-EncodedCommand%20SQBFAFgA...
```

The useful content is inside several layers of encoding, compression, and string construction. The obvious workflow is to paste the value into an online decoder, then repeat for each layer. That has three problems:

1. **Privacy:** suspicious data leaves the analyst's machine.
2. **Manual effort:** every layer is a separate operation, and the decode order is easy to lose.
3. **No audit trail:** a copied final string does not explain how it was produced.

A general-purpose tool such as CyberChef is powerful, but it is recipe-driven: the analyst has to know which operations to apply and in what order. I wanted a tool that could propose the likely chain automatically, show alternatives, and stay safely offline.

That became DecodeDesk.

## Goals and Non-Goals

**Goals**

- Recursively detect encodings, compression, and common obfuscation.
- Explain every layer with entropy, confidence, and stop reasons.
- Extract indicators at every layer, not just the final output.
- Statically reconstruct common PowerShell obfuscation patterns.
- Stay deterministic, offline, and safe by construction.
- Provide a CLI, JSON API, Markdown report, and a usable browser UI.
- Be installable with `pip` and testable without external services.

**Non-goals**

- Executing or sandboxing payloads.
- Providing a malware verdict.
- Fully deobfuscating arbitrary PowerShell control flow.
- Calling threat-intelligence APIs at runtime.
- Replacing a full malware-analysis platform.

## Architecture

The core has no web dependency. FastAPI and the UI are adapters around it.

```text
                 +----------------------+
                 |  CLI / HTTP / UI     |
                 +----------+-----------+
                            |
                 +----------v-----------+
                 |  core.py             |
                 |  recursion, scoring, |
                 |  tree, IOC layering  |
                 +----+------+-----+----+
                      |      |     |
          +-----------+      |     +----------------+
          |                  |                      |
  +-------v------+   +-------v-------+      +-------v--------+
  | decoders.py  |   | entropy.py    |      | powershell.py  |
  | transforms   |   | heuristics    |      | static cleanup |
  +-------+------+   +---------------+      +-------+--------+
          |                                            |
  +-------v------+                             +-------v--------+
  | iocs.py      |                             | models.py      |
  | extraction   |                             | dataclasses    |
  +--------------+                             +----------------+
```

The main pieces:

- **`decoders.py`** implements 15 transforms, each returning candidates with confidence and metadata.
- **`entropy.py`** provides entropy, printable ratio, English-likeness, structure scoring, and plausibility checks.
- **`core.py`** builds the recursive tree, applies branch and depth limits, attaches IOCs, and produces the entropy summary.
- **`iocs.py`** extracts and merges indicators with per-layer provenance.
- **`powershell.py`** performs parser-free static reconstruction of common obfuscation patterns.
- **`cli.py`, `server.py`, `report.py`, and `static/index.html`** expose the core through three interfaces.

The JSON contract is intentionally small:

```json
{
  "input": "...",
  "tree": {},
  "iocs": [],
  "entropy_summary": {}
}
```

PowerShell-specific metadata is nested inside its tree node, so adding future analysis features does not break the top-level shape.

## Design Decisions

### Static by construction

DecodeDesk never calls `eval`, `exec`, a shell, or a subprocess. Even the PowerShell cleanup works as text transformation. This is not a policy bolted on at the end; it shaped the implementation and is enforced by a test that scans the package AST for dynamic-execution primitives and dangerous imports.

### Bounded recursion

A naive decoder can explode: every layer can produce multiple candidates, and each candidate can produce more. DecodeDesk uses:

- a maximum depth of 10, default 4;
- at most four children per node;
- a global node cap, default 300;
- cycle detection by output bytes;
- entropy-collapse detection;
- a minimum local confidence of 0.33.

Confidence decays with depth:

```text
child_confidence = local_confidence * (0.62 + 0.38 * parent_confidence)
```

This keeps deep speculative branches visibly weaker than direct decodes.

### Explainability over false certainty

Every node carries its transform, output preview, entropy, printable ratio, English-likeness, confidence, stop reason, and any warnings. The report shows the full tree and names the strongest chain rather than claiming a single correct answer.

This matters most for XOR. A single-byte XOR brute force can produce several readable-looking outputs. DecodeDesk ranks the top five keys, caps the node's confidence at 0.65, and refuses to select a winner. The analyst reviews the candidates.

### Conservative IOC extraction

IOC extraction runs on every decoded layer. A domain seen in the input and again after Base64 decoding is merged into one record with both layers. Parent Base64 blobs are skipped when a child layer consumed them, and hex strings that are merely the parent of a decoded layer are not also reported as hashes.

The extraction is regex-based and therefore deliberately conservative. It avoids treating percent-escape fragments as domains, and it supports quoted Windows paths with spaces.

### Bounded decompression

Compressed input can be a bomb. Inflate operations stop at 2,000,000 output bytes and reject streams that leave unconsumed input. The input cap is 1,000,000 bytes, and XOR brute force is limited to 8,192 bytes.

### A no-build frontend

The UI is one inline HTML file with hand-written CSS and JavaScript. There is no Node build step, no frontend dependency tree, and no CDN. The server disables Swagger and ReDoc so the page does not fetch external assets. A strict content-security policy is applied in middleware.

## Hard Parts

### 1. Avoiding false positives

The hardest part was not decoding; it was deciding when **not** to decode. Early versions produced a ROT13 branch for `dGVzdA==` and treated a sentence-ending IPv4 address as invalid. Tests caught both.

The final approach combines:

- syntax validation;
- decoded-payload plausibility;
- English and structure deltas for ROT13 and reverse;
- a payload floor for Base64, hex, and URL decoding;
- negative tests for plain English, random bytes, random hex, benign PowerShell mentions, and short Base64.

### 2. Static PowerShell cleanup

The PowerShell engine is an iterative pipeline, not a parser. It repeatedly applies small, auditable transformations and records before/after snapshots:

- decode `-EncodedCommand`;
- decode `[Convert]::FromBase64String` and encoding wrappers;
- remove noise backticks;
- resolve `[char]`, `[char[]]`, `-join`, `+`, `-f`, and `-replace`;
- unwrap IEX and call operators;
- strip launcher prefixes.

Each pass is bounded, and the cleaned script is displayed, never run.

An early bug produced a garbage PowerShell branch for a URL-encoded launcher. The fix was to require a real content indicator, not just the word `powershell.exe`, before invoking the cleanup pass.

### 3. Keeping outputs deterministic

Golden tests compare exact JSON for all 19 fixtures at depth 5. This forced ordering, rounding, serialization, and tree construction to be stable. It also makes regressions obvious: any accidental heuristic change shows up as a large golden diff.

### 4. Testing the whole surface

The test suite covers:

- all 14 single-transform fixtures;
- all 3 chained fixtures;
- both PowerShell fixtures;
- exact golden JSON;
- IOC edge cases;
- recursion limits and decompression caps;
- CLI text, Markdown, and JSON;
- FastAPI endpoints and security headers;
- the browser UI's embedded examples.

Current local result: **97 tests passing**, **83% statement coverage** on Python 3.11.

## Security Checklist

- No execution of decoded content.
- No shell or subprocess usage in the analysis package.
- No outbound network calls from the decoder.
- Local-only server by default.
- Strict CSP, frame denial, no-sniff, and no-referrer headers.
- Input, decompression, XOR, depth, and node limits.
- No external runtime assets in the UI.
- No secrets or telemetry.

## What I Would Do Next

1. **Hosted demo:** deploy the Docker image to a small managed service with a health check.
2. **Fuzzing:** add property-based tests around every decoder and the PowerShell tokenizer.
3. **More PowerShell grammar:** handle variable assignment flows and simple control-flow reconstruction.
4. **YARA-style rules:** let analysts save and share detection rules for decoded artifacts.
5. **Batch mode:** analyze a directory of email attachments or extracted strings.
6. **Benchmarks:** measure tree size and runtime on a corpus of real obfuscated samples.
7. **Broader Python matrix:** verify on 3.12 and 3.13 in CI, then add 3.14 when dependencies allow.

## Resume Bullets

- Built an offline Python 3.11 security tool that recursively decodes 15 transform types, builds a confidence-scored transform tree, and extracts layered IOCs from suspicious strings.
- Implemented parser-free static PowerShell deobfuscation for encoded commands, IEX wrappers, backtick noise, char arrays, joins, and format strings without executing payloads.
- Delivered a FastAPI and vanilla-JS UI with no external runtime assets, plus CLI, JSON, and Markdown interfaces, packaged with `pip`.
- Created 19 deterministic fixtures and 97 tests, including exact JSON goldens, negative cases, API/CLI coverage, and an AST check enforcing no dynamic execution.
- Added bounded recursion, decompression, and XOR analysis to prevent resource exhaustion while preserving explainability and analyst review.

## Reproduce It

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
decodedesk serve
```

The repository README contains installation, API, transform, and deployment details.
