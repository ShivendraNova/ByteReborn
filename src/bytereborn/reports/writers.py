from __future__ import annotations

import html
import json
from pathlib import Path

from bytereborn.core.models import RecoveryReport


def write_json(report: RecoveryReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def write_html(report: RecoveryReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html.escape(item.input_path),
            html.escape(item.status.value),
            html.escape(item.engine or "-"),
            html.escape(item.output_path or "-"),
        )
        for item in report.modules
    )
    content = f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>ByteReborn recovery report</title>
<style>
body{{background:#0b0b12;color:#eee;font:16px system-ui;max-width:1100px;
margin:3rem auto;padding:0 1rem}}
h1{{color:#b794ff}}a,code{{color:#57e7ef}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #393244;padding:.65rem;text-align:left}}th{{background:#231b30}}
</style><h1>ByteReborn recovery report</h1>
<p>Input: <code>{html.escape(report.input_path)}</code></p>
<p>SHA-256: <code>{html.escape(report.sha256)}</code></p>
<p>Format: {html.escape(report.detection.format.value)}
· Confidence: {report.detection.confidence:.2f}
· Python: {html.escape(report.detection.python_version or "unknown")}
· Packaging: {html.escape(report.detection.packaging or "unknown")}</p>
<p>Duration: {report.duration_seconds:.3f}s · Extracted entries: {report.extracted_count}</p>
<table><thead><tr><th>Module</th><th>Status</th><th>Engine</th><th>Output</th></tr></thead>
<tbody>{rows}</tbody></table>
<p>Syntax validity is not proof of behavioral equivalence.</p>
<pre>{html.escape(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))}</pre>
</html>"""
    path.write_text(content, encoding="utf-8")
