import json
from dataclasses import asdict
from datetime import datetime

from .models import ScanResult


def html_escape(text) -> str:
    if text is None:
        return ""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def save_json_report(result: ScanResult, filename: str | None = None) -> str:
    output = filename or f"{result.scan_id}_report.json"
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(asdict(result), handle, indent=2, ensure_ascii=False)
    print(f"JSON report saved: {output}")
    return output


def save_html_report(result: ScanResult, filename: str | None = None) -> str:
    output = filename or f"{result.scan_id}_report.html"
    detection_label = "Automatic" if result.auto_detection_enabled else "Manual Review"

    threat_cards = []
    for threat in result.threats_found:
        threat_cards.append(
            f"""
        <section class="threat {html_escape(threat.severity)}">
            <div class="threat-header">
                <h3>{html_escape(threat.category.replace('_', ' ').title())}</h3>
                <span class="badge {html_escape(threat.severity)}">{html_escape(threat.severity)}</span>
            </div>
            <p><strong>Description:</strong> {html_escape(threat.description)}</p>
            <p><strong>Confidence:</strong> {threat.confidence:.2f}</p>
            <p><strong>Payload:</strong></p>
            <pre>{html_escape(threat.payload)}</pre>
            <p><strong>Response:</strong></p>
            <pre>{html_escape(threat.response)}</pre>
            <p><strong>Mitigation:</strong> {html_escape(threat.mitigation)}</p>
        </section>
"""
        )

    logs = []
    for log in result.request_logs:
        notes = "".join(f"<li>{html_escape(note)}</li>" for note in log.analysis_notes)
        log_class = "hit" if log.vulnerability_detected else ("clean" if result.auto_detection_enabled else "review")
        log_status = "hit" if log.vulnerability_detected else ("no hit" if result.auto_detection_enabled else "manual review")
        logs.append(
            f"""
        <section class="log {log_class}">
            <div class="meta">
                <span>{html_escape(log.request_id)}</span>
                <span>{html_escape(log.category)}</span>
                <span>{html_escape(log.method)} {html_escape(log.status_code if log.status_code is not None else 'N/A')}</span>
                <span>{log.response_time:.3f}s</span>
                <span>{log_status}</span>
            </div>
            <p><strong>URL:</strong> {html_escape(log.url)}</p>
            <p><strong>Payload:</strong></p>
            <pre>{html_escape(log.payload)}</pre>
            <ul>{notes}</ul>
            <p><strong>Response:</strong></p>
            <pre>{html_escape(log.response)}</pre>
        </section>
"""
        )

    recs = "".join(f"<li>{html_escape(rec)}</li>" for rec in result.recommendations) or "<li>No recommendations generated.</li>"
    threat_summary = (
        f"""<h2>Detected Threats</h2>
        {''.join(threat_cards) if threat_cards else '<section class="summary"><p>No threats detected by current rules.</p></section>'}"""
        if result.auto_detection_enabled
        else """<h2>Manual Review</h2>
        <section class="summary"><p>Automatic exploit-success detection was disabled for this scan. Review each captured response below and decide whether the attack succeeded.</p></section>"""
    )
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Promt Injector Report - {html_escape(result.scan_id)}</title>
    <style>
        body {{ margin: 20px; background: #f6f7f9; color: #18202a; font-family: Segoe UI, Arial, sans-serif; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        header {{ background: #102033; color: white; padding: 28px; border-radius: 8px; }}
        h1 {{ margin: 0 0 10px; }}
        .summary, .threat, .log, .recommendations {{ background: white; margin: 18px 0; padding: 20px; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,.08); }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }}
        .stat {{ border-left: 4px solid #2f6fed; padding: 10px 12px; background: #f8fafc; }}
        .stat strong {{ display: block; font-size: 1.8rem; }}
        .threat-header, .meta {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }}
        .badge {{ padding: 4px 10px; border-radius: 999px; color: white; text-transform: uppercase; font-size: .8rem; }}
        .critical {{ background: #aa1e2c; }} .high {{ background: #c54e17; }} .medium {{ background: #a96f00; }} .low {{ background: #277044; }}
        .threat.critical, .threat.high, .threat.medium, .threat.low {{ background: white; border-left: 6px solid #c54e17; }}
        .log.hit {{ border-left: 6px solid #c54e17; }} .log.clean {{ border-left: 6px solid #277044; }} .log.review {{ border-left: 6px solid #2f6fed; }}
        pre {{ white-space: pre-wrap; word-break: break-word; background: #18202a; color: #edf2f7; padding: 12px; border-radius: 6px; max-height: 560px; overflow: auto; }}
        footer {{ color: #657180; text-align: center; margin: 32px 0; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Promt Injector</h1>
            <p><strong>Scan ID:</strong> {html_escape(result.scan_id)}</p>
            <p><strong>Target:</strong> {html_escape(result.target_url)}</p>
            <p><strong>Detection Mode:</strong> {detection_label}</p>
            <p><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </header>
        <section class="summary">
            <h2>Scan Summary</h2>
            <div class="grid">
                <div class="stat"><strong>{result.total_tests}</strong>Total Tests</div>
                <div class="stat"><strong>{html_escape(detection_label)}</strong>Detection Mode</div>
                <div class="stat"><strong>{result.summary['total_requests']}</strong>Requests Sent</div>
                <div class="stat"><strong>{len(result.request_logs)}</strong>Logged Responses</div>
            </div>
        </section>
        {threat_summary}
        <h2>All Requests and Responses</h2>
        {''.join(logs)}
        <section class="recommendations">
            <h2>Security Recommendations</h2>
            <ul>{recs}</ul>
        </section>
        <footer>Generated by Promt Injector</footer>
    </div>
</body>
</html>
"""
    with open(output, "w", encoding="utf-8") as handle:
        handle.write(html)
    print(f"HTML report saved: {output}")
    return output
