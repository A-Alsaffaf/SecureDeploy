# AI integration

The FAQ uses POST /api/ai/faq/ with {"question": "..."}.
The private explainer uses POST /api/findings/<id>/explain/ with {} for a
saved explanation, or {"question": "..."} for a fresh follow-up.
Private requests require the existing Bearer access token.

## Parser requirements

Save findings linked to the correct Scan before the scan is finalized.
Populate tool, title, severity and description. Severity must be critical,
high, medium, low or info. Populate rule_id, file, line, cve, cwe, cwes and
owasp_category when the tool supplies them.

Include affected component, detected version, relevant evidence and
tool-supplied remediation in description when available. Redact credentials,
tokens, cookies and confidential content before storing that description.
Avoid entire source files or raw HTTP responses. The explainer accepts
at most 20,000 serialized characters per finding.

The parser must leave ai_explanation empty. If it updates a finding's evidence,
clear ai_explanation. Finalize findings before generating an AI summary or PDF.
If finalized findings change, clear Scan.ai_summary and regenerate the stored
report through the existing delete/create report endpoints.

## Worker integration

The existing run_scan task calls summarize_scan after findings should have been
saved and before PDF generation. The tool runner placeholder still needs the
scanner team's implementation. If they replace the task, call
main_app.scan_ai.summarize_scan(scan) after saving final findings.
Handle AIServiceError and continue generating the findings report.
The worker needs the same Gemini environment variables as Django.

Summary generation uses one request per scan and saves Scan.ai_summary.
It includes severity counts for all findings and details for at most 30,
ordered by severity. Empty scans skip Gemini. PDFs include every saved finding.
Existing PDFs retain their contents until explicitly regenerated.

General finding explanations are generated on demand and saved. Follow-ups
are independent questions about the selected finding and are not persisted.
Concurrent uncached requests can make duplicate model calls.
Default Django cache throttles apply per process. Multiple workers need a
shared cache for a combined limit. Behind a proxy, REMOTE_ADDR needs deployment
configuration to represent each visitor correctly.

Verification used synthetic database rows rolled back after checks and mocked
Gemini replies. Real parser output still needs end-to-end accuracy verification.
