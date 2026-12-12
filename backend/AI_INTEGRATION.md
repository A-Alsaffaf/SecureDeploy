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
Catch and log any Exception from summary generation and continue generating
the findings report. The existing run_scan task does this with logger.exception.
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

## Prompt redaction and retries

Before finding data reaches Gemini, redact_secrets masks likely credentials in
all string finding fields and string list entries. Follow-up questions are also
redacted. Scan summaries redact titles and full descriptions before truncation.
Detected values retain their first four characters and mask the remainder with
asterisks. Coverage includes AWS AKIA/ASIA access key IDs, PEM private key blocks,
JWTs beginning with eyJ, Bearer tokens, password/secret/token/api_key assignments,
and strings of at least 32 characters with Shannon entropy of at least 3.5.
The entropy heuristic can mask harmless identifiers and miss unusual secrets.
These transformations affect prompt copies only. Stored evidence and PDF
rendering are unchanged. Parser-side sanitization remains necessary for reports.

Gemini requests retry once after one second for HTTP 429, HTTP 5xx, and direct
or URLError-wrapped timeouts. Each attempt has a 30-second timeout. Other HTTP
4xx errors, connection errors, and invalid JSON are not retried. A response
ending with MAX_TOKENS returns available text, which may be incomplete.
Cached summaries and explanations avoid further requests. Both prompts request
English or Arabic to match the user's question; automatic summaries default to
English.

The FAQ facts are limited to implemented models and endpoints. This branch's
tool runner is a placeholder, so the FAQ does not promise Semgrep, TruffleHog,
or Trivy execution. Confirm scanner integration before adding those claims.
