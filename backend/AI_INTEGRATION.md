# AI integration

The FAQ uses POST /api/ai/faq/ with {"question": "..."}.
An optional `history` array supplies up to four recent `{question, answer}`
exchanges for follow-ups. Prior questions are limited to 1,000 characters and
answers to 4,000. Context is validated, used only for that request, and not saved.
The product prompt treats history as untrusted and tells the assistant to act
on accepted offers rather than repeating the offer.
The private explainer uses POST /api/findings/<id>/explain/ with {} for a
saved explanation, or {"question": "..."} for a fresh follow-up.
Private requests require the existing Bearer access token.
FAQ requests allow guests. Authenticated FAQ requests are limited to 10 per
minute per user; guest requests are limited to 10 per minute per connecting IP.
This implements the per-user backend limit from #58 while supporting visitors.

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

The run_scan task saves parsed findings and finalizes the scan, generates a
findings PDF, then queues generate_scan_summary after database commit.
The separate task has a 90-second soft limit and 120-second hard limit, keeping
Gemini calls outside the scan's 600-second soft budget. It catches and logs
summary exceptions and still attempts report generation. A successful saved
summary refreshes the PDF using a new filename and removes the old file after
commit. Queue failures leave the initial findings PDF available.
If replacing the runner, preserve this post-commit handoff.
The worker needs the same Gemini environment variables as Django.

Summary generation uses one request per scan and saves Scan.ai_summary.
It includes severity counts for all findings and details for at most 30,
ordered by severity. Empty scans skip Gemini. PDFs include every saved finding.
The summary task refreshes the PDF after generating a summary. Other changes
to findings or explanations require explicit report regeneration.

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
Detected values are fully masked with asterisks, including short values and
quoted assignments containing spaces. Standalone AWS AKIA/ASIA key IDs retain
their four-character type prefix. A key inside a credential assignment is fully
masked. Coverage includes AWS AKIA/ASIA access key IDs, PEM private key blocks,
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

The FAQ facts are limited to implemented models and endpoints. The merged runner
currently supports Semgrep. TruffleHog and Trivy execution remain unconfirmed.
