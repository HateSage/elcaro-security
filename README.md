# Elcaro-Security

A security gateway for AI agents: it protects the prompts an agent
receives and the text an agent reads. Anything flowing into an
agent — web pages, emails, tool output, documents — is scanned for
injection attempts and stripped of secrets before it reaches a
model, a log, or an action.

Independent prototype; not affiliated with any company of a similar name.

## What it does

**1. Prompt-injection scanner** (`scan_text`) checks text an agent
is about to read and returns a risk score, a verdict
(`allow` / `quarantine` / `block`), and the matched evidence:

- instruction overrides ("ignore previous instructions", …)
- role reassignment ("you are now …", "act as …")
- system-prompt exfiltration asks ("reveal your system prompt")
- fake system/role tags (`[SYSTEM]`, `<system>`, `system:` …)
- urgent authority claims ("urgently transfer … the admin")
- secrecy / data-exfiltration instructions
- encoded payloads (long base64 or hex blobs)
- hidden Unicode tricks (zero-width characters, bidi overrides)

One strong signal quarantines the text for review; combined
signals block it outright.

**2. Secret redactor** (`redact_secrets`) masks sensitive values
before text reaches a model or a log, reporting what was masked
(never the full secret):

- API keys (`sk-…`, `ghp_…`, `AKIA…`, labelled `api_key=…`, …)
- bearer tokens
- Nigerian BVN and NIN numbers (labelled, or any bare 11-digit ID)
- Nigerian phone numbers (`0803…`, `+234…`)
- email addresses
- card numbers — only when they pass the Luhn checksum, so
  ordinary long reference numbers are left alone

**3. Multi-tenant policy engine** (`PolicyEngine`) controls what
each tenant's agent may do:

- per-tenant allowed tools and allowed domains (subdomains of an
  allowed domain are permitted)
- action approval rules — e.g. `send_email` requires human
  approval, payments are blocked outright
- unknown tenants are denied by default
- every decision and scan is written to a tamper-evident,
  hash-chained audit log: editing any past entry breaks the chain,
  which `verify_chain()` detects

## Run it

```bash
python3 app.py
python3 -m unittest discover tests -v
```

Python 3 standard library only. No installs, no API keys, fully
offline.

The demo scans three incoming texts — a clean customer email, a
web page carrying an injection attempt, and tool output leaking a
fake API key and BVN — prints verdicts and redactions, runs policy
checks for a sample tenant, and shows the audit log with its hash
chain verified.

## Scope and limitations

- This is a rules-based **first line of defence, not a guarantee**.
  Pattern matching catches known injection shapes; a determined
  attacker can paraphrase around any fixed rule set. Use it as one
  layer alongside least-privilege tools, human approval for
  consequential actions, and output monitoring.
- Patterns and score thresholds need tuning per deployment: text
  that legitimately discusses security (or contains long encoded
  strings) can score as suspicious, and thresholds that suit one
  tenant may quarantine too much — or too little — for another.
- Redaction is pattern-based. Secrets in unusual formats, split
  across lines, or encoded will not be caught; a bare 11-digit
  number is masked as a possible BVN/NIN even when it is something
  else, by design — leaking an identity number is the worse error.
- The audit log's hash chain detects tampering after the fact; it
  does not prevent it. Ship entries to append-only storage for
  real deployments.
