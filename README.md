# dsh-csp-report-doctor

Zero-token security reporting (Reporting-Endpoints, report-to, NEL) auditor: flags legacy report-uri without modern report-to, plaintext http:// report targets, unauthenticated /csp-report collectors lacking payload size limits, raw untrusted report JSON written straight to DB/logs, and missing Report-Only staging.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `csp_report_doctor_scan`: Scan security header & collector code for legacy report-uri only, plaintext http report URLs, uncapped report endpoints, unsanitized report ingestion, and missing Report-Only.
- `csp_report_doctor_generate_collector`: Generate Reporting-Endpoints header & bounded CSP report sanitizer from 'endpoint=https://report.example.com/csp maxBytes=8192'.

## Develop

```bash
npm run check
```

## License

MIT
