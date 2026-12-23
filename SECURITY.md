# Security

URLs and QR destinations receive passive local checks only. Uploads have extension/signature checks, a 12 MB per-file limit, image pixel and PDF page bounds. Flask caps request size. Uploaded documents are parsed without running macros or attachments. The server uses CSRF tokens for mutations, browser-specific ownership tokens, rate limiting, parameterized SQLite queries, escaping in the UI, security headers and redaction before persistence or Gemini use.

Account passwords are stored with Werkzeug password hashes. Account actions require CSRF and use the same request limiter. All application pages and APIs require an authenticated session; static assets and health checks remain public. Email ownership is not verified, so the account email should not be treated as a trusted identity claim. Public deployment with sensitive histories needs durable storage and operational controls for account recovery and abuse prevention.

Limitations: the in-memory rate limiter is per process and SQLite data is local. A public multi-user deployment requires durable storage, account recovery and email verification, stronger distributed rate limiting and an external security review. Dependency scanning is not automated. Do not treat a local score as authoritative verification.

Dependency audit on 2026-12-22 found one advisory for Pillow 13.0.0 (CVE-2026-137940). The reported crash requires a TIFF mode-I image and ImageMath division/modulo; this application accepts only PNG, JPEG and WebP and does not call ImageMath. PyPI had no 13.1.0 release available during the audit. Upgrade Pillow when a fixed release is published and rerun `python -m pip_audit -r requirements.txt`.
