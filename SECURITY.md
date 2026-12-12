# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

## Reporting a Vulnerability

If you discover a security vulnerability (for example, API key leakage, path traversal, or command/URL injection), please report it responsibly:

- Open a private security advisory via GitHub Security Advisories on [mar0ls/shodan_go](https://github.com/mar0ls/shodan_go/security/advisories/new), or contact the maintainer privately before public disclosure.
- Please include reproduction steps, affected version/commit, and any suggested mitigation.

## Security Design Principles

- `SHODAN_API_KEY` is read exclusively from the environment and stripped from `*url.Error` messages via `sanitizeErr`.
- All path segments (`ip`, `domain`, `id`) are encoded with `url.PathEscape`.
- `--out` paths reject upward directory traversal (`..`) and write files with `0600` permissions.
- Remote banner and DNS strings are untrusted: control characters are removed from `text`/`tsv`/`csv` output and CSV formula prefixes are neutralized. `json`/`ndjson` keep the original values.
- All HTTP requests enforce `context.Context` cancellation and timeouts.
