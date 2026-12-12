# Contributing to Shodan-Go

Thanks for your interest in contributing! Whether you're reporting a bug, proposing a new Shodan endpoint, or opening a pull request, your help is welcome.

## Development setup

Requirements:
- Go 1.25+
- `golangci-lint` v2.x
- Python 3 (for regenerating `docs/DOCUMENTATION.md`)

```bash
git clone https://github.com/mar0ls/shodan_go.git
cd shodan_go
make build
```

## Before opening a pull request

Run the full local verification suite (matching CI):

```bash
make test
make lint
make docs
git diff --exit-code docs/DOCUMENTATION.md
```

Guidelines:
- Keep the project zero-dependency (Go standard library only) unless there is a compelling reason.
- Add `httptest`-based unit tests for every new API method, CLI flag, or bug fix.
- Never log, hardcode, or leak `SHODAN_API_KEY` in error messages or test fixtures.
- Update `README.md`, `docs/RECIPES.md`, and `scripts/generate_docs.py` when adding commands or flags.
- Follow conventional commit prefixes (`feat`, `fix`, `refactor`, `test`, `docs`, `chore`).
