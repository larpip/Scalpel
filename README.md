# Scalpel

Scalpel is a lightweight, plugin-based Python CLI for HTTP debugging, JWT inspection/testing, and URL manipulation. It renders structured output in the terminal with **Rich** and supports exporting any command result with `--json FILE`.

## Features

- **`scalpel web`** — Parse raw HTTP request files, replay with URL/method/header overrides (`httpx`), diff two responses (unified diff), and run async concurrent load tests (`asyncio.gather`).
- **`scalpel jwt`** — Decode JWT headers/payloads, verify signatures (HMAC or PEM public keys, rejecting `alg: none`), modify claims/headers and re-sign for test environments, and diff two tokens.
- **`scalpel url`** — Parse and validate URLs, and dynamically build URL lists from external path/scheme files with encoding variants (`none`, `url`, `double`, `plus`, `all`).
- **Dynamic Plugin System** — Automatically discovers and registers `BasePlugin` subclasses from `plugins/*.py` via `importlib`.

## Installation

Requires **Python 3.10+**.

```bash
# Editable install (recommended for development)
pip install -e .

# With pytest for running the test suite
pip install -e ".[dev]"
```

Verify installation:

```bash
scalpel --version
scalpel --help
```

## Basic Usage

Every operational command defaults to Rich terminal output and accepts `--json <file>` to export structured JSON. Exit codes: `0` (success), `1` (runtime/verification error), `2` (invalid user input).

### Web (`scalpel web`)

```bash
# Parse a raw HTTP request file
scalpel web parse examples/sample_request.http

# Replay with method/URL/header overrides and export JSON
scalpel web replay examples/sample_request.http \
  --method GET \
  -H "X-Trace-Id: dev-42" \
  --json response.json

# Diff two HTTP responses (accepts raw request files or direct URLs)
scalpel web diff examples/sample_request.http examples/sample_request_alt.http

# Async concurrent load test (20 requests, 5 concurrent)
scalpel web load examples/sample_request.http -n 20 -c 5
```

### JWT (`scalpel jwt`)

```bash
# Decode header and payload (no signature check)
scalpel jwt decode "<JWT_TOKEN>"

# Verify signature with a secret or PEM key file
scalpel jwt verify "<JWT_TOKEN>" --key "my-secret"
scalpel jwt verify "<JWT_TOKEN>" --key-file public.pem --alg RS256

# Edit header/claims and re-sign for testing
scalpel jwt modify "<JWT_TOKEN>" \
  --set-claim role=admin \
  --set-claim debug=true \
  --key "test-secret" \
  --json modified.json

# Compare headers and claims between two tokens
scalpel jwt diff "<TOKEN_A>" "<TOKEN_B>"
```

### URL (`scalpel url`)

```bash
# Parse and validate a URL
scalpel url parse "https://api.example.com:8443/v1/users?active=true#list"

# Dynamically build URLs from external path/scheme files with encoding
scalpel url build "https://api.example.com/v1" \
  --paths-file examples/paths.txt \
  --schemes-file examples/schemes.txt \
  --encoding url \
  --json built_urls.json
```

## Creating a New Plugin

Drop any `.py` file (not starting with `_`) into `plugins/` containing a subclass of `BasePlugin`:

```python
"""Example custom plugin (`scalpel hello`)."""

import typer

from scalpel_cli.output import console, handle_errors
from scalpel_cli.plugin_base import BasePlugin

hello_app = typer.Typer(name="hello", help="Example custom plugin.")


@hello_app.command("greet")
@handle_errors
def greet(name: str = typer.Argument("world", help="Name to greet.")) -> None:
    """Print a Rich greeting."""
    console.print(f"[bold green]Hello, {name}![/bold green]")


class HelloPlugin(BasePlugin):
    """Registers the `hello` subcommand group."""

    name = "hello"
    description = "Example greeting plugin."

    def register(self, app: typer.Typer) -> None:
        """Attach `hello_app` to the root Scalpel CLI."""
        app.add_typer(hello_app, name=self.name, help=self.description)
```

No manual registration is needed — `scalpel_cli/main.py` scans `plugins/` automatically on startup, so `scalpel hello greet` becomes available immediately.

## Running Tests

```bash
pytest tests/ -v
```
