# Scalpel CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Scalpel, an installable Python 3.10+ plugin-based developer CLI (`scalpel`) providing HTTP (`web`), JWT (`jwt`), and URL (`url`) debugging utilities with Rich terminal UI and JSON export.

**Architecture:** A minimal core package (`scalpel_cli/`) defines `BasePlugin`, shared Rich/JSON output and error-to-exit-code handling, and a Typer root app that dynamically discovers and registers `BasePlugin` subclasses from `plugins/*.py` via `importlib.util`. Each feature domain (`web`, `jwt`, `url`) is a self-contained plugin file exporting one `BasePlugin` subclass that mounts its own Typer sub-application.

**Tech Stack:** Python 3.10+, Typer (`>=0.12`), Rich (`>=13.7`), httpx (`>=0.27`), PyJWT (`>=2.8`) + cryptography (`>=42.0`), pytest (`>=8.0`), setuptools (`pyproject.toml`).

**Spec:** User prompt specification (Scalpel MVP — `web`, `jwt`, `url`, dynamic `plugins/`, Rich + `--json`, exit codes `0`/`1`/`2`).

## Global Constraints

- Python `>=3.10`; full type hints and concise docstrings on all modules, classes, and functions.
- Dependencies pinned in `pyproject.toml`: `typer>=0.12`, `httpx>=0.27`, `rich>=13.7`, `PyJWT>=2.8`, `cryptography>=42.0`.
- Entry point in `[project.scripts]`: `scalpel = "scalpel_cli.main:app"`; installable via `pip install -e .`.
- Dynamic plugin scanning from `plugins/` using `importlib`; each plugin file exposes a `BasePlugin` subclass with `register(self, app: typer.Typer) -> None`.
- Output defaults to Rich; every operational command supports `--json FILE` export.
- Exit codes: `0` = success, `1` = runtime/verification error, `2` = invalid user input; no raw tracebacks exposed to users.
- Keep packaging scoped to `scalpel_cli*` and `plugins*` so unrelated workspace folders (e.g. `Reference/`) are excluded.

## Review Focus

1. **Raw HTTP requests with CRLF vs LF, missing `Host`, or malformed headers** -> `parse_raw_http` normalizes line endings, preserves body bytes verbatim, and raises `InputError` (exit 2) when the request line or `Host` header (for relative paths) is missing.
2. **JWT `alg: none` or malformed token segments** -> `jwt decode`/`verify` reject non-3-segment or non-JSON base64url tokens with exit 2; `jwt verify` rejects `alg: none` and invalid signatures with exit 1 instead of silently passing.
3. **Broken plugin file dropped into `plugins/`** -> `load_plugins` catches import/registration exceptions, prints a Rich warning to stderr, and continues loading remaining valid plugins so `scalpel --version` and healthy plugins still work.
4. **Header override case-insensitivity on HTTP replay** -> overriding `-H "authorization: Bearer new"` replaces an existing `Authorization` header rather than sending duplicate headers.
5. **URL build with comments/blank lines and invalid base URL** -> `url build` ignores blank lines and `#` comments in external text files, validates the base URL up front (exit 2 on failure), and handles leading/trailing slashes cleanly when joining paths.

---

## File Structure

- `pyproject.toml` — Package metadata, pinned dependencies, `scalpel` entry point, setuptools package discovery (`scalpel_cli*`, `plugins*`).
- `.gitignore` — Standard Python/pytest/venv/build ignores.
- `scalpel_cli/__init__.py` — Exports `__version__ = "0.1.0"`.
- `scalpel_cli/plugin_base.py` — `BasePlugin` ABC (`name`, `description`, `register(app: typer.Typer) -> None`).
- `scalpel_cli/output.py` — Exit code constants, `ScalpelError`/`InputError`, Rich `console`/`err_console`, `fail()`, `emit_json()`, and `@handle_errors` decorator.
- `scalpel_cli/main.py` — Root Typer `app`, `--version` callback, and `load_plugins(target_app, plugins_dir)` via `importlib.util`.
- `plugins/__init__.py` — Marks `plugins` as a distributable package directory.
- `plugins/web.py` — `WebPlugin`: `parse`, `replay`, `diff`, `load` subcommands + raw HTTP parser and async `httpx` helpers.
- `plugins/jwt.py` — `JwtPlugin`: `decode`, `verify`, `modify`, `diff` subcommands + base64url/PyJWT helpers.
- `plugins/url.py` — `UrlPlugin`: `parse` (validator) and `build` (dynamic builder with encoding variants).
- `examples/` — Sample raw HTTP requests (`sample_request.http`, `sample_request_alt.http`) and URL builder lists (`paths.txt`, `schemes.txt`).
- `tests/test_smoke.py` — Smoke and behavior tests covering CLI `--version`, plugin discovery, `jwt`, `web` (mocked transport), and `url`.
- `README.md` — Install steps, command usage examples, and plugin authoring guide.

---

### Task 1: Packaging & Core Plugin Framework

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: `scalpel_cli/__init__.py`
- Create: `scalpel_cli/plugin_base.py`
- Create: `scalpel_cli/output.py`
- Create: `scalpel_cli/main.py`
- Create: `plugins/__init__.py`
- Test: `tests/test_smoke.py`

**Interfaces:**
- Produces:
  - `scalpel_cli.__version__: str`
  - `scalpel_cli.plugin_base.BasePlugin` (`name: str`, `description: str`, abstract `register(self, app: typer.Typer) -> None`)
  - `scalpel_cli.output`: `EXIT_OK = 0`, `EXIT_ERROR = 1`, `EXIT_USAGE = 2`, `ScalpelError(message: str, exit_code: int = 1)`, `InputError(message: str)`, `console`, `err_console`, `fail(message: str, code: int = 1) -> NoReturn`, `emit_json(data: Any, path: Path | None) -> None`, `handle_errors(fn)`
  - `scalpel_cli.main`: `app: typer.Typer`, `load_plugins(target_app: typer.Typer, plugins_dir: Path | None = None) -> list[BasePlugin]`

- [ ] **Step 1: Create `pyproject.toml` and `.gitignore`**
  Configure `setuptools>=68.0`, `requires-python = ">=3.10"`, dependencies `typer>=0.12`, `httpx>=0.27`, `rich>=13.7`, `PyJWT>=2.8`, `cryptography>=42.0`, optional `dev = ["pytest>=8.0"]`, `[project.scripts] scalpel = "scalpel_cli.main:app"`, and `[tool.setuptools.packages.find]` with `include = ["scalpel_cli*", "plugins*"]`.

- [ ] **Step 2: Implement `scalpel_cli/__init__.py`, `scalpel_cli/plugin_base.py`, and `scalpel_cli/output.py`**
  Define `BasePlugin(ABC)`, structured errors (`ScalpelError`, `InputError`), Rich stderr error rendering (`fail`), JSON writer (`emit_json`), and `@handle_errors` so no raw traceback escapes.

- [ ] **Step 3: Implement `scalpel_cli/main.py` and `plugins/__init__.py`**
  Configure `app = typer.Typer(name="scalpel", no_args_is_help=True, pretty_exceptions_enable=False)`, eager `--version`/`-V` callback exiting 0, and `load_plugins()` using `importlib.util.spec_from_file_location` over sorted `*.py` files (skipping `_*`), catching broken plugins cleanly.

---

### Task 2: Web Plugin (`plugins/web.py`)

**Files:**
- Create: `plugins/web.py`
- Create: `examples/sample_request.http`
- Create: `examples/sample_request_alt.http`

**Interfaces:**
- Consumes: `BasePlugin`, `ScalpelError`, `InputError`, `console`, `emit_json`, `handle_errors`
- Produces:
  - `RawHttpRequest(method: str, url: str, headers: dict[str, str], body: bytes | None)`
  - `parse_raw_http(raw: str, default_scheme: str = "https") -> RawHttpRequest`
  - `apply_overrides(req: RawHttpRequest, url: str | None, method: str | None, headers: list[str]) -> RawHttpRequest`
  - `WebPlugin(BasePlugin)` registering `scalpel web` with `parse`, `replay`, `diff`, and `load`

- [ ] **Step 1: Implement `parse_raw_http` and `apply_overrides`**
  Normalize `\r\n` to `\n`, split header/body on `\n\n`, resolve relative targets with `Host` + `default_scheme`, drop stale `Content-Length` when replaying, and perform case-insensitive header override replacement.

- [ ] **Step 2: Implement async HTTP execution, diffing, and load testing**
  Use `httpx.AsyncClient` for `replay`, `diff` (`difflib.unified_diff` across status, content-length, headers, and body), and `load` (`asyncio.Semaphore` + `asyncio.gather` reporting counts, status distribution, and min/avg/p95/max latency). Support optional custom `transport` injection on internal helpers for deterministic tests.

- [ ] **Step 3: Wire Typer commands under `WebPlugin.register(app)`**
  Expose `parse`, `replay`, `diff`, `load` with Rich tables/panels and `--json FILE` export.

---

### Task 3: JWT Plugin (`plugins/jwt.py`)

**Files:**
- Create: `plugins/jwt.py`

**Interfaces:**
- Consumes: `BasePlugin`, `ScalpelError`, `InputError`, `EXIT_ERROR`, `console`, `emit_json`, `handle_errors`
- Produces:
  - `decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], str]`
  - `parse_typed_kv(items: list[str]) -> dict[str, Any]`
  - `JwtPlugin(BasePlugin)` registering `scalpel jwt` with `decode`, `verify`, `modify`, and `diff`

- [ ] **Step 1: Implement `decode_jwt_unverified`, key loading, and `parse_typed_kv`**
  Validate 3-segment JWT structure and base64url JSON decoding (raising `InputError` on invalid input). Resolve key from `--key` or `--key-file` (exit 2 if neither or both). Parse `KEY=VALUE` pairs with `json.loads` fallback to string.

- [ ] **Step 2: Implement `decode`, `verify`, `modify`, and `diff` commands**
  - `decode`: display header, payload (annotating epoch timestamps like `exp`/`iat`/`nbf`), and signature info.
  - `verify`: verify signature via `jwt.decode`, explicitly rejecting `alg: none`; exit 0 on valid, exit 1 on invalid/expired.
  - `modify`: mutate header/payload fields (`--set-header`, `--set-claim`, `--del-claim`) and re-sign with `jwt.encode`.
  - `diff`: compare headers and claims between two tokens, classifying added/removed/changed/unchanged.

---

### Task 4: URL Plugin (`plugins/url.py`)

**Files:**
- Create: `plugins/url.py`
- Create: `examples/paths.txt`
- Create: `examples/schemes.txt`

**Interfaces:**
- Consumes: `BasePlugin`, `InputError`, `EXIT_USAGE`, `console`, `emit_json`, `handle_errors`
- Produces:
  - `validate_and_parse_url(raw_url: str) -> dict[str, Any]`
  - `build_urls(base_url: str, paths: list[str] | None, schemes: list[str] | None, encoding: str = "none") -> list[dict[str, str]]`
  - `UrlPlugin(BasePlugin)` registering `scalpel url` with `parse` and `build`

- [ ] **Step 1: Implement `validate_and_parse_url` and `build_urls`**
  Validate scheme regex, host presence for hierarchical schemes, and port bounds (`1..65535`). Read line lists ignoring blanks/`#` comments, join paths cleanly, and support encodings `none`, `url`, `double`, `plus`, and `all`.

- [ ] **Step 2: Wire `parse` and `build` commands under `UrlPlugin.register(app)`**
  Render Rich component/result tables, export `--json FILE`, and exit 2 on invalid URLs or unreadable input files.

---

### Task 5: Tests, Documentation & Verification

**Files:**
- Create: `tests/test_smoke.py`
- Create: `README.md`

- [ ] **Step 1: Write `tests/test_smoke.py`**
  Pin:
  - `scalpel --version` exits 0 and prints version.
  - `scalpel jwt decode` exits 0, outputs decoded claims, and writes `--json`.
  - `scalpel jwt verify` exits 0 for valid key, 1 for wrong key / `alg: none`, 2 for malformed token.
  - `scalpel jwt modify` re-signs and `scalpel jwt diff` reports changed/added/removed claims.
  - `parse_raw_http` handles CRLF/LF and rejects missing `Host` with `InputError`; case-insensitive header override works; mocked `httpx.MockTransport` tests `replay`/`diff`/`load`.
  - `scalpel url parse` exits 0 on valid URL and 2 on invalid URL; `scalpel url build` combines external files and encodings.
  - `load_plugins` handles a broken plugin file gracefully without crashing valid plugins.

- [ ] **Step 2: Write `README.md`**
  Include installation (`pip install -e .`), CLI usage examples (`web`, `jwt`, `url`, `--json`), and a concise guide with code template for adding a custom `BasePlugin` in `plugins/`.

- [ ] **Step 3: Run verification checks**
  Compile-check all Python files (`python3 -m py_compile ...`), verify project layout and packaging metadata, and run `pytest tests/` if dependencies are available (reporting exact status if not yet installed via `pip install -e .`).
