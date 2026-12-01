"""Smoke and behavioral tests for Scalpel CLI and built-in plugins."""

import asyncio
import json
from pathlib import Path

import httpx
import jwt
import pytest
import typer
from typer.testing import CliRunner

from plugins.url import build_urls, validate_and_parse_url
from plugins.web import (
    apply_overrides,
    compute_response_diff,
    execute_request,
    parse_raw_http,
    run_load_test,
)
from scalpel_cli import __version__
from scalpel_cli.main import app, load_plugins
from scalpel_cli.output import InputError

runner = CliRunner()

SAMPLE_SECRET = "scalpel-test-secret-key-32-bytes!"
SAMPLE_JWT = jwt.encode(
    {"sub": "dev-123", "role": "engineer", "iat": 1700000000},
    SAMPLE_SECRET,
    algorithm="HS256",
)


def test_version_command() -> None:
    """`scalpel --version` exits with code 0 and prints the current version."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_jwt_decode_and_json_export(tmp_path: Path) -> None:
    """`scalpel jwt decode` succeeds and writes valid JSON when `--json` is set."""
    out_file = tmp_path / "decoded.json"
    result = runner.invoke(app, ["jwt", "decode", SAMPLE_JWT, "--json", str(out_file)])
    assert result.exit_code == 0
    assert "dev-123" in result.output

    exported = json.loads(out_file.read_text(encoding="utf-8"))
    assert exported["header"]["alg"] == "HS256"
    assert exported["payload"]["role"] == "engineer"


def test_jwt_verify_valid_invalid_and_malformed() -> None:
    """`scalpel jwt verify` enforces exit codes 0 (valid), 1 (invalid), and 2 (malformed)."""
    ok = runner.invoke(app, ["jwt", "verify", SAMPLE_JWT, "--key", SAMPLE_SECRET])
    assert ok.exit_code == 0
    assert "VALID" in ok.output

    bad_key = runner.invoke(app, ["jwt", "verify", SAMPLE_JWT, "--key", "wrong-secret"])
    assert bad_key.exit_code == 1
    assert "INVALID" in bad_key.output

    malformed = runner.invoke(app, ["jwt", "verify", "not-a-jwt", "--key", SAMPLE_SECRET])
    assert malformed.exit_code == 2


def test_jwt_verify_rejects_alg_none() -> None:
    """`scalpel jwt verify` rejects unsigned `alg: none` tokens."""
    # {"alg":"none","typ":"JWT"}.{"sub":"1"}.
    unsigned = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."
    res = runner.invoke(app, ["jwt", "verify", unsigned, "--key", SAMPLE_SECRET])
    assert res.exit_code == 1
    assert "INVALID" in res.output


def test_jwt_modify_and_diff(tmp_path: Path) -> None:
    """`scalpel jwt modify` re-signs with updated claims and `jwt diff` detects changes."""
    mod_file = tmp_path / "modified.json"
    new_secret = "new-testing-secret-key-32-bytes!!"
    mod = runner.invoke(
        app,
        [
            "jwt",
            "modify",
            SAMPLE_JWT,
            "--set-claim",
            "role=admin",
            "--set-claim",
            "debug=true",
            "--key",
            new_secret,
            "--json",
            str(mod_file),
        ],
    )
    assert mod.exit_code == 0
    new_token = json.loads(mod_file.read_text(encoding="utf-8"))["token"]

    verified = runner.invoke(app, ["jwt", "verify", new_token, "--key", new_secret])
    assert verified.exit_code == 0

    diff_file = tmp_path / "diff.json"
    diff = runner.invoke(app, ["jwt", "diff", SAMPLE_JWT, new_token, "--json", str(diff_file)])
    assert diff.exit_code == 0
    diff_data = json.loads(diff_file.read_text(encoding="utf-8"))
    assert diff_data["claim_diff"]["changed"]["role"] == {"token_a": "engineer", "token_b": "admin"}
    assert diff_data["claim_diff"]["added"]["debug"] is True


def test_web_raw_http_parser_and_overrides() -> None:
    """`parse_raw_http` supports CRLF/LF, rejects missing Host, and overrides headers case-insensitively."""
    raw_crlf = "POST /items HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer old\r\n\r\n{\"a\":1}"
    req = parse_raw_http(raw_crlf, default_scheme="https")
    assert req.method == "POST"
    assert req.url == "https://api.example.com/items"
    assert req.body == b'{"a":1}'

    updated = apply_overrides(req, method="put", header_overrides=["authorization: Bearer new"])
    assert updated.method == "PUT"
    auth_keys = [k for k in updated.headers if k.lower() == "authorization"]
    assert len(auth_keys) == 1
    assert updated.headers[auth_keys[0]] == "Bearer new"

    with pytest.raises(InputError):
        parse_raw_http("GET /no-host HTTP/1.1\nAccept: */*\n")


def test_web_async_replay_diff_and_load_with_mock_transport() -> None:
    """Async replay, response diff, and concurrent load tester work with `httpx.MockTransport`."""
    counter = {"calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        counter["calls"] += 1
        if request.url.path == "/v1":
            return httpx.Response(200, text="hello v1", headers={"X-Ver": "1"})
        return httpx.Response(201, text="hello v2", headers={"X-Ver": "2"})

    transport = httpx.MockTransport(handler)
    req_a = parse_raw_http("GET /v1 HTTP/1.1\nHost: mock.local\n")
    req_b = parse_raw_http("GET /v2 HTTP/1.1\nHost: mock.local\n")

    resp_a = asyncio.run(execute_request(req_a, transport=transport))
    resp_b = asyncio.run(execute_request(req_b, transport=transport))
    diff = compute_response_diff(resp_a, resp_b)
    assert diff["status"] == {"a": 200, "b": 201}
    assert diff["identical"] is False
    assert "-hello v1" in diff["unified_diff"]
    assert "+hello v2" in diff["unified_diff"]

    stats = asyncio.run(run_load_test(req_a, count=6, concurrency=3, transport=transport))
    assert stats["total"] == 6
    assert stats["succeeded"] == 6
    assert stats["failed"] == 0
    assert stats["status_codes"] == {"200": 6}


def test_url_parse_and_build(tmp_path: Path) -> None:
    """`scalpel url parse` validates URLs and `url build` expands external lists with encodings."""
    valid = runner.invoke(app, ["url", "parse", "https://example.com:8443/api/v1?x=1#top"])
    assert valid.exit_code == 0

    invalid = runner.invoke(app, ["url", "parse", "://missing-scheme"])
    assert invalid.exit_code == 2

    parsed = validate_and_parse_url("http://example.com:99999/bad-port")
    assert parsed["valid"] is False

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text("# comment\n\nusers/list\nsearch panel\n", encoding="utf-8")
    schemes_file = tmp_path / "schemes.txt"
    schemes_file.write_text("http\nhttps\n", encoding="utf-8")

    out_file = tmp_path / "urls.json"
    res = runner.invoke(
        app,
        [
            "url",
            "build",
            "https://api.example.com/v1",
            "--paths-file",
            str(paths_file),
            "--schemes-file",
            str(schemes_file),
            "--encoding",
            "url",
            "--json",
            str(out_file),
        ],
    )
    assert res.exit_code == 0
    built = json.loads(out_file.read_text(encoding="utf-8"))
    assert built["count"] == 4
    urls = [item["url"] for item in built["urls"]]
    assert "https://api.example.com/v1/search%20panel" in urls

    all_variants = build_urls("https://api.example.com", paths=["a b"], encoding="all")
    assert {item["encoding"] for item in all_variants} == {"none", "url", "double", "plus"}


def test_plugin_loader_survives_broken_plugin(tmp_path: Path) -> None:
    """A broken plugin file prints a warning without preventing healthy plugins from loading."""
    (tmp_path / "broken.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
    (tmp_path / "ok_plugin.py").write_text(
        "import typer\n"
        "from scalpel_cli.plugin_base import BasePlugin\n"
        "class OkPlugin(BasePlugin):\n"
        "    name = 'ok'\n"
        "    def register(self, app: typer.Typer) -> None:\n"
        "        @app.command('ping')\n"
        "        def ping() -> None:\n"
        "            typer.echo('pong')\n",
        encoding="utf-8",
    )

    isolated_app = typer.Typer(add_completion=False)

    @isolated_app.callback()
    def _root() -> None:
        """Keep isolated app in multi-command group mode like `scalpel_cli.main.app`."""

    loaded = load_plugins(isolated_app, plugins_dir=tmp_path)
    assert len(loaded) == 1
    assert loaded[0].name == "ok"
    res = runner.invoke(isolated_app, ["ping"])
    assert res.exit_code == 0
    assert "pong" in res.output
