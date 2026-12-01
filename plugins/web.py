"""Web plugin (`scalpel web`): raw HTTP parsing, replay, diff, and async load testing."""

import asyncio
import difflib
import math
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import httpx
import typer
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from scalpel_cli.output import (
    InputError,
    ScalpelError,
    console,
    emit_json,
    handle_errors,
)
from scalpel_cli.plugin_base import BasePlugin

web_app = typer.Typer(
    name="web",
    help="HTTP utilities: parse raw requests, replay, diff responses, and load test.",
    no_args_is_help=True,
)

# Earliest blank-line boundary across CRLF, LF, CR, and mixed line endings.
# Negative lookahead `(?!\n)` prevents a single CRLF from backtracking into `\r` + `\n`.
_HEAD_BODY_BOUNDARY_RE = re.compile(r"(?:\r\n|\n|\r(?!\n))(?:\r\n|\n|\r(?!\n))")
_MAX_DIFF_LINES = 20_000
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_CONFLICTING_FRAMING_HEADERS = {"content-length", "transfer-encoding"}


@dataclass
class RawHttpRequest:
    """Parsed representation of a raw HTTP request."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    warnings: list[str] = field(default_factory=list)


def _has_ctl_break(value: str) -> bool:
    """Return True if `value` contains CR, LF, or NUL control bytes."""
    return "\r" in value or "\n" in value or "\x00" in value


def _strip_ows(value: str) -> str:
    """Trim only RFC 9110 optional whitespace (SP/HTAB), preserving non-ASCII bytes."""
    return value.strip(" \t")


def _check_framing_warnings(header_pairs: list[tuple[str, str]]) -> list[str]:
    """Detect ambiguous Content-Length / Transfer-Encoding combinations (RFC 9112 §6.3)."""
    warnings: list[str] = []
    cl_values: list[str] = []
    saw_te = False

    for name, value in header_pairs:
        low = name.lower()
        if low == "transfer-encoding":
            saw_te = True
            codings = [c.strip() for c in value.lower().split(",") if c.strip()]
            if not codings or codings[-1] != "chunked" or codings.count("chunked") != 1:
                warnings.append(f"Non-standard Transfer-Encoding value: '{value}'.")
        elif low == "content-length":
            for part in value.split(","):
                item = _strip_ows(part)
                if not item or not item.isascii() or not item.isdigit():
                    warnings.append(f"Malformed Content-Length value: '{value}'.")
                else:
                    cl_values.append(item)

    if len(set(cl_values)) > 1:
        warnings.append(f"Conflicting Content-Length headers: {', '.join(cl_values)}.")
    if saw_te and cl_values:
        warnings.append("Both Transfer-Encoding and Content-Length headers are present.")
    return warnings


def parse_raw_http(
    raw: str,
    default_scheme: str = "https",
    fallback_url: Optional[str] = None,
) -> RawHttpRequest:
    """Parse raw HTTP request text (CRLF, LF, or mixed) into a `RawHttpRequest`."""
    text = raw.lstrip("\r\n")
    if not text.strip():
        raise InputError("Raw HTTP request is empty.")

    # Locate the earliest header/body blank line so body content cannot hijack the split.
    match = _HEAD_BODY_BOUNDARY_RE.search(text)
    if match:
        head_raw = text[: match.start()]
        body_raw = text[match.end() :]
    else:
        head_raw, body_raw = text, ""

    lines = re.split(r"\r\n|\n|\r", head_raw)
    request_line_parts = lines[0].strip().split()
    if len(request_line_parts) < 2:
        raise InputError(f"Malformed HTTP request line: '{lines[0]}'")

    method = request_line_parts[0].upper()
    target = request_line_parts[1]
    if _has_ctl_break(method) or _has_ctl_break(target):
        raise InputError("Request line contains forbidden control characters.")

    header_pairs: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        # RFC 9112 §5.2 obs-fold: leading SP/HTAB continues the previous header value.
        if line[0] in (" ", "\t"):
            cont = _strip_ows(line)
            if header_pairs and cont:
                prev_k, prev_v = header_pairs[-1]
                header_pairs[-1] = (prev_k, f"{prev_v} {cont}" if prev_v else cont)
            continue
        if ":" not in line:
            raise InputError(f"Malformed HTTP header line: '{line}'")
        name, value = line.split(":", 1)
        key = _strip_ows(name)
        val = _strip_ows(value)
        if not key:
            raise InputError(f"Empty header name in line: '{line}'")
        if _has_ctl_break(key) or _has_ctl_break(val):
            raise InputError(f"Header '{key}' contains forbidden control characters.")
        header_pairs.append((key, val))

    warnings = _check_framing_warnings(header_pairs)
    headers: dict[str, str] = {}
    for key, val in header_pairs:
        # Collapse case-insensitive duplicates cleanly while preserving last value.
        existing = next((k for k in headers if k.lower() == key.lower()), None)
        if existing is not None and existing != key:
            del headers[existing]
        headers[key] = val

    if target.startswith(("http://", "https://")):
        url = target
    elif fallback_url:
        url = fallback_url
    else:
        host = ""
        for k, v in headers.items():
            if k.strip().lower() == "host":
                host = v.strip()
                break
        if not host:
            raise InputError(
                "Missing 'Host' header for relative request target. "
                "Add a Host header or pass --url."
            )
        normalized_target = target if target.startswith("/") else f"/{target}"
        url = f"{default_scheme}://{host}{normalized_target}"

    body = body_raw.encode("utf-8") if body_raw else None
    return RawHttpRequest(
        method=method,
        url=url,
        headers=headers,
        body=body,
        warnings=warnings,
    )


def apply_overrides(
    req: RawHttpRequest,
    url: Optional[str] = None,
    method: Optional[str] = None,
    header_overrides: Optional[list[str]] = None,
) -> RawHttpRequest:
    """Return a copy of `req` with optional URL, method, and case-insensitive header overrides."""
    if url is not None and _has_ctl_break(url):
        raise InputError("Override URL contains forbidden control characters.")
    if method is not None and _has_ctl_break(method):
        raise InputError("Override method contains forbidden control characters.")

    headers = dict(req.headers)
    new_url = url if url else req.url
    if url:
        # Let httpx derive Host from the overridden URL unless explicitly set in overrides.
        headers = {k: v for k, v in headers.items() if k.lower() != "host"}

    for item in header_overrides or []:
        if ":" not in item:
            raise InputError(f"Invalid header override '{item}'. Expected 'Name: Value'.")
        name, value = item.split(":", 1)
        key = _strip_ows(name)
        val = _strip_ows(value)
        if not key:
            raise InputError(f"Empty header name in override '{item}'.")
        if _has_ctl_break(key) or _has_ctl_break(val):
            raise InputError(f"Header override '{key}' contains forbidden control characters.")
        headers = {k: v for k, v in headers.items() if k.lower() != key.lower()}
        headers[key] = val

    return RawHttpRequest(
        method=method.upper() if method else req.method,
        url=new_url,
        headers=headers,
        body=req.body,
        warnings=list(req.warnings),
    )


def _load_target(
    target: str,
    default_scheme: str = "https",
    fallback_url: Optional[str] = None,
) -> RawHttpRequest:
    """Load a `RawHttpRequest` from either an `http(s)://` URL or a raw HTTP file path."""
    if target.startswith(("http://", "https://")):
        return RawHttpRequest(method="GET", url=target, headers={}, body=None)
    path = Path(target)
    if not path.is_file():
        raise InputError(f"Request file not found: '{target}'")
    return parse_raw_http(
        path.read_text(encoding="utf-8"),
        default_scheme=default_scheme,
        fallback_url=fallback_url,
    )


def _outbound_headers(headers: dict[str, str]) -> dict[str, str]:
    """Strip conflicting framing headers so httpx emits unambiguous wire framing."""
    return {k: v for k, v in headers.items() if k.lower() not in _CONFLICTING_FRAMING_HEADERS}


async def execute_request(
    req: RawHttpRequest,
    timeout: float = 10.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Execute one HTTP request asynchronously via `httpx.AsyncClient`."""
    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
            resp = await client.request(
                method=req.method,
                url=req.url,
                headers=_outbound_headers(req.headers),
                content=req.body,
            )
    except httpx.HTTPError as exc:
        raise ScalpelError(f"HTTP request failed ({req.method} {req.url}): {exc}") from exc

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    return {
        "method": req.method,
        "url": str(resp.url),
        "status_code": resp.status_code,
        "reason": resp.reason_phrase,
        "elapsed_ms": elapsed_ms,
        "content_length": len(resp.content),
        "headers": dict(resp.headers),
        "body": resp.text,
    }


def compute_response_diff(
    resp_a: dict[str, Any],
    resp_b: dict[str, Any],
    label_a: str = "response_a",
    label_b: str = "response_b",
) -> dict[str, Any]:
    """Compare status, content-length, headers, and bounded unified body diff."""
    headers_a = {k.lower(): v for k, v in resp_a["headers"].items()}
    headers_b = {k.lower(): v for k, v in resp_b["headers"].items()}

    header_changes: dict[str, dict[str, Optional[str]]] = {}
    for key in sorted(set(headers_a) | set(headers_b)):
        val_a = headers_a.get(key)
        val_b = headers_b.get(key)
        if val_a != val_b:
            header_changes[key] = {"a": val_a, "b": val_b}

    def _snapshot_lines(resp: dict[str, Any]) -> tuple[list[str], bool]:
        lines = [
            f"HTTP {resp['status_code']} {resp.get('reason', '')}".strip(),
            f"Content-Length: {resp['content_length']}",
        ]
        for k in sorted(resp["headers"], key=str.lower):
            lines.append(f"{k}: {resp['headers'][k]}")
        lines.append("")
        body_lines = resp["body"].splitlines()
        budget = max(0, _MAX_DIFF_LINES - len(lines))
        truncated = len(body_lines) > budget
        lines.extend(body_lines[:budget])
        return lines, truncated

    lines_a, trunc_a = _snapshot_lines(resp_a)
    lines_b, trunc_b = _snapshot_lines(resp_b)
    truncated = trunc_a or trunc_b

    unified = "\n".join(
        difflib.unified_diff(
            lines_a,
            lines_b,
            fromfile=label_a,
            tofile=label_b,
            lineterm="",
        )
    )

    # A truncated diff only inspected a prefix and must never assert full identity.
    identical = (not truncated) and (not unified)
    return {
        "status": {"a": resp_a["status_code"], "b": resp_b["status_code"]},
        "content_length": {"a": resp_a["content_length"], "b": resp_b["content_length"]},
        "header_diff": header_changes,
        "unified_diff": unified,
        "identical": identical,
        "truncated": truncated,
    }


def _classify_load_bucket(status: Optional[int], error: Optional[str]) -> str:
    """Bucket a single load-test outcome by HTTP semantics for concurrency analysis."""
    if error is not None or status is None:
        return "transport_fail"
    if 200 <= status < 300:
        return "success_2xx"
    if status == 429:
        return "rate_limited_429"
    if status >= 500:
        return "server_error_5xx"
    if status in (409, 422, 423):
        return "contention_409_422_423"
    return "other_3xx_4xx"


async def run_load_test(
    req: RawHttpRequest,
    count: int,
    concurrency: int,
    timeout: float = 10.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Send `count` concurrent HTTP requests bounded by `concurrency` via `asyncio.gather`."""
    if count < 1:
        raise InputError("--count must be at least 1.")
    if concurrency < 1:
        raise InputError("--concurrency must be at least 1.")

    semaphore = asyncio.Semaphore(concurrency)
    headers = _outbound_headers(req.headers)

    async def _one(client: httpx.AsyncClient) -> tuple[Optional[int], float, Optional[str]]:
        async with semaphore:
            t0 = time.perf_counter()
            try:
                resp = await client.request(
                    method=req.method,
                    url=req.url,
                    headers=headers,
                    content=req.body,
                )
                return resp.status_code, (time.perf_counter() - t0) * 1000, None
            except httpx.HTTPError as exc:
                return None, (time.perf_counter() - t0) * 1000, str(exc)

    wall_start = time.perf_counter()
    async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
        results = await asyncio.gather(*(_one(client) for _ in range(count)))
    wall_ms = round((time.perf_counter() - wall_start) * 1000, 2)

    latencies = sorted(lat for _, lat, _ in results)
    status_counts = Counter(str(code) for code, _, err in results if err is None and code)
    buckets = Counter(_classify_load_bucket(code, err) for code, _, err in results)
    errors = [err for _, _, err in results if err is not None]
    p95_idx = max(0, math.ceil(0.95 * len(latencies)) - 1)

    noise = (
        buckets["transport_fail"]
        + buckets["rate_limited_429"]
        + buckets["server_error_5xx"]
        + buckets["other_3xx_4xx"]
    )
    ok_2xx = buckets["success_2xx"]
    inconclusive = noise * 2 > count
    contention_split = (
        not inconclusive
        and ok_2xx > 1
        and ok_2xx < count
        and buckets["contention_409_422_423"] > 0
    )
    write_all_succeeded = (
        not inconclusive
        and ok_2xx == count
        and req.method.upper() not in _SAFE_METHODS
        and count >= 2
    )

    return {
        "target": req.url,
        "method": req.method,
        "total": count,
        "concurrency": concurrency,
        "succeeded": count - len(errors),
        "failed": len(errors),
        "wall_ms": wall_ms,
        "status_codes": dict(sorted(status_counts.items())),
        "buckets": dict(sorted(buckets.items())),
        "concurrency_signals": {
            "inconclusive": inconclusive,
            "contention_split": contention_split,
            "write_all_succeeded": write_all_succeeded,
        },
        "latency_ms": {
            "min": round(latencies[0], 2),
            "avg": round(sum(latencies) / len(latencies), 2),
            "p95": round(latencies[p95_idx], 2),
            "max": round(latencies[-1], 2),
        },
        "errors": errors[:10],
    }


def _render_headers_table(title: str, headers: dict[str, str]) -> Table:
    """Build a Rich table of HTTP headers."""
    table = Table(title=title, show_lines=False)
    table.add_column("Header", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")
    for k, v in headers.items():
        table.add_row(k, v)
    return table


@web_app.command("parse")
@handle_errors
def web_parse(
    request_file: Path = typer.Argument(..., help="Path to raw HTTP request text file."),
    scheme: str = typer.Option("https", "--scheme", help="Default scheme for relative targets."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export result to JSON file."),
) -> None:
    """Parse and inspect a raw HTTP request file."""
    if not request_file.is_file():
        raise InputError(f"Request file not found: '{request_file}'")
    req = parse_raw_http(request_file.read_text(encoding="utf-8"), default_scheme=scheme)

    payload = {
        "method": req.method,
        "url": req.url,
        "headers": req.headers,
        "body": req.body.decode("utf-8", errors="replace") if req.body else None,
        "warnings": req.warnings,
    }
    console.print(Panel(f"[bold green]{req.method}[/bold green] {req.url}", title="Parsed Request"))
    console.print(_render_headers_table("Headers", req.headers))
    if req.warnings:
        console.print(
            Panel("\n".join(req.warnings), title="Framing Warnings", border_style="yellow")
        )
    if payload["body"]:
        console.print(Panel(payload["body"][:2000], title="Body"))
    emit_json(payload, json_out)


@web_app.command("replay")
@handle_errors
def web_replay(
    request_file: Path = typer.Argument(..., help="Path to raw HTTP request text file."),
    url: Optional[str] = typer.Option(None, "--url", help="Override target URL."),
    method: Optional[str] = typer.Option(None, "--method", "-X", help="Override HTTP method."),
    header: Optional[list[str]] = typer.Option(
        None, "--header", "-H", help="Override or add header ('Name: Value'). Repeatable."
    ),
    scheme: str = typer.Option("https", "--scheme", help="Default scheme for relative targets."),
    timeout: float = typer.Option(10.0, "--timeout", help="Request timeout in seconds."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export result to JSON file."),
) -> None:
    """Replay a raw HTTP request with optional method, URL, and header overrides."""
    if not request_file.is_file():
        raise InputError(f"Request file not found: '{request_file}'")
    req = parse_raw_http(
        request_file.read_text(encoding="utf-8"),
        default_scheme=scheme,
        fallback_url=url,
    )
    req = apply_overrides(req, url=url, method=method, header_overrides=header)
    resp = asyncio.run(execute_request(req, timeout=timeout))

    status_style = "green" if resp["status_code"] < 400 else "red"
    summary = (
        f"[bold {status_style}]{resp['status_code']} {resp['reason']}[/bold {status_style}]  "
        f"[dim]{resp['elapsed_ms']} ms · {resp['content_length']} bytes[/dim]\n"
        f"{resp['method']} {resp['url']}"
    )
    console.print(Panel(summary, title="HTTP Response"))
    console.print(_render_headers_table("Response Headers", resp["headers"]))
    if resp["body"]:
        preview = resp["body"][:2000]
        if len(resp["body"]) > 2000:
            preview += "\n... (truncated)"
        console.print(Panel(preview, title="Body Preview"))
    emit_json(resp, json_out)


@web_app.command("diff")
@handle_errors
def web_diff(
    target_a: str = typer.Argument(..., help="First raw HTTP file path or URL."),
    target_b: str = typer.Argument(..., help="Second raw HTTP file path or URL."),
    url_a: Optional[str] = typer.Option(None, "--url-a", help="Override URL for target A."),
    url_b: Optional[str] = typer.Option(None, "--url-b", help="Override URL for target B."),
    header: Optional[list[str]] = typer.Option(
        None, "--header", "-H", help="Override header on both requests ('Name: Value')."
    ),
    scheme: str = typer.Option("https", "--scheme", help="Default scheme for relative targets."),
    timeout: float = typer.Option(10.0, "--timeout", help="Request timeout in seconds."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export diff to JSON file."),
) -> None:
    """Compare two HTTP responses (status, content-length, headers, unified diff)."""
    req_a = apply_overrides(
        _load_target(target_a, scheme, fallback_url=url_a), url=url_a, header_overrides=header
    )
    req_b = apply_overrides(
        _load_target(target_b, scheme, fallback_url=url_b), url=url_b, header_overrides=header
    )

    async def _fetch_both() -> tuple[dict[str, Any], dict[str, Any]]:
        res_a, res_b = await asyncio.gather(
            execute_request(req_a, timeout=timeout),
            execute_request(req_b, timeout=timeout),
        )
        return res_a, res_b

    resp_a, resp_b = asyncio.run(_fetch_both())
    diff_data = compute_response_diff(resp_a, resp_b, label_a=target_a, label_b=target_b)

    summary = Table(title="Response Comparison")
    summary.add_column("Metric", style="cyan")
    summary.add_column("A", style="white")
    summary.add_column("B", style="white")
    summary.add_row("Status", str(diff_data["status"]["a"]), str(diff_data["status"]["b"]))
    summary.add_row(
        "Content-Length",
        str(diff_data["content_length"]["a"]),
        str(diff_data["content_length"]["b"]),
    )
    summary.add_row("Changed Headers", str(len(diff_data["header_diff"])), "")
    console.print(summary)

    if diff_data["truncated"]:
        console.print(
            f"[yellow]Notice:[/yellow] Diff capped at {_MAX_DIFF_LINES} lines; identity not asserted."
        )
    if diff_data["identical"]:
        console.print("[green]Responses are identical.[/green]")
    elif diff_data["unified_diff"]:
        console.print(
            Panel(
                Syntax(diff_data["unified_diff"], "diff", theme="monokai"),
                title="Unified Diff",
            )
        )
    emit_json(diff_data, json_out)


@web_app.command("load")
@handle_errors
def web_load(
    target: str = typer.Argument(..., help="Raw HTTP request file path or target URL."),
    count: int = typer.Option(10, "--count", "-n", help="Total number of requests to send."),
    concurrency: int = typer.Option(
        5, "--concurrency", "-c", help="Maximum concurrent requests."
    ),
    url: Optional[str] = typer.Option(None, "--url", help="Override target URL."),
    method: Optional[str] = typer.Option(None, "--method", "-X", help="Override HTTP method."),
    header: Optional[list[str]] = typer.Option(
        None, "--header", "-H", help="Override header ('Name: Value'). Repeatable."
    ),
    scheme: str = typer.Option("https", "--scheme", help="Default scheme for relative targets."),
    timeout: float = typer.Option(10.0, "--timeout", help="Per-request timeout in seconds."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export metrics to JSON file."),
) -> None:
    """Run an async concurrent load test against an endpoint."""
    req = apply_overrides(
        _load_target(target, scheme, fallback_url=url),
        url=url,
        method=method,
        header_overrides=header,
    )
    stats = asyncio.run(
        run_load_test(req, count=count, concurrency=concurrency, timeout=timeout)
    )

    table = Table(title=f"Load Test: {stats['method']} {stats['target']}")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Requests", f"{stats['total']} (concurrency={stats['concurrency']})")
    table.add_row(
        "Succeeded / Failed",
        f"[green]{stats['succeeded']}[/green] / [red]{stats['failed']}[/red]",
    )
    table.add_row("Wall Time", f"{stats['wall_ms']} ms")
    lat = stats["latency_ms"]
    table.add_row(
        "Latency (min/avg/p95/max)",
        f"{lat['min']} / {lat['avg']} / {lat['p95']} / {lat['max']} ms",
    )
    status_str = ", ".join(f"{k}: {v}" for k, v in stats["status_codes"].items()) or "none"
    table.add_row("Status Codes", status_str)
    buckets_str = ", ".join(f"{k}={v}" for k, v in stats["buckets"].items())
    table.add_row("Outcome Buckets", buckets_str)
    console.print(table)

    signals = stats["concurrency_signals"]
    if signals["contention_split"]:
        console.print(
            "[yellow]Concurrency note:[/yellow] Multiple 2xx responses observed alongside "
            "409/422/423 contention rejections."
        )
    elif signals["write_all_succeeded"]:
        console.print(
            "[yellow]Concurrency note:[/yellow] All concurrent non-safe requests returned 2xx."
        )
    if stats["errors"]:
        console.print(Panel("\n".join(stats["errors"]), title="Sample Errors", border_style="red"))
    emit_json(stats, json_out)


class WebPlugin(BasePlugin):
    """Plugin registering HTTP parsing, replay, diff, and load-testing commands."""

    name = "web"
    description = "HTTP request parser, replayer, response differ, and async load tester."

    def register(self, app: typer.Typer) -> None:
        """Register the `web` Typer sub-application."""
        app.add_typer(web_app, name=self.name, help=self.description)
