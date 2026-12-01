"""JWT plugin (`scalpel jwt`): decode, verify, modify/re-sign, and diff JWT tokens."""

import base64
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import jwt
import typer
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from scalpel_cli.output import (
    EXIT_ERROR,
    InputError,
    console,
    emit_json,
    handle_errors,
)
from scalpel_cli.plugin_base import BasePlugin

jwt_app = typer.Typer(
    name="jwt",
    help="JWT utilities: decode, verify signatures, edit & re-sign, and diff claims.",
    no_args_is_help=True,
)

_TIME_CLAIMS = ("exp", "iat", "nbf")
_ALLOWED_HMAC_ALGS = {"HS256", "HS384", "HS512"}
_ALLOWED_ASYM_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
_ALLOWED_ALGS = _ALLOWED_HMAC_ALGS | _ALLOWED_ASYM_ALGS
_KID_SAFE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
_ONE_YEAR_SECS = 60 * 60 * 24 * 365


def _clean_token(token: str) -> str:
    """Strip surrounding whitespace and an optional 'Bearer ' prefix."""
    cleaned = token.strip()
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    return cleaned


def _b64url_decode_json(segment: str, label: str) -> dict[str, Any]:
    """Decode one base64url-encoded JSON object segment of a JWT."""
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(segment + padding)
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise InputError(f"Invalid JWT {label} segment: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InputError(f"JWT {label} must decode to a JSON object.")
    return parsed


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Decode compact JWS header and payload without verifying the signature."""
    cleaned = _clean_token(token)
    parts = cleaned.split(".")
    if len(parts) == 5:
        raise InputError(
            "Token has 5 segments (encrypted JWE), not a 3-segment signed JWS."
        )
    if len(parts) not in (2, 3):
        raise InputError(
            f"Malformed JWT: expected 3 dot-separated segments, got {len(parts)}."
        )
    header = _b64url_decode_json(parts[0], "header")
    payload = _b64url_decode_json(parts[1], "payload")
    signature = parts[2] if len(parts) == 3 else ""
    return header, payload, signature


def _parse_numeric_epoch(value: Any) -> Optional[float]:
    """Parse an RFC 7519 NumericDate (int/float or numeric string), returning None if invalid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def analyze_jwt_metadata(
    header: dict[str, Any],
    payload: dict[str, Any],
    now_epoch: Optional[float] = None,
) -> list[dict[str, str]]:
    """Run offline RFC/hygiene checks on decoded JWT header and payload metadata."""
    now = time.time() if now_epoch is None else now_epoch
    notes: list[dict[str, str]] = []

    alg = str(header.get("alg") or "").strip()
    alg_low = alg.lower()
    if alg_low == "none":
        notes.append(
            {"level": "warn", "code": "alg-none", "detail": "Header declares alg='none' (unsigned token)."}
        )
    elif not alg:
        notes.append(
            {"level": "warn", "code": "alg-absent", "detail": "Header is missing required 'alg' field."}
        )
    elif alg not in _ALLOWED_ALGS:
        notes.append(
            {"level": "info", "code": "alg-unknown", "detail": f"Unrecognized JWS algorithm '{alg}'."}
        )

    kid = header.get("kid")
    if isinstance(kid, str) and kid:
        if ".." in kid or any(ch not in _KID_SAFE_CHARS for ch in kid):
            notes.append(
                {
                    "level": "warn",
                    "code": "kid-characters",
                    "detail": f"Header 'kid' ({kid!r}) contains path/special characters; validate key lookup safely.",
                }
            )

    for ref_key in ("jku", "x5u"):
        if ref_key in header:
            val = header[ref_key]
            if not isinstance(val, str) or not val.strip():
                notes.append(
                    {"level": "warn", "code": f"{ref_key}-malformed", "detail": f"Header '{ref_key}' is non-string or empty."}
                )
            else:
                notes.append(
                    {
                        "level": "info",
                        "code": f"{ref_key}-present",
                        "detail": f"Header '{ref_key}' references an external key URL (not fetched offline).",
                    }
                )

    if "exp" not in payload:
        notes.append(
            {"level": "warn", "code": "exp-missing", "detail": "No 'exp' claim; token does not carry an expiry."}
        )
    else:
        exp_val = _parse_numeric_epoch(payload["exp"])
        if exp_val is None or exp_val <= 0:
            notes.append(
                {"level": "warn", "code": "exp-malformed", "detail": "Claim 'exp' is not a valid positive NumericDate."}
            )
        elif exp_val < now:
            notes.append(
                {"level": "info", "code": "exp-expired", "detail": f"Token expired (exp={int(exp_val)})."}
            )
        elif exp_val - now > _ONE_YEAR_SECS:
            notes.append(
                {"level": "info", "code": "exp-long-lived", "detail": "Token lifetime exceeds 1 year."}
            )

    return notes


def _resolve_key(key: Optional[str], key_file: Optional[Path]) -> str:
    """Resolve signing/verification key from `--key` or `--key-file`."""
    if key is not None and key_file is not None:
        raise InputError("Provide either --key or --key-file, not both.")
    if key is None and key_file is None:
        raise InputError("A key is required via --key or --key-file.")
    if key_file is not None:
        if not key_file.is_file():
            raise InputError(f"Key file not found: '{key_file}'")
        return key_file.read_text(encoding="utf-8")
    return key or ""


def _looks_like_pem(key_text: str) -> bool:
    """Return True if key material looks like a PEM-encoded asymmetric key or cert."""
    return "-----BEGIN " in key_text and "-----END " in key_text


def parse_typed_kv(items: Optional[list[str]]) -> dict[str, Any]:
    """Parse `KEY=VALUE` CLI arguments, preserving JSON types when valid."""
    parsed: dict[str, Any] = {}
    for item in items or []:
        if "=" not in item:
            raise InputError(f"Invalid assignment '{item}'. Expected 'KEY=VALUE'.")
        key, raw_value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise InputError(f"Empty key in assignment '{item}'.")
        try:
            parsed[key] = json.loads(raw_value)
        except json.JSONDecodeError:
            parsed[key] = raw_value
    return parsed


def _format_timestamps(payload: dict[str, Any]) -> dict[str, str]:
    """Format standard JWT epoch claims (`exp`, `iat`, `nbf`) safely into UTC ISO-8601."""
    formatted: dict[str, str] = {}
    for claim in _TIME_CLAIMS:
        if claim not in payload:
            continue
        epoch = _parse_numeric_epoch(payload[claim])
        if epoch is None:
            continue
        try:
            dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            formatted[claim] = "out-of-range"
            continue
        formatted[claim] = dt.isoformat()
    return formatted


def _render_json_panel(title: str, data: dict[str, Any], border_style: str = "cyan") -> None:
    """Print a pretty-formatted JSON dict inside a Rich panel."""
    pretty = json.dumps(data, indent=2, sort_keys=True)
    console.print(Panel(Syntax(pretty, "json", theme="monokai"), title=title, border_style=border_style))


def _diff_dicts(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Classify keys between two dicts into added, removed, changed, and unchanged."""
    added: dict[str, Any] = {}
    removed: dict[str, Any] = {}
    changed: dict[str, dict[str, Any]] = {}
    unchanged: dict[str, Any] = {}

    for key in sorted(set(left) | set(right)):
        in_left = key in left
        in_right = key in right
        if in_left and not in_right:
            removed[key] = left[key]
        elif in_right and not in_left:
            added[key] = right[key]
        elif left[key] != right[key]:
            changed[key] = {"token_a": left[key], "token_b": right[key]}
        else:
            unchanged[key] = left[key]

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


@jwt_app.command("decode")
@handle_errors
def jwt_decode(
    token: str = typer.Argument(..., help="JWT token string (optional 'Bearer ' prefix)."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export decoded JWT to JSON file."),
) -> None:
    """Decode and inspect a JWT header, payload, timestamps, and metadata checks."""
    header, payload, signature = decode_jwt_unverified(token)
    timestamps = _format_timestamps(payload)
    diagnostics = analyze_jwt_metadata(header, payload)

    _render_json_panel("JWT Header", header, border_style="cyan")
    _render_json_panel("JWT Payload", payload, border_style="green")
    if timestamps:
        ts_table = Table(title="Timestamps (UTC)")
        ts_table.add_column("Claim", style="cyan")
        ts_table.add_column("ISO-8601 UTC", style="white")
        for k, v in timestamps.items():
            ts_table.add_row(k, v)
        console.print(ts_table)
    if diagnostics:
        diag_table = Table(title="Metadata Checks (Offline)")
        diag_table.add_column("Level", style="bold")
        diag_table.add_column("Code", style="cyan")
        diag_table.add_column("Detail")
        for item in diagnostics:
            color = "yellow" if item["level"] == "warn" else "dim"
            diag_table.add_row(f"[{color}]{item['level']}[/{color}]", item["code"], item["detail"])
        console.print(diag_table)
    console.print(f"[dim]Signature segment: {len(signature)} chars[/dim]")

    emit_json(
        {
            "header": header,
            "payload": payload,
            "timestamps_utc": timestamps,
            "diagnostics": diagnostics,
            "signature": signature,
        },
        json_out,
    )


@jwt_app.command("verify")
@handle_errors
def jwt_verify(
    token: str = typer.Argument(..., help="JWT token string to verify."),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="HMAC secret or PEM public key."),
    key_file: Optional[Path] = typer.Option(None, "--key-file", help="Path to secret/PEM key file."),
    alg: Optional[str] = typer.Option(None, "--alg", help="Expected algorithm (e.g. HS256, RS256)."),
    verify_exp: bool = typer.Option(True, "--verify-exp/--no-verify-exp", help="Validate exp claim."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export verification result to JSON."),
) -> None:
    """Verify a JWT signature strictly, rejecting `alg: none` and mismatched key types."""
    cleaned = _clean_token(token)
    header, _, signature = decode_jwt_unverified(cleaned)
    resolved_key = _resolve_key(key, key_file)

    header_alg = str(header.get("alg") or "").strip()
    algorithm = (alg or header_alg).strip()

    if not algorithm or algorithm.lower() == "none" or header_alg.lower() == "none":
        result = {
            "valid": False,
            "algorithm": algorithm or None,
            "error": "Unsigned or unsupported JWT algorithm ('none' is rejected).",
        }
        console.print(f"[bold red]INVALID:[/bold red] {result['error']}")
        emit_json(result, json_out)
        raise typer.Exit(code=EXIT_ERROR)

    if algorithm not in _ALLOWED_ALGS:
        result = {
            "valid": False,
            "algorithm": algorithm,
            "error": f"Unsupported verification algorithm '{algorithm}'.",
        }
        console.print(f"[bold red]INVALID:[/bold red] {result['error']}")
        emit_json(result, json_out)
        raise typer.Exit(code=EXIT_ERROR)

    if not signature:
        result = {
            "valid": False,
            "algorithm": algorithm,
            "error": "Token has an empty signature segment.",
        }
        console.print(f"[bold red]INVALID:[/bold red] {result['error']}")
        emit_json(result, json_out)
        raise typer.Exit(code=EXIT_ERROR)

    # Guard against asymmetric-key / HMAC algorithm mismatch.
    if algorithm in _ALLOWED_HMAC_ALGS and _looks_like_pem(resolved_key):
        result = {
            "valid": False,
            "algorithm": algorithm,
            "error": "Refusing to verify an HMAC algorithm using a PEM-formatted key.",
        }
        console.print(f"[bold red]INVALID:[/bold red] {result['error']}")
        emit_json(result, json_out)
        raise typer.Exit(code=EXIT_ERROR)

    try:
        verified_payload = jwt.decode(
            cleaned,
            resolved_key,
            algorithms=[algorithm],
            options={"verify_exp": verify_exp},
        )
    except jwt.InvalidTokenError as exc:
        result = {"valid": False, "algorithm": algorithm, "error": str(exc)}
        console.print(f"[bold red]INVALID:[/bold red] {exc}")
        emit_json(result, json_out)
        raise typer.Exit(code=EXIT_ERROR)

    console.print(f"[bold green]VALID[/bold green] (alg={algorithm})")
    _render_json_panel("Verified Payload", verified_payload, border_style="green")
    emit_json(
        {"valid": True, "algorithm": algorithm, "header": header, "payload": verified_payload},
        json_out,
    )


@jwt_app.command("modify")
@handle_errors
def jwt_modify(
    token: str = typer.Argument(..., help="Existing JWT token to edit and re-sign."),
    set_header: Optional[list[str]] = typer.Option(
        None, "--set-header", help="Set header field ('KEY=VALUE'). Repeatable."
    ),
    set_claim: Optional[list[str]] = typer.Option(
        None, "--set-claim", "-c", help="Set payload claim ('KEY=VALUE'). Repeatable."
    ),
    del_claim: Optional[list[str]] = typer.Option(
        None, "--del-claim", help="Delete a payload claim key. Repeatable."
    ),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="New signing secret or private PEM key."),
    key_file: Optional[Path] = typer.Option(None, "--key-file", help="Path to signing key file."),
    alg: Optional[str] = typer.Option(
        None, "--alg", help="Signing algorithm override (default: token alg or HS256)."
    ),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export modified JWT to JSON."),
) -> None:
    """Edit specific JWT header/payload fields and re-sign with a new key (for testing)."""
    header, payload, _ = decode_jwt_unverified(token)
    resolved_key = _resolve_key(key, key_file)

    header.update(parse_typed_kv(set_header))
    payload.update(parse_typed_kv(set_claim))
    for claim_key in del_claim or []:
        payload.pop(claim_key, None)

    algorithm = (alg or str(header.get("alg") or "HS256")).strip()
    if algorithm.lower() == "none" or algorithm not in _ALLOWED_ALGS:
        raise InputError(
            f"Unsupported signing algorithm '{algorithm}'. Choose a standard JWS algorithm (e.g. HS256, RS256)."
        )

    extra_headers = {k: v for k, v in header.items() if k != "alg"}
    try:
        new_token = jwt.encode(payload, resolved_key, algorithm=algorithm, headers=extra_headers)
    except Exception as exc:
        raise InputError(f"Failed to sign JWT with algorithm '{algorithm}': {exc}") from exc

    new_header, new_payload, _ = decode_jwt_unverified(new_token)
    _render_json_panel("Updated Header", new_header, border_style="cyan")
    _render_json_panel("Updated Payload", new_payload, border_style="green")
    console.print(Panel(new_token, title="Re-signed JWT", border_style="yellow"))
    emit_json({"token": new_token, "header": new_header, "payload": new_payload}, json_out)


@jwt_app.command("diff")
@handle_errors
def jwt_diff(
    token_a: str = typer.Argument(..., help="First JWT token."),
    token_b: str = typer.Argument(..., help="Second JWT token."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export claim diff to JSON."),
) -> None:
    """Compare headers and payload claims between two JWT tokens."""
    header_a, payload_a, _ = decode_jwt_unverified(token_a)
    header_b, payload_b, _ = decode_jwt_unverified(token_b)

    result = {
        "header_diff": _diff_dicts(header_a, header_b),
        "claim_diff": _diff_dicts(payload_a, payload_b),
    }

    for section_title, diff in (("Header Diff", result["header_diff"]), ("Claim Diff", result["claim_diff"])):
        table = Table(title=section_title)
        table.add_column("Key", style="cyan")
        table.add_column("Status", style="bold")
        table.add_column("Token A")
        table.add_column("Token B")

        for k, v in diff["changed"].items():
            table.add_row(k, "[yellow]changed[/yellow]", json.dumps(v["token_a"]), json.dumps(v["token_b"]))
        for k, v in diff["added"].items():
            table.add_row(k, "[green]added[/green]", "-", json.dumps(v))
        for k, v in diff["removed"].items():
            table.add_row(k, "[red]removed[/red]", json.dumps(v), "-")
        for k, v in diff["unchanged"].items():
            table.add_row(k, "[dim]same[/dim]", json.dumps(v), json.dumps(v))

        console.print(table)

    emit_json(result, json_out)


class JwtPlugin(BasePlugin):
    """Plugin registering JWT decode, verify, modify, and diff commands."""

    name = "jwt"
    description = "JWT inspector, signature verifier, claim editor, and token differ."

    def register(self, app: typer.Typer) -> None:
        """Register the `jwt` Typer sub-application."""
        app.add_typer(jwt_app, name=self.name, help=self.description)
