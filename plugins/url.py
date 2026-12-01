"""URL plugin (`scalpel url`): URL parser/validator and dynamic URL builder."""

import ipaddress
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, quote, quote_plus, urlsplit, urlunsplit

import typer
from rich.table import Table

from scalpel_cli.output import (
    EXIT_USAGE,
    InputError,
    console,
    emit_json,
    handle_errors,
)
from scalpel_cli.plugin_base import BasePlugin

url_app = typer.Typer(
    name="url",
    help="URL utilities: parse/validate URLs and dynamically build URL variations.",
    no_args_is_help=True,
)

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")
_HIERARCHICAL_SCHEMES = {"http", "https", "ws", "wss", "ftp"}
_ENCODINGS = ("none", "url", "double", "plus")
_EXTRA_ENCODINGS = ("full",)


def _parse_ipv4_any_notation(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse canonical or alternate IPv4 notations (decimal, hex, octal, short form)."""
    if not host or any(ch.isspace() for ch in host):
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0"):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    # POSIX inet_aton semantics: 1, 2, 3, or 4 dotted parts.
    if len(nums) == 1:
        ip_int = nums[0]
        if ip_int > 0xFFFFFFFF:
            return None
    elif len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        ip_int = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        ip_int = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(n > 0xFF for n in nums):
            return None
        ip_int = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]

    return ipaddress.IPv4Address(ip_int)


def _analyze_host(host: Optional[str]) -> dict[str, Any]:
    """Normalize IPv4/IPv6/IDN hostnames offline without DNS lookups."""
    if not host:
        return {"canonical_host": None, "ip_scope": None, "punycode": None}

    # Check IPv6 first, then canonical or alternate IPv4 notations.
    ip_obj: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = _parse_ipv4_any_notation(host)

    if ip_obj is not None:
        if ip_obj.is_loopback:
            scope = "loopback"
        elif ip_obj.is_link_local:
            scope = "link_local"
        elif ip_obj.is_private:
            scope = "private"
        else:
            scope = "public"
        return {
            "canonical_host": str(ip_obj),
            "ip_scope": scope,
            "punycode": None,
        }

    punycode: Optional[str] = None
    canonical = host.rstrip(".")
    try:
        ascii_host = canonical.encode("idna").decode("ascii")
        if ascii_host != canonical:
            punycode = ascii_host
        elif "xn--" in canonical.lower():
            punycode = canonical
            canonical = canonical.encode("ascii").decode("idna")
    except UnicodeError:
        pass

    return {"canonical_host": canonical, "ip_scope": None, "punycode": punycode}


def _host_representations(host: str) -> list[str]:
    """Generate canonical and alternate representations for an IPv4 or IDN host."""
    ipv4 = _parse_ipv4_any_notation(host)
    if ipv4 is not None:
        octets = ipv4.packed
        ip_int = int(ipv4)
        variants = [
            str(ipv4),
            str(ip_int),
            f"0x{ip_int:08x}",
            ".".join(f"0{b:o}" for b in octets),
        ]
        # Short form when middle octets are zero (e.g. 127.0.0.1 -> 127.1).
        if octets[1] == 0 and octets[2] == 0:
            variants.append(f"{octets[0]}.{octets[3]}")
        return list(dict.fromkeys(variants))

    info = _analyze_host(host)
    out = [host]
    if info["punycode"] and info["punycode"] not in out:
        out.append(info["punycode"])
    return out


def validate_and_parse_url(raw_url: str) -> dict[str, Any]:
    """Parse a URL into components, normalize the host, and report validation errors."""
    cleaned = raw_url.strip()
    errors: list[str] = []

    if not cleaned:
        errors.append("URL is empty.")
    elif any(ch.isspace() for ch in cleaned):
        errors.append("URL contains whitespace characters.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if not scheme:
        errors.append("Missing URL scheme (e.g. 'https').")
    elif not _SCHEME_RE.match(scheme):
        errors.append(f"Invalid URL scheme: '{parsed.scheme}'.")

    host = parsed.hostname
    if scheme in _HIERARCHICAL_SCHEMES and not host:
        errors.append(f"Missing host for '{scheme}' URL.")

    port: Optional[int] = None
    try:
        port = parsed.port
    except ValueError as exc:
        errors.append(f"Invalid port: {exc}")

    host_meta = _analyze_host(host)
    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "url": cleaned,
        "scheme": scheme or None,
        "username": parsed.username,
        "has_userinfo": parsed.username is not None or parsed.password is not None,
        "host": host,
        "canonical_host": host_meta["canonical_host"],
        "ip_scope": host_meta["ip_scope"],
        "punycode": host_meta["punycode"],
        "port": port,
        "path": parsed.path or "/",
        "query": parse_qs(parsed.query, keep_blank_values=True),
        "fragment": parsed.fragment or None,
    }


def read_list_file(path: Path) -> list[str]:
    """Read non-empty, non-comment lines from an external text file."""
    if not path.is_file():
        raise InputError(f"Input file not found: '{path}'")
    items: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            items.append(line)
    return items


def encode_path(path: str, mode: str) -> str:
    """Apply the selected encoding transformation to a URL path."""
    if mode == "none":
        return path
    if mode == "url":
        return quote(path, safe="/")
    if mode == "double":
        return quote(quote(path, safe="/"), safe="/")
    if mode == "plus":
        return quote_plus(path, safe="/")
    if mode == "full":
        return "/" + quote(path.lstrip("/"), safe="")
    raise InputError(
        f"Unsupported encoding '{mode}'. Choose from: none, url, double, plus, full, all."
    )


def _format_netloc(
    host: str,
    port: Optional[int],
    username: Optional[str],
    password: Optional[str],
) -> str:
    """Assemble RFC 3986 netloc while bracketing IPv6 literals."""
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    auth = ""
    if username is not None:
        auth = f"{username}:{password}@" if password is not None else f"{username}@"
    return f"{auth}{formatted_host}:{port}" if port is not None else f"{auth}{formatted_host}"


def build_urls(
    base_url: str,
    paths: Optional[list[str]] = None,
    schemes: Optional[list[str]] = None,
    encoding: str = "none",
    host_variants: bool = False,
) -> list[dict[str, str]]:
    """Combine a base URL with custom schemes, paths, encoding, and optional host notations."""
    parsed_info = validate_and_parse_url(base_url)
    if not parsed_info["valid"]:
        raise InputError("Invalid base URL: " + "; ".join(parsed_info["errors"]))

    if encoding not in (*_ENCODINGS, *_EXTRA_ENCODINGS, "all"):
        raise InputError(
            f"Unsupported encoding '{encoding}'. Choose from: none, url, double, plus, full, all."
        )

    parsed = urlsplit(base_url.strip())
    target_schemes = schemes if schemes else [parsed.scheme]
    for sch in target_schemes:
        if not _SCHEME_RE.match(sch):
            raise InputError(f"Invalid custom scheme: '{sch}'")

    target_paths = paths if paths else [parsed.path or "/"]
    target_encodings = list(_ENCODINGS) if encoding == "all" else [encoding]
    base_path = parsed.path.rstrip("/")

    if host_variants and parsed.hostname:
        netlocs = [
            _format_netloc(h, parsed.port, parsed.username, parsed.password)
            for h in _host_representations(parsed.hostname)
        ]
    else:
        netlocs = [parsed.netloc]

    generated: list[dict[str, str]] = []
    for sch in target_schemes:
        for netloc in netlocs:
            for custom_path in target_paths:
                # Split optional fragment and query carried in external path entries.
                path_and_query, frag_sep, custom_frag = custom_path.partition("#")
                fragment = custom_frag if frag_sep else parsed.fragment
                if "?" in path_and_query:
                    path_part, extra_query = path_and_query.split("?", 1)
                    query = f"{parsed.query}&{extra_query}".strip("&")
                else:
                    path_part, query = path_and_query, parsed.query

                joined_path = (
                    f"{base_path}/{path_part.lstrip('/')}"
                    if paths
                    else (path_part if path_part.startswith("/") else f"/{path_part}")
                )
                for enc in target_encodings:
                    encoded = encode_path(joined_path, enc)
                    full_url = urlunsplit((sch, netloc, encoded, query, fragment))
                    generated.append(
                        {
                            "scheme": sch,
                            "path": path_part,
                            "encoding": enc,
                            "url": full_url,
                        }
                    )
    return generated


@url_app.command("parse")
@handle_errors
def url_parse(
    url: str = typer.Argument(..., help="URL to parse and validate."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export parsed URL to JSON file."),
) -> None:
    """Parse and validate a URL (scheme, host/IP/IDN normalization, port, path, query)."""
    info = validate_and_parse_url(url)

    table = Table(title="URL Analysis")
    table.add_column("Component", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Valid", "[green]Yes[/green]" if info["valid"] else "[red]No[/red]")
    table.add_row("Scheme", str(info["scheme"] or "-"))
    table.add_row("Host", str(info["host"] or "-"))
    if info["canonical_host"] and info["canonical_host"] != info["host"]:
        table.add_row("Canonical Host", str(info["canonical_host"]))
    if info["ip_scope"]:
        table.add_row("IP Scope", str(info["ip_scope"]))
    if info["punycode"]:
        table.add_row("Punycode", str(info["punycode"]))
    if info["has_userinfo"]:
        table.add_row("Userinfo", f"[yellow]present ({info['username'] or ''})[/yellow]")
    table.add_row("Port", str(info["port"] or "-"))
    table.add_row("Path", str(info["path"]))
    table.add_row("Query", str(info["query"] or "{}"))
    table.add_row("Fragment", str(info["fragment"] or "-"))
    console.print(table)

    if not info["valid"]:
        for err in info["errors"]:
            console.print(f"[bold red]Validation error:[/bold red] {err}")
        emit_json(info, json_out)
        raise typer.Exit(code=EXIT_USAGE)

    emit_json(info, json_out)


@url_app.command("build")
@handle_errors
def url_build(
    base_url: str = typer.Argument(..., help="Base URL (e.g. https://api.example.com/v1)."),
    paths_file: Optional[Path] = typer.Option(
        None, "--paths-file", "-p", help="Text file with custom paths (one per line)."
    ),
    schemes_file: Optional[Path] = typer.Option(
        None, "--schemes-file", "-s", help="Text file with custom schemes (one per line)."
    ),
    encoding: str = typer.Option(
        "none",
        "--encoding",
        "-e",
        help="Path encoding mode: none, url, double, plus, full, or all.",
    ),
    host_variants: bool = typer.Option(
        False,
        "--host-variants",
        help="Expand IPv4 (decimal/hex/octal/short) or IDN Punycode host representations.",
    ),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Export built URLs to JSON file."),
) -> None:
    """Build URLs dynamically from a base URL and external path/scheme lists."""
    paths = read_list_file(paths_file) if paths_file is not None else None
    schemes = read_list_file(schemes_file) if schemes_file is not None else None
    results = build_urls(
        base_url,
        paths=paths,
        schemes=schemes,
        encoding=encoding,
        host_variants=host_variants,
    )

    table = Table(title=f"Generated URLs ({len(results)})")
    table.add_column("#", style="dim", justify="right")
    table.add_column("Encoding", style="magenta")
    table.add_column("URL", style="green")
    for idx, item in enumerate(results, start=1):
        table.add_row(str(idx), item["encoding"], item["url"])
    console.print(table)

    emit_json({"base_url": base_url, "count": len(results), "urls": results}, json_out)


class UrlPlugin(BasePlugin):
    """Plugin registering URL parser/validator and dynamic URL builder commands."""

    name = "url"
    description = "URL parser, validator, and dynamic path/scheme/encoding URL builder."

    def register(self, app: typer.Typer) -> None:
        """Register the `url` Typer sub-application."""
        app.add_typer(url_app, name=self.name, help=self.description)
