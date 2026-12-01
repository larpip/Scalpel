"""Shared Rich output helpers, JSON export, and structured error handling."""

import functools
import json
from pathlib import Path
from typing import Any, Callable, NoReturn, Optional, TypeVar

import click
import typer
from rich.console import Console

EXIT_OK: int = 0
EXIT_ERROR: int = 1
EXIT_USAGE: int = 2

console = Console()
err_console = Console(stderr=True)

F = TypeVar("F", bound=Callable[..., Any])


class ScalpelError(Exception):
    """Domain error translated to a Rich stderr message and explicit exit code."""

    def __init__(self, message: str, exit_code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


class InputError(ScalpelError):
    """Invalid user input error mapped to exit code 2."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=EXIT_USAGE)


def fail(message: str, code: int = EXIT_ERROR) -> NoReturn:
    """Print a Rich-formatted error to stderr and exit with `code`."""
    err_console.print(f"[bold red]Error:[/bold red] {message}")
    raise typer.Exit(code=code)


def emit_json(data: Any, path: Optional[Path]) -> None:
    """Write `data` as formatted JSON to `path` when `--json` is supplied."""
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")
    except OSError as exc:
        raise ScalpelError(f"Failed to write JSON output to '{path}': {exc}") from exc
    console.print(f"[dim]Exported JSON to {path}[/dim]")


def handle_errors(func: F) -> F:
    """Decorator that converts exceptions into clean Rich messages without tracebacks."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except (typer.Exit, click.exceptions.Exit, click.ClickException):
            raise
        except ScalpelError as exc:
            fail(exc.message, code=exc.exit_code)
        except OSError as exc:
            fail(f"I/O error: {exc}", code=EXIT_ERROR)
        except KeyboardInterrupt:
            err_console.print("[yellow]Aborted by user.[/yellow]")
            raise typer.Exit(code=EXIT_ERROR)
        except Exception as exc:
            fail(f"Unexpected error: {exc}", code=EXIT_ERROR)

    return wrapper  # type: ignore[return-value]
