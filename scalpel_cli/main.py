"""Scalpel CLI entry point and dynamic plugin loader."""

import importlib.util
import inspect
import sys
from pathlib import Path
from typing import Optional

import typer

from scalpel_cli import __version__
from scalpel_cli.output import EXIT_OK, console, err_console
from scalpel_cli.plugin_base import BasePlugin

app = typer.Typer(
    name="scalpel",
    help="Scalpel — modular HTTP, JWT, and URL testing/debugging CLI.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)


def _version_callback(value: bool) -> None:
    """Print version info and exit cleanly when `--version` is passed."""
    if value:
        console.print(f"[bold cyan]scalpel[/bold cyan] {__version__}")
        raise typer.Exit(code=EXIT_OK)


@app.callback()
def root_callback(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show Scalpel version and exit.",
    ),
) -> None:
    """Modular HTTP, JWT, and URL developer utility."""


def default_plugins_dir() -> Path:
    """Resolve the built-in `plugins/` directory sibling to `scalpel_cli/`."""
    return Path(__file__).resolve().parent.parent / "plugins"


def load_plugins(
    target_app: typer.Typer,
    plugins_dir: Optional[Path] = None,
) -> list[BasePlugin]:
    """Scan `plugins/` dynamically via `importlib` and register each `BasePlugin`."""
    directory = plugins_dir if plugins_dir is not None else default_plugins_dir()
    loaded: list[BasePlugin] = []

    if not directory.is_dir():
        return loaded

    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_"):
            continue
        module_name = f"scalpel_plugin_{path.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, path)
            if spec is None or spec.loader is None:
                err_console.print(f"[yellow]Warning:[/yellow] Could not load plugin '{path.name}'.")
                continue
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)

            for _, obj in inspect.getmembers(module, inspect.isclass):
                if (
                    issubclass(obj, BasePlugin)
                    and obj is not BasePlugin
                    and not inspect.isabstract(obj)
                    and obj.__module__ == module_name
                ):
                    plugin = obj()
                    plugin.register(target_app)
                    loaded.append(plugin)
        except Exception as exc:
            err_console.print(
                f"[yellow]Warning:[/yellow] Failed to load plugin '{path.name}': {exc}"
            )

    return loaded


load_plugins(app)
