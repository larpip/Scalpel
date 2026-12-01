"""Base contract for dynamically loaded Scalpel CLI plugins."""

from abc import ABC, abstractmethod

import typer


class BasePlugin(ABC):
    """Abstract base class every plugin in `plugins/` must inherit from."""

    name: str = ""
    description: str = ""

    @abstractmethod
    def register(self, app: typer.Typer) -> None:
        """Attach this plugin's commands or sub-app to the root Typer app."""
