"""Provider registry for SOCRA's SOC analysis and chat operations.

Each provider adapter exposes ``health``, ``investigate``,
``chat_with_history``, and ``chat_with_history_stream``. Ollama remains the
default and stays registered when additional adapters are added.
"""

from collections.abc import AsyncIterator, Callable
from typing import Protocol

from app.services.ollama_service import OllamaService


class AIProvider(Protocol):
    """Common interface required by every registered model provider."""

    model: str

    def health(self) -> dict: ...

    def investigate(self, prompt: str) -> str: ...

    def chat_with_history(self, messages: list[dict]) -> str: ...

    def chat_with_history_stream(self, messages: list[dict]) -> AsyncIterator[str]: ...


_PROVIDER_FACTORIES: dict[str, Callable[..., AIProvider]] = {}


def register_provider(name, factory):
    """Register a provider adapter factory under a stable lowercase name."""
    normalized = str(name).strip().lower()
    if not normalized or not callable(factory):
        raise ValueError("Provider registration requires a name and callable factory.")
    _PROVIDER_FACTORIES[normalized] = factory


def create_provider(name, **kwargs):
    """Create the configured provider or fail with an actionable message."""
    normalized = str(name).strip().lower()
    factory = _PROVIDER_FACTORIES.get(normalized)
    if factory is None:
        available = ", ".join(sorted(_PROVIDER_FACTORIES)) or "none"
        raise ValueError(
            f"AI_PROVIDER '{normalized}' is not installed. Registered providers: {available}."
        )
    return factory(**kwargs)


register_provider("ollama", OllamaService)
