"""Registry of all 8 supported webhook provider adapters."""

from __future__ import annotations

from hooksplit.exceptions import ConfigError
from hooksplit.providers.base import ProviderAdapter
from hooksplit.providers.discord import DiscordProviderAdapter
from hooksplit.providers.generic import GenericProviderAdapter
from hooksplit.providers.github import GitHubProviderAdapter
from hooksplit.providers.gitlab import GitLabProviderAdapter
from hooksplit.providers.shopify import ShopifyProviderAdapter
from hooksplit.providers.slack import SlackProviderAdapter
from hooksplit.providers.stripe import StripeProviderAdapter
from hooksplit.providers.telegram import TelegramProviderAdapter
from hooksplit.providers.whatsapp import WhatsAppProviderAdapter

_REGISTRY: dict[str, ProviderAdapter] = {
    "discord": DiscordProviderAdapter(),
    "generic": GenericProviderAdapter(),
    "github": GitHubProviderAdapter(),
    "gitlab": GitLabProviderAdapter(),
    "shopify": ShopifyProviderAdapter(),
    "slack": SlackProviderAdapter(),
    "stripe": StripeProviderAdapter(),
    "telegram": TelegramProviderAdapter(),
    "whatsapp": WhatsAppProviderAdapter(),
}


def get_provider_adapter(provider: str) -> ProviderAdapter:
    """Return the registered ProviderAdapter or raise ConfigError if unknown."""
    adapter = _REGISTRY.get(provider.strip().lower())
    if adapter is None:
        supported = ", ".join(sorted(_REGISTRY))
        raise ConfigError(f"Provider {provider!r} is not supported (supported: {supported})")
    return adapter


def supported_provider_names() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))
