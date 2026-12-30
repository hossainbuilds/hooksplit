"""Webhook provider verification and handshake package."""

from __future__ import annotations

from hooksplit.providers.base import (
    HandshakeDecision,
    HeaderMap,
    ProviderAdapter,
    ProviderEventMetadata,
    SignatureStatus,
    VerificationResult,
)
from hooksplit.providers.discord import (
    DEFAULT_DISCORD_TOLERANCE_SECONDS,
    DiscordProviderAdapter,
    parse_discord_interaction_type,
)
from hooksplit.providers.fixtures import (
    AVAILABLE_FIXTURES,
    DEFAULT_FIXTURE_SECRET,
    GeneratedFixture,
    TriggerDeliveryResult,
    build_signed_fixture,
    derive_discord_test_keypair,
    parse_fixture_spec,
    send_signed_fixture,
)
from hooksplit.providers.generic import GenericProviderAdapter
from hooksplit.providers.github import GitHubProviderAdapter
from hooksplit.providers.gitlab import GitLabProviderAdapter
from hooksplit.providers.registry import get_provider_adapter, supported_provider_names
from hooksplit.providers.shopify import ShopifyProviderAdapter
from hooksplit.providers.slack import DEFAULT_SLACK_TOLERANCE_SECONDS, SlackProviderAdapter
from hooksplit.providers.stripe import DEFAULT_STRIPE_TOLERANCE_SECONDS, StripeProviderAdapter
from hooksplit.providers.telegram import TelegramProviderAdapter
from hooksplit.providers.whatsapp import WhatsAppProviderAdapter

__all__ = [
    "AVAILABLE_FIXTURES",
    "DEFAULT_DISCORD_TOLERANCE_SECONDS",
    "DEFAULT_FIXTURE_SECRET",
    "DEFAULT_SLACK_TOLERANCE_SECONDS",
    "DEFAULT_STRIPE_TOLERANCE_SECONDS",
    "DiscordProviderAdapter",
    "GeneratedFixture",
    "GenericProviderAdapter",
    "GitHubProviderAdapter",
    "GitLabProviderAdapter",
    "HandshakeDecision",
    "HeaderMap",
    "ProviderAdapter",
    "ProviderEventMetadata",
    "ShopifyProviderAdapter",
    "SignatureStatus",
    "SlackProviderAdapter",
    "StripeProviderAdapter",
    "TelegramProviderAdapter",
    "TriggerDeliveryResult",
    "VerificationResult",
    "WhatsAppProviderAdapter",
    "build_signed_fixture",
    "derive_discord_test_keypair",
    "get_provider_adapter",
    "parse_discord_interaction_type",
    "parse_fixture_spec",
    "send_signed_fixture",
    "supported_provider_names",
]
