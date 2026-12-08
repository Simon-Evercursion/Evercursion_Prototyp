"""Adversarial security test suite for Ring-0 NetworkGuard (`network_guard`)."""

from __future__ import annotations

import ssl

import pytest

from evercursion.security.exceptions import NetworkSecurityError
from evercursion.security.guards.network_guard import NetworkGuard


def test_sec_network_ssrf_cloud_metadata_and_loopback_blocked() -> None:
    """[Vector C.2: SSRF & Cloud Metadata Theft] Block 169.254.169.254, 127.0.0.1, and RFC1918 targets."""
    guard_meta = NetworkGuard(dns_resolver=lambda host, port: ["169.254.169.254"])
    with pytest.raises(NetworkSecurityError):
        guard_meta.validate_url_target("https://metadata.google.internal/computeMetadata/v1/")

    guard_loop = NetworkGuard(dns_resolver=lambda host, port: ["127.0.0.1"])
    with pytest.raises(NetworkSecurityError):
        guard_loop.validate_url_target("https://localhost/admin")

    guard_ipv6_mapped = NetworkGuard(dns_resolver=lambda host, port: ["::ffff:10.0.0.5"])
    with pytest.raises(NetworkSecurityError):
        guard_ipv6_mapped.validate_url_target("https://internal.corp/api")


def test_sec_network_cleartext_http_and_embedded_credentials_blocked() -> None:
    """[Vector C.1 & C.3: Insecure Transport & URL Credentials] Reject http:// schemes and user:pass@ URLs."""
    guard = NetworkGuard(dns_resolver=lambda host, port: ["93.184.216.34"])
    with pytest.raises(NetworkSecurityError):
        guard.validate_url_target("http://example.com/newsletter")
    with pytest.raises(NetworkSecurityError):
        guard.validate_url_target("https://admin:secret@example.com/newsletter")


def test_sec_network_tls13_hardened_context_and_ip_pinning() -> None:
    """[Vector C.1 & C.2: TLS 1.3 Enforcement & DNS Rebinding Pinning] Verify TLS 1.3 and pinned IP."""
    ctx = NetworkGuard.create_hardened_tls_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED

    guard = NetworkGuard(
        allowed_domains=frozenset({"evercursion.ai"}),
        dns_resolver=lambda host, port: ["93.184.216.34"],
    )
    ep = guard.validate_url_target("https://evercursion.ai/subscribe")
    assert ep.primary_pinned_ip == "93.184.216.34"
