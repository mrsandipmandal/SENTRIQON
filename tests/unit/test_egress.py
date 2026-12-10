"""Egress allowlist: scope boundaries and SSRF/metadata defences (spec §8.3)."""

from __future__ import annotations

import pytest

from sentriqon_api.scanning.egress import EgressDenied, EgressGuard


def public(host: str) -> list[str]:
    return ["93.184.216.34"]


def guard(**overrides: object) -> EgressGuard:
    base: dict[str, object] = {
        "allowed_hosts": frozenset({"app.example.test"}),
        "url_prefixes": ("https://app.example.test",),
        "allowed_ports": frozenset({443}),
        "resolver": public,
    }
    base.update(overrides)
    return EgressGuard(**base)  # type: ignore[arg-type]


def test_in_scope_host_is_allowed() -> None:
    assert guard().check_url("https://app.example.test/login") == ("https://app.example.test/login")


def test_prefix_match_is_allowed() -> None:
    g = guard(allowed_hosts=frozenset(), url_prefixes=("https://api.example.test/v1",))
    assert g.check_url("https://api.example.test/v1/users")


def test_out_of_scope_host_is_denied() -> None:
    with pytest.raises(EgressDenied) as exc:
        guard().check_url("https://evil.example.com/")
    assert exc.value.code == "host_not_in_scope"


def test_prefix_does_not_match_lookalike_host() -> None:
    g = guard(allowed_hosts=frozenset(), url_prefixes=("https://app.example.test",))
    with pytest.raises(EgressDenied):
        g.check_url("https://app.example.test.evil.com/")


def test_literal_metadata_ip_is_denied() -> None:
    g = guard(
        allowed_hosts=frozenset({"169.254.169.254"}),
        url_prefixes=(),
        allowed_ports=frozenset({80}),
    )
    with pytest.raises(EgressDenied) as exc:
        g.check_url("http://169.254.169.254/latest/meta-data/")
    assert exc.value.code == "blocked_ip"


@pytest.mark.parametrize("address", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "::1"])
def test_hostname_resolving_to_blocked_address_is_denied(address: str) -> None:
    g = guard(resolver=lambda _host: [address])
    with pytest.raises(EgressDenied) as exc:
        g.check_url("https://app.example.test/")
    assert exc.value.code == "resolves_to_blocked_ip"


def test_unresolvable_host_is_denied() -> None:
    with pytest.raises(EgressDenied) as exc:
        guard(resolver=lambda _host: []).check_url("https://app.example.test/")
    assert exc.value.code == "dns_resolution_empty"


def test_unlisted_port_is_denied() -> None:
    with pytest.raises(EgressDenied) as exc:
        guard().check_url("https://app.example.test:8443/")
    assert exc.value.code == "port_not_allowed"


def test_non_http_scheme_is_denied() -> None:
    with pytest.raises(EgressDenied) as exc:
        guard().check_url("file:///etc/passwd")
    assert exc.value.code == "scheme_not_allowed"


def test_userinfo_is_denied() -> None:
    with pytest.raises(EgressDenied) as exc:
        guard().check_url("https://user:pass@app.example.test/")
    assert exc.value.code == "userinfo_not_allowed"


def test_redirect_out_of_scope_is_denied() -> None:
    with pytest.raises(EgressDenied):
        guard().check_redirect("https://attacker.example.net/")


def test_metadata_hostname_is_denied_even_if_listed() -> None:
    g = guard(
        allowed_hosts=frozenset({"metadata.google.internal"}),
        url_prefixes=(),
        allowed_ports=frozenset({80}),
    )
    with pytest.raises(EgressDenied) as exc:
        g.check_url("http://metadata.google.internal/computeMetadata/v1/")
    assert exc.value.code == "blocked_host"
