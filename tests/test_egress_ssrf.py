from __future__ import annotations

import socket

import pytest

from gateway.egress_proxy import EgressDenied, EgressProxy


class FakeResponse:
    def __init__(self, status=200, headers=None, body=b"ok"):
        self.status = status
        self._headers = headers or {"Content-Type": "text/plain"}
        self._body = body

    def getheaders(self):
        return list(self._headers.items())

    def read(self, amount=-1):
        return self._body if amount < 0 else self._body[:amount]


class FakeConnection:
    def __init__(self, response, calls):
        self.response = response
        self.calls = calls

    def request(self, method, target, *, body=None, headers=None):
        self.calls.append((method, target, body, headers))

    def getresponse(self):
        return self.response

    def close(self):
        pass


def dns_result(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, 443, 0, 0) if family == socket.AF_INET6 else (address, 443)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


def test_explicit_non_public_address_ranges_are_blocked():
    forbidden = [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.1.1",
        "192.168.1.1",
        "169.254.169.254",
        "::1",
        "fc00::1",
        "fe80::1",
        "224.0.0.1",
        "::ffff:127.0.0.1",
    ]
    assert all(EgressProxy._blocked_ip(item) for item in forbidden)
    assert not EgressProxy._blocked_ip("93.184.216.34")


def test_dns_with_any_private_answer_is_rejected_before_connect():
    calls = []

    def resolver(host, port, *, type):
        return dns_result("93.184.216.34") + dns_result("10.10.0.2")

    proxy = EgressProxy(
        {"public.example"},
        resolver=resolver,
        connection_factory=lambda *args: calls.append(args),
    )
    with pytest.raises(EgressDenied, match="EGRESS_ADDRESS_BLOCKED"):
        proxy.request("https://public.example/mcp")
    assert calls == []


def test_connection_is_pinned_to_the_checked_numeric_ip():
    connected = []
    fake_connection_calls = []

    def resolver(host, port, *, type):
        return dns_result("93.184.216.34")

    def factory(scheme, hostname, port, address):
        connected.append((scheme, hostname, port, address))
        return FakeConnection(FakeResponse(), fake_connection_calls)

    result = EgressProxy(
        {"public.example"}, resolver=resolver, connection_factory=factory
    ).request("https://public.example/mcp")
    assert result.body == b"ok"
    assert connected == [("https", "public.example", 443, "93.184.216.34")]
    assert fake_connection_calls[0][1] == "/mcp"


def test_redirect_to_private_ip_is_blocked_and_rechecked():
    opened = []

    def resolver(host, port, *, type):
        if host == "public.example":
            return dns_result("93.184.216.34")
        if host == "internal.example":
            return dns_result("192.168.10.20")
        raise AssertionError(f"unexpected DNS lookup {host}")

    def factory(scheme, hostname, port, address):
        opened.append(hostname)
        return FakeConnection(
            FakeResponse(302, {"Location": "http://internal.example/admin"}, b""), []
        )

    proxy = EgressProxy(
        {"public.example", "internal.example"},
        resolver=resolver,
        connection_factory=factory,
    )
    with pytest.raises(EgressDenied, match="EGRESS_ADDRESS_BLOCKED"):
        proxy.request("https://public.example/start")
    assert opened == ["public.example"]


def test_dns_rebinding_between_public_request_and_redirect_is_blocked():
    resolutions = 0
    opened = []

    def resolver(host, port, *, type):
        nonlocal resolutions
        resolutions += 1
        if resolutions == 1:
            return dns_result("93.184.216.34")
        return dns_result("127.0.0.1")

    def factory(scheme, hostname, port, address):
        opened.append(address)
        return FakeConnection(
            FakeResponse(302, {"Location": "https://rebind.example/again"}, b""), []
        )

    proxy = EgressProxy(
        {"rebind.example"}, resolver=resolver, connection_factory=factory
    )
    with pytest.raises(EgressDenied, match="EGRESS_ADDRESS_BLOCKED"):
        proxy.request("https://rebind.example/start")
    assert opened == ["93.184.216.34"]


def test_unallowlisted_host_and_unsafe_headers_are_denied():
    proxy = EgressProxy(
        {"public.example"}, resolver=lambda *args, **kwargs: dns_result("93.184.216.34")
    )
    with pytest.raises(EgressDenied, match="EGRESS_HOST_NOT_ALLOWLISTED"):
        proxy.request("https://other.example/")
    with pytest.raises(EgressDenied, match="EGRESS_HEADER_BLOCKED"):
        proxy.request("https://public.example/", headers={"Authorization": "Bearer secret"})
