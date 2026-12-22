# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import ipaddress
import os
import re
import socket

import pytest

from conftest import _wait_for_disconnect, skip_if_not_built
from twister_harness import DeviceAdapter, Shell

_ACCEPT_PORT = 5003
_NETMASK = "255.255.255.0"

pytestmark = pytest.mark.usefixtures("wifi_set_region")


def _net_shell(shell: Shell, command: str) -> list[str]:
    return skip_if_not_built(shell.exec_command(command), "net shell")


def _iface_has(shell: Shell, iface: int, pattern: str) -> bool:
    return any(re.search(pattern, line) for line in _net_shell(shell, f"net iface {iface}"))


def _assert_lease(shell: Shell, iface: int, addr: str) -> None:
    assert _iface_has(shell, iface, rf"^\s*{re.escape(addr)}/\S+ DHCP\b"), \
        f"{addr} is not a DHCP address"
    assert not _iface_has(shell, iface, r"^\s*[\d.]+/\S+ manual\b"), \
        "a static address is on the iface"


@pytest.fixture
def server_ip() -> str:
    ip = os.environ.get("HALOW_TEST_SERVER_IP")
    if not ip:
        pytest.skip("HALOW_TEST_SERVER_IP not set")
    return ip


_LINK_ADDR_RE = re.compile(r"Link addr\s*:\s*((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})")


@pytest.fixture
def static_addr(shell: Shell, wifi_iface: int, wifi_set_region, server_ip: str) -> str:
    out = _net_shell(shell, f"net iface {wifi_iface}")
    mac = next((m.group(1) for line in out if (m := _LINK_ADDR_RE.search(line))), None)
    assert mac, f"no link address on the iface: {out!r}"
    server = int(ipaddress.IPv4Address(server_ip)) & 0xff
    host = (1 if server < 128 else 128) + int(mac[-2:], 16) % 126
    if host == server:
        host += 1
    return str(ipaddress.IPv4Address((int(ipaddress.IPv4Address(server_ip)) & ~0xff) | host))


@pytest.fixture
def static_connected(request, shell: Shell, wifi_iface: int, server_ip: str,
                     static_addr: str) -> str:
    _net_shell(shell, f"net ipv4 add {wifi_iface} {static_addr} {_NETMASK}")
    _net_shell(shell, f"net ipv4 gateway {wifi_iface} {server_ip}")
    return request.getfixturevalue("wifi_connected")


def test_static_ip_on_iface(shell: Shell, static_connected: str, wifi_iface: int,
                            static_addr: str, server_ip: str):
    assert static_connected == static_addr, \
        f"DUT has {static_connected}, expected static {static_addr}"
    assert _iface_has(shell, wifi_iface,
                      rf"^\s*{re.escape(static_addr)}/{re.escape(_NETMASK)} manual\b"), \
        f"no manual {static_addr}/{_NETMASK} on the iface"
    assert _iface_has(shell, wifi_iface, rf"IPv4 gateway\s*:\s*{re.escape(server_ip)}\s*$"), \
        f"gateway {server_ip} not on the iface"


def test_static_ip_accepts_tcp(dut: DeviceAdapter, shell: Shell, static_connected: str):
    shell.write(f"halow_test accept {_ACCEPT_PORT} 1\n".encode())
    lines = skip_if_not_built(
        dut.readlines_until(regex=r"halow_test: (listening|error)|command not found",
                            timeout=10.0),
        "halow_test")
    assert any("halow_test: listening" in line for line in lines), lines
    try:
        with socket.create_connection((static_connected, _ACCEPT_PORT), timeout=10.0):
            pass
    except OSError as e:
        pytest.fail(f"host could not connect to {static_connected}:{_ACCEPT_PORT} ({e})")
    lines = dut.readlines_until(regex=r"halow_test: (done|error)", timeout=20.0)
    assert any("halow_test: done" in line for line in lines), lines


def test_removing_static_ip_gets_a_lease(shell: Shell, static_connected: str, wifi_connect,
                                         wifi_iface: int):
    shell.exec_command(f"wifi disconnect -i {wifi_iface}")
    _wait_for_disconnect(shell, wifi_iface)
    _net_shell(shell, f"net ipv4 del {wifi_iface} {static_connected}")

    _assert_lease(shell, wifi_iface, wifi_connect())


def test_dhcp_without_static_ip(shell: Shell, wifi_connected: str, wifi_iface: int):
    _assert_lease(shell, wifi_iface, wifi_connected)
