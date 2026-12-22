# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import ipaddress
import os
import re
import socket
import threading
import time

import pytest

from conftest import _wait_for_disconnect, skip_if_not_built
from twister_harness import DeviceAdapter, Shell


_ZPERF_PORT = 5001
_ZPERF_DURATION_S = 5

# Captures the band from a "wifi scan" row: "Num | SSID (len) | Chan (Band) | ..."
_SCAN_ROW_BAND_RE = re.compile(r"^\s*\d+\s*\|[^|]*\|\s*\d+\s*\(\s*([^)]*?)\s*\)\s*\|")

pytestmark = pytest.mark.usefixtures("wifi_set_region")


def test_iface_present(shell: Shell):
    out = shell.exec_command("net iface")
    assert any("interface wlan" in line.lower() for line in out), "no wifi interface found"


def test_get_version(shell: Shell, wifi_iface: int):
    out = shell.exec_command(f"wifi version -i {wifi_iface}")
    drv_re = re.compile(r"Wi-Fi Driver Version:\s*(\S+)")
    fw_re = re.compile(r"Wi-Fi Firmware Version:\s*(\S+)")
    drv = next((m.group(1) for l in out if (m := drv_re.search(l))), None)
    fw = next((m.group(1) for l in out if (m := fw_re.search(l))), None)
    assert drv, f"no driver version reported: {out!r}"
    assert fw, f"no firmware version reported: {out!r}"


def test_connect_rejects_unsupported_security(dut: DeviceAdapter, shell: Shell, wifi_iface: int):
    shell.exec_command(
        f"wifi connect -i {wifi_iface} -s unsupported-security-test -p 12345678 -k 1"
    )
    lines = dut.readlines_until(regex=r"Connection request failed", timeout=10.0)
    assert any("Connection request failed" in line for line in lines), \
        f"expected a WPA2-PSK connect attempt to be rejected: {lines!r}"


def _scan_and_check(dut: DeviceAdapter, shell: Shell, iface: int, ap_ssid: str | None,
                    band: str | None):
    shell.exec_command(f"wifi scan -i {iface}")
    lines = dut.readlines_until(
        regex=r"Scan request done|Scan request failed", timeout=30.0
    )
    failures = [l for l in lines if "Scan request failed" in l]
    assert not failures, f"scan reported failure: {failures[0]!r}"
    assert any("Scan request done" in line for line in lines), "scan did not complete"

    if ap_ssid:
        assert any(ap_ssid in line for line in lines), \
            f"AP '{ap_ssid}' not found in scan results"

    if band:
        bands = [m.group(1) for l in lines if (m := _SCAN_ROW_BAND_RE.search(l))]
        assert band in bands, f"no scan result reported as {band}: {bands!r}"


def test_scan(dut: DeviceAdapter, shell: Shell, wifi_iface: int, wifi_band: str | None):
    _scan_and_check(dut, shell, wifi_iface, os.environ.get("HALOW_TEST_SSID"), wifi_band)


_SCAN_CYCLES = 100
_SCAN_HEAP_TOLERANCE = 256


@pytest.mark.stress
def test_scan_repeatedly_does_not_leak_heap(dut: DeviceAdapter, shell: Shell, wifi_iface: int,
                                            ap_ssid: str, wifi_band: str | None, run_cycles,
                                            record_testsuite_property):
    # Warm up once so one-off allocations don't count as a leak.
    _scan_and_check(dut, shell, wifi_iface, ap_ssid, wifi_band)
    baseline = _heap_allocated(shell)

    failure = run_cycles("scan", _SCAN_CYCLES,
                         lambda: _scan_and_check(dut, shell, wifi_iface, ap_ssid, wifi_band))

    growth = _heap_allocated(shell) - baseline
    record_testsuite_property("heap_growth_bytes", growth)
    problems = [failure] if failure else []
    if growth >= _SCAN_HEAP_TOLERANCE:
        problems.append(f"heap grew by {growth} bytes over {_SCAN_CYCLES} scans")
    if problems:
        pytest.fail("; ".join(problems))


def test_connect(dut: DeviceAdapter, shell: Shell, wifi_disconnect, wifi_iface: int,
                 ap_ssid: str, ap_psk: str):
    shell.exec_command(f"wifi connect -i {wifi_iface} -s {ap_ssid} -p {ap_psk} -k 3 -w 2")
    lines = dut.readlines_until(regex=r"Connected|Connection request failed", timeout=30.0)
    assert any("Connected" in line for line in lines), "wifi did not connect"


_STATUS_FIELD_RE = re.compile(r"^([A-Z][A-Za-z ]*?)\s*:\s*(.*?)\s*$")
_RSSI_MIN = -100


def test_iface_status_fields(shell: Shell, wifi_connected: str, wifi_iface: int,
                             ap_ssid: str, ap_psk: str, wifi_band: str | None):
    out = shell.exec_command(f"wifi status -i {wifi_iface}")
    status = dict(m.groups() for line in out if (m := _STATUS_FIELD_RE.match(line.strip())))

    expected = {
        "State": "COMPLETED",
        "Interface Mode": "STATION",
        "SSID": ap_ssid,
        "Security": "WPA3-SAE-HNP" if ap_psk else "OPEN",
        "MFP": "Required" if ap_psk else "Disable",
    }
    if wifi_band:
        expected["Band"] = wifi_band
    wrong = {k: status.get(k) for k, v in expected.items() if status.get(k) != v}
    assert not wrong, f"status fields {wrong!r} differ from {expected!r}: {out!r}"

    assert "RSSI" in status, f"no RSSI line in status: {out!r}"
    rssi = int(status["RSSI"])
    assert _RSSI_MIN <= rssi < 0, f"RSSI {rssi} outside {_RSSI_MIN}..-1"

    # mmwlan can't report the AP's channel or link mode
    missing = [k for k in ("BSSID", "Channel", "Link Mode") if k not in status]
    assert not missing, f"no {', '.join(missing)} line in status: {out!r}"
    assert status["BSSID"].upper() != "00:00:00:00:00:00", f"BSSID not reported: {out!r}"


def test_disconnect_event(shell: Shell, wifi_connected: str, wifi_iface: int):
    shell.exec_command(f"wifi disconnect -i {wifi_iface}")
    _wait_for_disconnect(shell, wifi_iface)


_CONNECT_CYCLES = 100
_CONNECT_HEAP_TOLERANCE = 256


@pytest.mark.stress
def test_connect_repeatedly_does_not_leak_heap(shell: Shell, wifi_connect, wifi_iface: int,
                                               run_cycles, record_testsuite_property):
    def cycle():
        wifi_connect()
        shell.exec_command(f"wifi disconnect -i {wifi_iface}")
        _wait_for_disconnect(shell, wifi_iface)

    # Warm up once so one-off allocations don't count as a leak.
    cycle()
    baseline = _heap_allocated(shell)

    failure = run_cycles("connect", _CONNECT_CYCLES, cycle)

    growth = _heap_allocated(shell) - baseline
    record_testsuite_property("heap_growth_bytes", growth)
    problems = [failure] if failure else []
    if growth >= _CONNECT_HEAP_TOLERANCE:
        problems.append(f"heap grew by {growth} bytes over {_CONNECT_CYCLES} connects")
    if problems:
        pytest.fail("; ".join(problems))


_PING_STATS_RE = re.compile(r"(\d+) packets transmitted, (\d+) received")
_PING_COUNT = 5


def test_ping(dut: DeviceAdapter, shell: Shell, wifi_iface: int, gateway_ip: str):
    # net ping holds the shell's input until it finishes
    dut.clear_buffer()
    shell.write(f"net ping -I {wifi_iface} -c {_PING_COUNT} {gateway_ip}\n".encode())
    lines = dut.readlines_until(regex=r"packets transmitted", timeout=_PING_COUNT + 15.0)
    sent, recv = next((int(m.group(1)), int(m.group(2)))
                      for line in lines if (m := _PING_STATS_RE.search(line)))

    assert sent == _PING_COUNT, f"expected {_PING_COUNT} requests sent, got {sent}"
    # Allow one loss to RF
    assert recv >= sent - 1, f"only {recv}/{sent} replies from {gateway_ip}"


_ACCEPT_PORT = 5002
_ACCEPT_CYCLES = 10
# Allowance for allocator noise; a leaked socket descriptor is several hundred bytes
_ACCEPT_HEAP_TOLERANCE = 256

_HEAP_ALLOCATED_RE = re.compile(r"^allocated:\s+(\d+)")
_TEST_CMD_RE = r"halow_test: (?:{})|command not found"


def _heap_allocated(shell: Shell) -> int:
    out = skip_if_not_built(shell.exec_command("kernel heap"), "kernel heap")
    for line in out:
        m = _HEAP_ALLOCATED_RE.search(line.strip())
        if m:
            return int(m.group(1))
    pytest.fail(f"no heap statistics in output: {out!r}")


def _test_cmd(dut: DeviceAdapter, shell: Shell, command: str, until: str,
              timeout: float) -> list[str]:
    # the helpers block the shell until they finish, so read their output as it comes
    shell.write(f"halow_test {command}\n".encode())
    lines = dut.readlines_until(regex=_TEST_CMD_RE.format(until), timeout=timeout)
    return skip_if_not_built(lines, "halow_test")


def _accept_cycles(dut: DeviceAdapter, shell: Shell, ip: str, cycles: int) -> None:
    shell.write(f"halow_test accept {_ACCEPT_PORT} {cycles}\n".encode())
    for i in range(cycles):
        lines = skip_if_not_built(
            dut.readlines_until(regex=_TEST_CMD_RE.format("listening|error"), timeout=10.0),
            "halow_test")
        if not any("halow_test: listening" in line for line in lines):
            pytest.fail(f"DUT did not start listening for cycle {i}: {lines!r}")
        try:
            with socket.create_connection((ip, _ACCEPT_PORT), timeout=10.0):
                pass
        except OSError as e:
            pytest.fail(f"host could not connect to DUT at {ip}:{_ACCEPT_PORT} ({e}); the "
                        "host running pytest must be able to reach the DUT on the AP's network")
        lines = dut.readlines_until(regex=r"halow_test: (accepted \d+|error)", timeout=20.0)
        if not any(f"halow_test: accepted {i}" in line for line in lines):
            pytest.fail(f"DUT did not accept connection {i}: {lines!r}")
    dut.readlines_until(regex=r"halow_test: done", timeout=10.0)


def test_accept_does_not_leak_heap(dut: DeviceAdapter, shell: Shell, wifi_connected: str):
    # Warm up once so one-off allocations don't count as a leak.
    _accept_cycles(dut, shell, wifi_connected, 1)
    time.sleep(1.0)
    baseline = _heap_allocated(shell)

    _accept_cycles(dut, shell, wifi_connected, _ACCEPT_CYCLES)
    time.sleep(1.0)
    growth = _heap_allocated(shell) - baseline

    assert growth < _ACCEPT_HEAP_TOLERANCE, \
        f"heap grew by {growth} bytes over {_ACCEPT_CYCLES} accepted connections"


_SNTP_CYCLES = 10
_SNTP_TIMEOUT_MS = 3000
_SNTP_HEAP_TOLERANCE = 256

_SNTP_RE = re.compile(r"halow_test: sntp (?:time (\d+)|error (-?\d+))")


@pytest.fixture
def sntp_server(wifi_connected: str) -> str:
    server = os.environ.get("IPV4")
    if not server:
        pytest.skip("IPV4 not set")
    return server


def _sntp_queries(dut: DeviceAdapter, shell: Shell, server: str, count: int) -> None:
    start = int(time.time())
    lines = _test_cmd(dut, shell, f"sntp {server} {_SNTP_TIMEOUT_MS} {count}", "done",
                      count * (_SNTP_TIMEOUT_MS / 1000 + 2.0) + 10.0)
    end = int(time.time()) + 1
    results = [m for line in lines if (m := _SNTP_RE.search(line))]
    if len(results) != count:
        pytest.fail(f"expected {count} SNTP results from the DUT: {lines!r}")

    errors = [int(m.group(2)) for m in results if m.group(2)]
    assert not errors, f"SNTP queries to {server} failed: {errors}"
    wrong = [int(m.group(1)) for m in results if not start <= int(m.group(1)) <= end]
    assert not wrong, f"SNTP replies gave times outside {start}..{end}: {wrong}"


def test_sntp_query_does_not_leak_heap(dut: DeviceAdapter, shell: Shell, sntp_server: str):
    # Warm up once so one-off allocations don't count as a leak. The sleeps let late
    # replies reach their closed sockets.
    _sntp_queries(dut, shell, sntp_server, 1)
    time.sleep(1.0)
    baseline = _heap_allocated(shell)

    _sntp_queries(dut, shell, sntp_server, _SNTP_CYCLES)
    time.sleep(1.0)
    growth = _heap_allocated(shell) - baseline

    assert growth < _SNTP_HEAP_TOLERANCE, \
        f"heap grew by {growth} bytes over {_SNTP_CYCLES} SNTP queries"


_CYCLE_PORT = 5003
_SOCKET_CYCLES = 10
_SOCKET_HEAP_TOLERANCE = 256


def _host_ip_towards(ip: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((ip, _CYCLE_PORT))
        return s.getsockname()[0]


@pytest.fixture
def tcp_peer(wifi_connected: str):
    """Accept and close the DUT's TCP connections on the host, and give the host's address."""
    host_ip = _host_ip_towards(wifi_connected)
    server = socket.create_server(("", _CYCLE_PORT))
    server.settimeout(0.5)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield host_ip
    stop.set()
    thread.join()
    server.close()


def _socket_cycles(dut: DeviceAdapter, shell: Shell, args: str, count: int) -> None:
    lines = _test_cmd(dut, shell, f"cycle {args} {count}", r"done|cycle \d+ error|bad address",
                      count * 12.0 + 10.0)
    errors = [line for line in lines if "error" in line or "bad address" in line]
    assert not errors, f"'halow_test cycle {args}' failed: {errors!r}"


def _check_socket_cycles_do_not_leak_heap(dut: DeviceAdapter, shell: Shell, args: str) -> None:
    # Warm up once so one-off allocations don't count as a leak.
    _socket_cycles(dut, shell, args, 1)
    time.sleep(1.0)
    baseline = _heap_allocated(shell)

    _socket_cycles(dut, shell, args, _SOCKET_CYCLES)
    time.sleep(1.0)
    growth = _heap_allocated(shell) - baseline

    assert growth < _SOCKET_HEAP_TOLERANCE, \
        f"heap grew by {growth} bytes over {_SOCKET_CYCLES} '{args}' cycles"


def test_tcp_connect_does_not_leak_heap(dut: DeviceAdapter, shell: Shell, tcp_peer: str):
    _check_socket_cycles_do_not_leak_heap(dut, shell, f"tcp {tcp_peer} {_CYCLE_PORT}")


def test_udp_send_does_not_leak_heap(dut: DeviceAdapter, shell: Shell, wifi_connected: str):
    host_ip = _host_ip_towards(wifi_connected)
    _check_socket_cycles_do_not_leak_heap(dut, shell, f"udp {host_ip} {_CYCLE_PORT}")


def test_listen_does_not_leak_heap(dut: DeviceAdapter, shell: Shell, wifi_connected: str):
    _check_socket_cycles_do_not_leak_heap(dut, shell, f"listen {_CYCLE_PORT}")


_RESOLVE_RE = re.compile(r"halow_test: (?:resolved (\S+)|error (-?\d+))")
_RESOLVE_TIMEOUT_S = 15.0
# CONFIG_NET_SOCKETS_DNS_TIMEOUT, left at its default in tests/prj.conf
_DNS_TIMEOUT_S = 2.0
_DNS_TIMEOUT_MARGIN_S = 3.0
_UNKNOWN_NAME = "no-such-host.invalid"
# DNS_EAI_NONAME, DNS_EAI_FAIL, or DNS_EAI_CANCELED when the query times out,
# as it does when the server refuses the name: Zephyr drops REFUSED replies
_DNS_NO_NAME = (-2, -4, -101)


@pytest.fixture(scope="session")
def dns_resolver(kconfig) -> None:
    if not kconfig.read_bool("CONFIG_DNS_RESOLVER", False):
        pytest.skip("DNS resolver not built")


@pytest.fixture(scope="session")
def dns_name(dns_resolver) -> str:
    name = os.environ.get("HALOW_TEST_DNS_NAME") or os.environ.get("MFU_HOST")
    if not name:
        pytest.skip("neither HALOW_TEST_DNS_NAME nor MFU_HOST set")
    return name


def _resolve(dut: DeviceAdapter, shell: Shell, name: str) -> tuple:
    lines = _test_cmd(dut, shell, f"resolve {name}", "resolved|error", _RESOLVE_TIMEOUT_S)
    for line in lines:
        m = _RESOLVE_RE.search(line)
        if m:
            return m.group(1), int(m.group(2)) if m.group(2) else None
    pytest.fail(f"no resolve result for {name}: {lines!r}")


def test_resolve_numeric_address(dut: DeviceAdapter, shell: Shell):
    addr, err = _resolve(dut, shell, "192.0.2.1")
    assert addr == "192.0.2.1", f"numeric address not passed through (error {err})"


def test_resolve_name(dut: DeviceAdapter, shell: Shell, wifi_connected: str, dns_name: str):
    addr, err = _resolve(dut, shell, dns_name)
    assert addr is not None, \
        f"could not resolve {dns_name} (error {err}); set HALOW_TEST_DNS_NAME to a name the " \
        "AP's DNS server can resolve"
    ipaddress.IPv4Address(addr)


def test_resolve_unknown_name(dut: DeviceAdapter, shell: Shell, wifi_connected: str,
                              dns_resolver):
    start = time.monotonic()
    addr, err = _resolve(dut, shell, _UNKNOWN_NAME)
    elapsed = time.monotonic() - start
    assert addr is None, f"{_UNKNOWN_NAME} resolved to {addr}"
    assert err in _DNS_NO_NAME, f"expected no such name or a timeout, got error {err}"
    assert elapsed < _DNS_TIMEOUT_S + _DNS_TIMEOUT_MARGIN_S, \
        f"lookup took {elapsed:.1f} s, DNS timeout is {_DNS_TIMEOUT_S} s"


# "net dns" prints one server per line: "<addr>:<port>[ via <iface>][ (<source>)]"
_DNS_SERVER_RE = re.compile(r"^\s*((?:\d{1,3}\.){3}\d{1,3}):\d+(?: via \S+)?(?: \((\w+)\))?\s*$")


def _dns_servers(shell: Shell) -> list[tuple[str, str | None]]:
    out = skip_if_not_built(shell.exec_command("net dns"), "net shell")
    return [(m.group(1), m.group(2)) for line in out if (m := _DNS_SERVER_RE.match(line))]


def test_dns_servers_from_lease(dut: DeviceAdapter, shell: Shell, wifi_connected: str,
                                dns_name: str):
    servers = _dns_servers(shell)
    assert servers, "resolver has no DNS servers after connecting"
    not_lease = [addr for addr, source in servers if source != "DHCP"]
    assert not not_lease, f"resolver has servers not from the DHCP lease: {not_lease}"

    addr, err = _resolve(dut, shell, dns_name)
    assert addr is not None, f"servers {servers} are listed but did not answer (error {err})"

    expected = os.environ.get("HALOW_TEST_DNS_SERVERS")
    if expected:
        assert sorted(addr for addr, _ in servers) == sorted(expected.split(",")), \
            f"resolver has {servers}, HALOW_TEST_DNS_SERVERS is {expected}"


def test_dns_servers_after_reconnect(dut: DeviceAdapter, shell: Shell, wifi_connect,
                                     wifi_iface: int, dns_name: str):
    wifi_connect()
    before = _dns_servers(shell)
    assert before, "resolver has no DNS servers after connecting"

    shell.exec_command(f"wifi disconnect -i {wifi_iface}")
    _wait_for_disconnect(shell, wifi_iface)
    deadline = time.time() + 5.0
    while (left := _dns_servers(shell)) and time.time() < deadline:
        time.sleep(0.5)
    assert not left, f"resolver still has {left} after disconnecting"

    wifi_connect()
    after = _dns_servers(shell)
    assert sorted(after) == sorted(before), f"resolver had {before}, after reconnecting {after}"
    addr, err = _resolve(dut, shell, dns_name)
    assert addr is not None, f"could not resolve {dns_name} after reconnecting (error {err})"
