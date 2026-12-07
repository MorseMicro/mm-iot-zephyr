# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import os
import re
import subprocess
import time

import pytest

from conftest import _wait_for_disconnect
from twister_harness import DeviceAdapter, Shell


_ZPERF_PORT = 5001
_ZPERF_DURATION_S = 5

_DNS_RESULT_RE = re.compile(r"^dns:\s+(\d|[0-9a-f]+:)", re.IGNORECASE)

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
