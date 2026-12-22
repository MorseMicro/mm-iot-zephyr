# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import logging
import os
import re
import time
import warnings
from pathlib import Path

import pytest

from twister_harness import DeviceAdapter, Shell
from twister_harness.exceptions import TwisterHarnessTimeoutException
from twister_harness.helpers.config_reader import ConfigReader

from paced_shell import PacedShell

logger = logging.getLogger(__name__)


def pytest_configure(config):
    config.addinivalue_line("markers", "stress: repeated-cycle test too slow for the quick suite")


@pytest.fixture
def dut_supported_regions(dut: DeviceAdapter) -> tuple[str, ...] | None:
    reg_inc = dut.device_config.app_build_dir / "modules/morsemicro/components/morsemicro/firmware/morsemicro_bcf_regions.raw"
    if not reg_inc.is_file():
        return None
    packed = reg_inc.read_text().strip()
    regions = tuple(packed[i: i + 2] for i in range(0, len(packed), 2))

    if regions is None:
        warnings.warn(f"missing supported regions @ '{reg_inc}'")
    return regions


@pytest.fixture
def shell(shell: Shell) -> PacedShell:
    return PacedShell(shell._device, shell.prompt, shell.base_timeout)


@pytest.fixture(scope="session")
def kconfig(dut: DeviceAdapter) -> ConfigReader:
    build_dir = dut.device_config.app_build_dir or dut.device_config.build_dir
    return ConfigReader(Path(build_dir) / "zephyr" / ".config")


@pytest.fixture(scope="session")
def wifi_band(kconfig: ConfigReader) -> str | None:
    # the driver reports the band only with its Zephyr patches applied
    return "Sub-1GHz" if kconfig.read_bool("CONFIG_WIFI_MORSEMICRO_PATCHED", False) else None


@pytest.fixture(autouse=True)
def reboot_before_test(dut: DeviceAdapter, shell: PacedShell) -> None:
    # dut/shell are session-scoped (pytest_dut_scope in testcase.yaml); reboot
    # instead of re-flashing to give each test a clean boot.
    dut.clear_buffer()
    shell.write(b"kernel reboot cold\n")
    dut.readlines_until(regex=r"\*\*\* Booting Zephyr", timeout=30.0)
    if not shell.wait_for_prompt():
        pytest.fail("Prompt not found after reboot")
    time.sleep(0.5)  # more boot log can land after the first prompt
    dut.clear_buffer()


def skip_if_not_built(lines: list[str], what: str) -> list[str]:
    if any("command not found" in line for line in lines):
        pytest.skip(f"{what} not built")
    return lines


_IFACE_HEADER_RE = re.compile(r"^Interface\s+\S+\s+\(\S+\)\s+\((.*)\)\s+\[(\d+)\]")
_DEVICE_RE = re.compile(r"^Device\s*:\s*(\S+)")


@pytest.fixture
def wifi_iface(shell: Shell) -> int:
    # Down interfaces don't display anything useful without explicitly targetting them
    indices = [int(m.group(2)) for line in shell.exec_command("net iface")
               if (m := _IFACE_HEADER_RE.match(line.strip())) and m.group(1) == "WiFi"]

    for idx in indices:
        out = shell.exec_command(f"net iface {idx}")
        device = next((m.group(1) for l in out if (m := _DEVICE_RE.match(l.strip()))), None)
        if device and "morse" in device.lower():
            return idx

    # The device name is the devicetree node name, which isn't always morse-specific (e.g. "wifi")
    if len(indices) == 1:
        return indices[0]

    pytest.fail(f"no morse wifi interface found among `net iface` WiFi indices {indices}")


@pytest.fixture
def run_cycles(record_testsuite_property):
    """Run cycle() count times, past failures, and report the totals in the JUnit properties."""
    def run(name: str, count: int, cycle) -> str | None:
        failures = []
        for i in range(1, count + 1):
            try:
                cycle()
            except (AssertionError, TimeoutError, TwisterHarnessTimeoutException,
                    pytest.fail.Exception) as e:
                logger.warning("%s %d/%d failed: %s", name, i, count, e)
                failures.append((i, e))

        record_testsuite_property(f"{name}_iterations", count)
        record_testsuite_property(f"{name}_failures", len(failures))
        if not failures:
            return None
        return (f"{len(failures)}/{count} {name} cycles failed; first at {failures[0][0]}: "
                f"{failures[0][1]}")

    return run


@pytest.fixture
def wifi_disconnect(shell: Shell, wifi_iface: int):
    yield
    shell.exec_command(f"wifi disconnect -i {wifi_iface}")


@pytest.fixture(scope="session")
def wifi_country_code() -> str:
    country = os.environ.get("HALOW_TEST_COUNTRY")
    if not country:
        pytest.skip("HALOW_TEST_COUNTRY not set")
    return country


_REG_DOMAIN_RE = re.compile(r"Wi-Fi Regulatory domain is:\s*(\S+)")
REGION_TIMEOUT_S = 15.0


@pytest.fixture
def get_region(shell: Shell, wifi_iface: int):
    def _get() -> str:
        out = shell.exec_command(f"wifi reg_domain -i {wifi_iface}")
        m = _REG_DOMAIN_RE.search("\n".join(out))
        assert m, f"could not parse `wifi reg_domain` output: {out!r}"
        return m.group(1)
    return _get


@pytest.fixture
def set_region(shell: Shell, wifi_iface: int, get_region):
    def _set(country: str) -> list[str]:
        if get_region() == country:
            return []
        return shell.exec_command(f"wifi reg_domain -i {wifi_iface} {country}",
                                  timeout=REGION_TIMEOUT_S)
    return _set


@pytest.fixture
def wifi_set_region(set_region, wifi_country_code: str) -> None:
    # no region is compiled in, so the chip stays down until one is set
    set_region(wifi_country_code)


_IPV4_ADDR_RE = re.compile(r"^\s*((?:\d{1,3}\.){3}\d{1,3})/\S+ (?:DHCP|manual|overridable)\b")


def _wait_for_dhcpv4(shell: Shell, iface: int, timeout: float = 30.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = shell.exec_command(f"net iface {iface}")
        for line in out:
            m = _IPV4_ADDR_RE.match(line)
            if m and m.group(1) != "0.0.0.0":
                return m.group(1)
        time.sleep(1.0)
    raise TimeoutError("no DHCPv4 lease within timeout")


def _wait_for_disconnect(shell: Shell, iface: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = shell.exec_command(f"wifi status -i {iface}")
        if any(re.search(r"State: (DISCONNECTED|INACTIVE)", line) for line in out):
            return
        time.sleep(1.0)
    pytest.fail(f"wifi status did not report DISCONNECTED or INACTIVE within {timeout}s "
                "of disconnect")


@pytest.fixture
def wifi_connect(dut: DeviceAdapter, shell: Shell, wifi_disconnect, wifi_iface: int,
                 ap_ssid: str, ap_psk: str, ap_key_mgmt: str, ap_mfp: str):
    def connect() -> str:
        shell.exec_command(
            f"wifi connect -i {wifi_iface} -s {ap_ssid} -p {ap_psk} -k {ap_key_mgmt} -w {ap_mfp}"
        )
        lines = dut.readlines_until(regex=r"Connected|Connection request failed", timeout=30.0)
        if not any("Connected" in line for line in lines):
            pytest.fail("wifi did not connect")
        return _wait_for_dhcpv4(shell, wifi_iface)

    return connect


@pytest.fixture
def wifi_connected(wifi_connect) -> str:
    return wifi_connect()


@pytest.fixture
def gateway_ip(shell: Shell, wifi_connected: str) -> str:
    out = shell.exec_command("net iface")
    gw_re = re.compile(r"IPv4 gateway\s*:\s*(\d+\.\d+\.\d+\.\d+)")
    for line in out:
        m = gw_re.search(line)
        if m and m.group(1) != "0.0.0.0":
            return m.group(1)
    pytest.fail("could not determine IPv4 gateway from `net iface`")


@pytest.fixture(scope="session")
def ap_ssid() -> str:
    ssid = os.environ.get("HALOW_TEST_SSID")
    if not ssid:
        pytest.skip("HALOW_TEST_SSID not set")
    return ssid


@pytest.fixture(scope="session")
def ap_psk() -> str:
    psk = os.environ.get("HALOW_TEST_PSK")
    if not psk:
        pytest.skip("HALOW_TEST_PSK not set")
    return psk


@pytest.fixture(scope="session")
def ap_key_mgmt(ap_psk: str) -> str:
    # The morse drivers only accept WIFI_SECURITY_TYPE_SAE (3) or _NONE (0)
    # (see drivers/wifi/morse_sm/morse.c). HaLow is always SAE when secured,
    # so the value can be derived from whether a PSK is provided.
    return "3" if ap_psk else "0"


@pytest.fixture(scope="session")
def ap_mfp(ap_psk: str) -> str:
    # SAE (the only secured mode the morse driver supports) requires MFP
    # (802.11w). Open networks don't use it.
    return "2" if ap_psk else "0"
