# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import ipaddress
import os
import socket
import subprocess
import threading
import time

import pytest

from twister_harness.helpers.config_reader import ConfigReader

HOSTAPD_CONF = """\
interface={iface}
ctrl_interface={ctrl}
ssid={ssid}
country_code={country}
hw_mode=a
channel={channel}
op_class={op_class}
ieee80211ah=1
s1g_prim_chwidth=1
s1g_prim_1mhz_chan_index=0
s1g_capab=[SHORT-GI-ALL]
beacon_int=100
dtim_period=2
wmm_enabled=1
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
sae_password={psk}
sae_pwe=1
ieee80211w=2
"""


def _wait_for(path, text, proc, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if text in path.read_text(errors="replace"):
            return
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    tail = "\n".join(path.read_text(errors="replace").splitlines()[-30:])
    pytest.fail(f"{proc.args[0]} did not report {text!r}:\n{tail}")


def _wait_for_port(host, port, proc, log, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            socket.create_connection((host, port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)
    pytest.fail(f"{proc.args[0]} is not listening on {host}:{port}:\n{log.read_text()}")


def _stop(procs):
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture(scope="session")
def kconfig(twister_harness_config) -> ConfigReader:
    device = twister_harness_config.devices[0]
    return ConfigReader(device.app_build_dir / "zephyr" / ".config")


@pytest.fixture(scope="session")
def log_dir(twister_harness_config):
    path = twister_harness_config.devices[0].app_build_dir / "halow"
    path.mkdir(exist_ok=True)
    return path


@pytest.fixture(scope="session")
def halow_iface():
    return os.environ.get("HALOW_IFACE")


@pytest.fixture(scope="session", autouse=True)
def halow_ap(halow_iface, kconfig, server_ip, log_dir, tmp_path_factory):
    if not halow_iface:
        yield None
        return

    missing = [v for v in ("HALOW_AP_OP_CLASS", "HALOW_AP_CHANNEL") if not os.environ.get(v)]
    if missing:
        pytest.fail(f"{', '.join(missing)} must be set to run the AP")

    tmp = tmp_path_factory.mktemp("halow_ap")
    net = ipaddress.ip_interface(f"{server_ip}/24").network
    hosts = list(net.hosts())
    subprocess.run(["ip", "addr", "flush", "dev", halow_iface], check=True)
    subprocess.run(["ip", "addr", "add", f"{server_ip}/{net.prefixlen}", "dev", halow_iface],
                   check=True)

    conf = log_dir / "hostapd.conf"
    conf.write_text(HOSTAPD_CONF.format(
        iface=halow_iface,
        ctrl=tmp / "hostapd",
        ssid=kconfig.read("CONFIG_WIFI_SSID"),
        psk=kconfig.read("CONFIG_WIFI_PSK"),
        country=kconfig.read("CONFIG_WIFI_MORSEMICRO_REGION"),
        channel=os.environ["HALOW_AP_CHANNEL"],
        op_class=os.environ["HALOW_AP_OP_CLASS"],
    ))
    hostapd_log = log_dir / "hostapd.log"
    dnsmasq_log = log_dir / "dnsmasq.log"
    procs = []
    try:
        procs.append(subprocess.Popen(["hostapd_s1g", "-t", str(conf)],
                                      stdout=hostapd_log.open("w"), stderr=subprocess.STDOUT))
        _wait_for(hostapd_log, "AP-ENABLED", procs[-1], 30.0)
        procs.append(subprocess.Popen(
            ["dnsmasq", "--no-daemon", "--port=0", "--no-resolv", "--no-hosts",
             "--bind-interfaces", f"--interface={halow_iface}", "--except-interface=lo",
             f"--dhcp-range={hosts[99]},{hosts[199]},12h",
             f"--dhcp-leasefile={tmp / 'leases'}", f"--pid-file={tmp / 'dnsmasq.pid'}",
             "--log-dhcp", "--log-facility=-"],
            stdout=dnsmasq_log.open("w"), stderr=subprocess.STDOUT))
        _wait_for(dnsmasq_log, "DHCP, IP range", procs[-1], 10.0)
        yield tmp
    finally:
        _stop(procs)


class TcpSink:
    def __init__(self, port):
        self.server = socket.create_server(("", port), reuse_port=True)
        self.data = bytearray()
        self.connected = threading.Event()
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.server.accept()
        self.connected.set()
        with conn:
            while chunk := conn.recv(4096):
                self.data += chunk
        self.closed.set()

    def close(self):
        self.server.close()


@pytest.fixture(scope="session")
def tcp_sink(kconfig):
    sink = TcpSink(kconfig.read_int("CONFIG_TCP_SERVER_PORT"))
    yield sink
    sink.close()
