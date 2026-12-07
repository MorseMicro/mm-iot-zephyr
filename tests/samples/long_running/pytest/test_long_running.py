# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import logging

from twister_harness import DeviceAdapter

logger = logging.getLogger(__name__)

PATTERN = b"MORSE: hello world!\n"


def test_long_running(tcp_sink, dut: DeviceAdapter, kconfig):
    duration_s = kconfig.read_int("CONFIG_TEST_DURATION") / 1000
    payload_size = kconfig.read_int("CONFIG_PAYLOAD_SIZE")

    assert tcp_sink.connected.wait(timeout=90.0), "DUT did not connect to the TCP sink"
    assert tcp_sink.closed.wait(timeout=duration_s + 60.0), "TCP connection was not closed"
    expected = int(duration_s) * payload_size
    logger.info("TCP sink received %d bytes (%d payloads of %d), expected about %d",
                len(tcp_sink.data), len(tcp_sink.data) // payload_size, payload_size, expected)
    assert len(tcp_sink.data) >= 0.8 * expected, \
        f"received {len(tcp_sink.data)} bytes, expected about {expected}"

    block = (PATTERN * (payload_size // len(PATTERN) + 1))[:payload_size]
    count = len(tcp_sink.data) // payload_size
    assert len(tcp_sink.data) % payload_size == 0, "partial payload received"
    assert bytes(tcp_sink.data) == block * count, "payload content mismatch"
