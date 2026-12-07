# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import pytest

pytest_plugins = ["halow_fixtures"]


@pytest.fixture(scope="session")
def server_ip(kconfig) -> str:
    return kconfig.read("CONFIG_TCP_SERVER_IP")
