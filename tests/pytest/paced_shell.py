# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

import logging
import re
import time

from twister_harness import Shell
from twister_harness.exceptions import TwisterHarnessTimeoutException

logger = logging.getLogger(__name__)


class PacedShell(Shell):
    """Shell that types slowly and retries a command the DUT did not echo back intact."""

    CHAR_DELAY_S = 0.001
    ECHO_TIMEOUT_S = 1.0
    ECHO_RETRIES = 3

    def write(self, data: bytes) -> None:
        for b in data:
            self._device.write(bytes([b]))
            time.sleep(self.CHAR_DELAY_S)

    def exec_command(self, command: str, timeout: float | None = None,
                     print_output: bool = True) -> list[str]:
        timeout = timeout or self.base_timeout
        for attempt in range(1, self.ECHO_RETRIES + 1):
            self._device.clear_buffer()
            # Ctrl-C makes the Zephyr shell discard a partial line left by a lost newline
            self.write(f"\x03{command}\n\n".encode())
            try:
                lines = self._device.readlines_until(
                    regex=f".*{re.escape(command)}", timeout=self.ECHO_TIMEOUT_S,
                    print_output=print_output)
            except (TwisterHarnessTimeoutException, AssertionError):
                logger.warning("'%s' not echoed intact (attempt %d/%d)",
                               command, attempt, self.ECHO_RETRIES)
                continue
            lines.extend(self._device.readlines_until(
                regex=re.escape(self.prompt), timeout=timeout, print_output=print_output))
            return lines
        raise TwisterHarnessTimeoutException(
            f"'{command}' not echoed intact after {self.ECHO_RETRIES} attempts")
