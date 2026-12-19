/*
 * Copyright 2026 Morse Micro
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef MORSEMICRO_REGION_H_
#define MORSEMICRO_REGION_H_

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Regulatory domain to boot the transceiver into
 *
 * Called once when the station interface is initialised. The default implementation returns
 * @kconfig{CONFIG_WIFI_MORSEMICRO_REGION}. Applications can provide their own implementation
 * to select the region at runtime (e.g. from persistent storage) without the transceiver
 * first booting into the build-time region.
 *
 * If the returned region is not supported by both the BCF and the regulatory database, the
 * driver falls back to @kconfig{CONFIG_WIFI_MORSEMICRO_REGION}.
 *
 * @return NULL terminated ISO/IEC 3166-1 alpha-2 country code. The string must remain valid
 *         for the lifetime of the driver.
 */
const char *morsemicro_boot_region(void);

#ifdef __cplusplus
}
#endif

#endif /* MORSEMICRO_REGION_H_ */
