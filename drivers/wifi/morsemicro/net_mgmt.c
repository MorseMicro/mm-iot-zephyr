/* Copyright 2026 Morse Micro
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "morsemicro_log.h"
LOG_MODULE_DECLARE(LOG_MODULE_NAME, CONFIG_WIFI_LOG_LEVEL);

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <string.h>
#include <errno.h>
#include <zephyr/net/wifi_mgmt.h>

#include <morsemicro/region.h>

#include "morsemicro_common.h"
#include "morsemicro_mgmt.h"
#include "mmwlan.h"
#include "mmpkt.h"
#include "mmregdb.h"

#if defined(CONFIG_WIFI_NM)
#include <zephyr/net/wifi_nm.h>

DEFINE_WIFI_NM_INSTANCE(morsemicro, &morsemicro_wifi_mgmt_ops);
#endif /* CONFIG_WIFI_NM */

static const uint8_t morsemicro_bcf_regions[] = {
#include "morsemicro_bcf_regions.inc"
};

static const size_t bcf_regions_len = sizeof(morsemicro_bcf_regions);

#if defined(CONFIG_NET_STATISTICS_WIFI)
/* Count a frame handed to or received from the chip. @p frame starts with the Ethernet header. */
static void mmnetif_stats_frame(struct morsemicro_vif_data *vif_data, bool tx, uint8_t *frame,
				size_t len)
{
	struct net_eth_addr *dst = (struct net_eth_addr *)frame;
	struct net_stats_wifi *stats = &vif_data->stats;
	struct net_stats_pkts *cast;
	k_spinlock_key_t key;

	if (net_eth_is_addr_broadcast(dst)) {
		cast = &stats->broadcast;
	} else if (net_eth_is_addr_multicast(dst)) {
		cast = &stats->multicast;
	} else {
		cast = &stats->unicast;
	}

	key = k_spin_lock(&vif_data->stats_lock);
	if (tx) {
		stats->pkts.tx++;
		stats->bytes.sent += len;
		cast->tx++;
	} else {
		stats->pkts.rx++;
		stats->bytes.received += len;
		cast->rx++;
	}
	k_spin_unlock(&vif_data->stats_lock, key);
}

static void mmnetif_stats_error(struct morsemicro_vif_data *vif_data, bool tx)
{
	k_spinlock_key_t key = k_spin_lock(&vif_data->stats_lock);

	if (tx) {
		vif_data->stats.errors.tx++;
	} else {
		vif_data->stats.errors.rx++;
	}
	k_spin_unlock(&vif_data->stats_lock, key);
}

static void mmnetif_stats_overrun(struct morsemicro_vif_data *vif_data)
{
	k_spinlock_key_t key = k_spin_lock(&vif_data->stats_lock);

	vif_data->stats.overrun_count++;
	k_spin_unlock(&vif_data->stats_lock, key);
}
#else
static inline void mmnetif_stats_frame(struct morsemicro_vif_data *vif_data, bool tx,
				       uint8_t *frame, size_t len)
{
}

static inline void mmnetif_stats_error(struct morsemicro_vif_data *vif_data, bool tx)
{
}

static inline void mmnetif_stats_overrun(struct morsemicro_vif_data *vif_data)
{
}
#endif /* defined(CONFIG_NET_STATISTICS_WIFI) */

static int mmnetif_vif_tx(struct morsemicro_vif_data *vif_data, struct net_pkt *pkt)
{
	const int pkt_len = net_pkt_get_len(pkt);
	struct mmwlan_tx_metadata metadata = MMWLAN_TX_METADATA_INIT;
	struct mmpkt *tx_pkt;
	struct mmpktview *pkt_view;
	struct net_eth_addr dst = {0};
	uint8_t *pkt_data;
	int ret;
	enum mmwlan_status status;

	status = mmwlan_tx_wait_until_ready(MMWLAN_TX_DEFAULT_TIMEOUT_MS);
	if (status != MMWLAN_SUCCESS) {
		mmnetif_stats_overrun(vif_data);
		return mmwlan_err_to_errno(status);
	}

	tx_pkt = mmwlan_alloc_mmpkt_for_tx(pkt_len, MMWLAN_TX_DEFAULT_QOS_TID);
	if (tx_pkt == NULL) {
		mmnetif_stats_overrun(vif_data);
		return -ENOMEM;
	}

	pkt_view = mmpkt_open(tx_pkt);
	pkt_data = mmpkt_append(pkt_view, pkt_len);
	ret = net_pkt_read(pkt, pkt_data, pkt_len);
	if (ret == 0 && pkt_len < sizeof(dst)) {
		ret = -EINVAL;
	}
	if (ret == 0) {
		/* mmwlan owns the buffer once queued, so keep the destination for the stats */
		memcpy(&dst, pkt_data, sizeof(dst));
	}
	mmpkt_close(&pkt_view);

	if (ret < 0) {
		LOG_ERR("Failed to read packet buffer");
		mmpkt_release(tx_pkt);
		mmnetif_stats_error(vif_data, true);
		return ret;
	}

	metadata.vif = vif_data->vif;

	status = mmwlan_tx_pkt(tx_pkt, &metadata);
	if (status != MMWLAN_SUCCESS) {
		LOG_ERR("Failed to send packet - %d", status);
		mmnetif_stats_error(vif_data, true);
		return mmwlan_err_to_errno(status);
	}

	mmnetif_stats_frame(vif_data, true, dst.addr, pkt_len);
	LOG_DBG("Packet sent");

	return 0;
}

int mmnetif_tx(const struct device *dev, struct net_pkt *pkt)
{
	struct morsemicro_data *dev_data = dev->data;
	const int pkt_len = net_pkt_get_len(pkt);

	if (dev_data->mmwlan_state == MMWLAN_UNINITIALIZED) {
		return -ENODEV;
	}

	if (pkt_len > NET_ETH_MAX_FRAME_SIZE) {
		return -ENOMEM;
	}

	return mmnetif_vif_tx(&dev_data->sta, pkt);
};

static void mmnetif_rx(struct mmpkt *mmpkt, const struct mmwlan_rx_metadata *metadata, void *arg)
{
	struct morsemicro_vif_data *vif_data = (struct morsemicro_vif_data *)arg;
	struct mmpktview *pkt_view;
	struct net_pkt *pkt;
	uint8_t *pkt_data;
	uint32_t pkt_len;

	ARG_UNUSED(metadata);

	NET_ASSERT(vif_data != NULL);
	if (vif_data->iface == NULL) {
		LOG_ERR("Unhandled packet, network interface unavailable");
		mmpkt_release(mmpkt);
		return;
	}

	pkt_view = mmpkt_open(mmpkt);
	pkt_data = mmpkt_get_data_start(pkt_view);
	pkt_len = mmpkt_get_data_length(pkt_view);

	if (pkt_len < sizeof(struct net_eth_addr)) {
		LOG_ERR("Runt frame (%u bytes)", pkt_len);
		mmnetif_stats_error(vif_data, false);
		goto done;
	}

	pkt = net_pkt_rx_alloc_with_buffer(vif_data->iface, pkt_len, AF_UNSPEC, 0, K_MSEC(200));
	if (!pkt) {
		LOG_ERR("Failed to allocate packet buffer");
		mmnetif_stats_overrun(vif_data);
		goto done;
	}

	if (net_pkt_write(pkt, pkt_data, pkt_len) < 0) {
		LOG_ERR("Failed to write packet data");
		net_pkt_unref(pkt);
		mmnetif_stats_error(vif_data, false);
		goto done;
	}

	/* Count before handing off, the frame data stays valid until mmpkt_release() */
	mmnetif_stats_frame(vif_data, false, pkt_data, pkt_len);

	if (net_recv_data(vif_data->iface, pkt) < 0) {
		LOG_ERR("Failed to propagate packet");
		net_pkt_unref(pkt);
		mmnetif_stats_error(vif_data, false);
		goto done;
	}

done:
	mmpkt_close(&pkt_view);
	mmpkt_release(mmpkt);
}

static void mmnetif_vif_state(const struct mmwlan_vif_state *state, void *arg)
{
	struct morsemicro_vif_data *vif_data = (struct morsemicro_vif_data *)arg;
	NET_ASSERT(vif_data != NULL);

	if (state->link_state == MMWLAN_LINK_DOWN) {
		net_if_dormant_on(vif_data->iface);
		/* Report the loss of an established link, whatever the cause */
		if (vif_data->vif == MMWLAN_VIF_STA && vif_data->status == WIFI_STATE_COMPLETED) {
			wifi_mgmt_raise_disconnect_result_event(
				vif_data->iface, vif_data->disconnect_requested
							 ? WIFI_REASON_DISCONN_USER_REQUEST
							 : WIFI_REASON_DISCONN_UNSPECIFIED);
		}
		vif_data->disconnect_requested = false;
		vif_data->status = WIFI_STATE_INACTIVE;
	} else {
		vif_data->disconnect_requested = false;
		net_if_dormant_off(vif_data->iface);
		if (vif_data->vif == MMWLAN_VIF_STA) {
			(void)k_work_cancel_delayable(&vif_data->connect_timeout);
#if defined(CONFIG_NET_DHCPV4)
			net_dhcpv4_restart(vif_data->iface);
#endif /* defined(CONFIG_NET_DHCPV4) */
			wifi_mgmt_raise_connect_result_event(vif_data->iface,
							     WIFI_STATUS_CONN_SUCCESS);
		}
		vif_data->status = WIFI_STATE_COMPLETED;
	}
}

static int bcf_reg_dne(const char *country_code)
{
	for (size_t i = 0; i < bcf_regions_len; i += 2) {
		if (country_code[0] == morsemicro_bcf_regions[i] &&
		    country_code[1] == morsemicro_bcf_regions[i + 1]) {
			return 0;
		}
	}
	return -EINVAL;
}

int morsemicro_region_validate(const char *country_code)
{
	if (bcf_reg_dne(country_code)) {
		LOG_ERR("Region %s missing radio configuration parameters in BCF", country_code);
		return -EINVAL;
	}
	if (mmwlan_lookup_regulatory_domain(get_regulatory_db(), country_code) == NULL) {
		LOG_ERR("Region %s missing Wi-Fi channel definitions in mmregdb", country_code);
		return -ENOENT;
	}
	return 0;
}

__weak const char *morsemicro_boot_region(void)
{
	return CONFIG_WIFI_MORSEMICRO_REGION;
}

int morsemicro_wlan_start(struct net_if *iface, struct morsemicro_data *dev_data,
			  const char *country_code)
{
	enum mmwlan_status status;
	const struct mmwlan_s1g_channel_list *channel_list;
	struct mmwlan_boot_args boot_args = MMWLAN_BOOT_ARGS_INIT;
	struct mmwlan_sta_args init_args = MMWLAN_STA_ARGS_INIT;
	int ret;
#if defined(CONFIG_WIFI_MORSEMICRO_AP_MODE)
	struct mmwlan_ap_args ap_init_args = MMWLAN_AP_ARGS_INIT;
#endif

	ret = morsemicro_region_validate(country_code);
	if (ret < 0) {
		dev_data->channel_list = NULL;
		return ret;
	}
	channel_list = mmwlan_lookup_regulatory_domain(get_regulatory_db(), country_code);

	mmwlan_init();
#if CONFIG_WIFI_MORSEMICRO_MAX_TX_POWER_DBM < 30
	/* Override is reset by mmwlan_init(), so must be reapplied on every start */
	status = mmwlan_override_max_tx_power(CONFIG_WIFI_MORSEMICRO_MAX_TX_POWER_DBM);
	if (status != MMWLAN_SUCCESS) {
		LOG_WRN("Failed to override max TX power (%d)", status);
	}
#endif
	mmwlan_set_channel_list(channel_list);
	dev_data->channel_list = channel_list;
	dev_data->country_code = country_code;

	status = mmwlan_boot(&boot_args);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_boot failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}

	dev_data->mmwlan_state = MMWLAN_INITIALIZED;

	if (!IS_ENABLED(CONFIG_WIFI_MORSEMICRO_POWERSAVE)) {
		status = mmwlan_set_power_save_mode(MMWLAN_PS_DISABLED);
		if (status != MMWLAN_SUCCESS) {
			LOG_DBG("mmwlan_set_power_save_mode failed with code %d", status);
			return mmwlan_err_to_errno(status);
		}
	}

	/* Set MAC hardware address */
	status = mmwlan_get_vif_mac_addr(dev_data->sta.vif, dev_data->sta.mac_addr);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_get_vif_mac_addr failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}

	/* net_if_set_link_addr() refuses to run while the iface is running. Dormant
	 * first so the transient down/up doesn't trigger DHCP/autoconf.
	 */
	net_if_dormant_on(iface);

	net_if_down(iface);

	if (net_if_set_link_addr(iface, dev_data->sta.mac_addr, MMWLAN_MAC_ADDR_LEN,
				 NET_LINK_ETHERNET)) {
		LOG_ERR("Failed to set link address");
	}

	net_if_up(iface);

	status = mmwlan_register_rx_pkt_ext_cb(dev_data->sta.vif, mmnetif_rx, &dev_data->sta);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_register_rx_pkt_ext_cb failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}

	status = mmwlan_register_vif_state_cb(dev_data->sta.vif, mmnetif_vif_state, &dev_data->sta);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_register_vif_state_cb failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}

#if defined(CONFIG_WIFI_MORSEMICRO_AP_MODE)
	dev_data->ap.vif = MMWLAN_VIF_AP;
	memcpy(&dev_data->ap.ap_args, &ap_init_args, sizeof(struct mmwlan_ap_args));

	status = mmwlan_register_rx_pkt_ext_cb(dev_data->ap.vif, mmnetif_rx, &dev_data->ap);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_register_rx_pkt_ext_cb (AP) failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}

	status = mmwlan_register_vif_state_cb(dev_data->ap.vif, mmnetif_vif_state, &dev_data->ap);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_register_vif_state_cb (AP) failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}
#endif /* defined(CONFIG_WIFI_MORSEMICRO_AP_MODE) */

	LOG_DBG("Morse Micro Wi-Fi HaLow interface initialised.\n"
		"MAC address %02x:%02x:%02x:%02x:%02x:%02x",
		dev_data->sta.mac_addr[0], dev_data->sta.mac_addr[1], dev_data->sta.mac_addr[2],
		dev_data->sta.mac_addr[3], dev_data->sta.mac_addr[4], dev_data->sta.mac_addr[5]);

	status = mmwlan_get_version(&dev_data->version);
	if (status != MMWLAN_SUCCESS) {
		LOG_DBG("mmwlan_get_version failed with code %d", status);
		return mmwlan_err_to_errno(status);
	}

	LOG_DBG("Morse Micro firmware version %s, morselib version %s, Morse Micro chip ID "
		"0x%04x\n",
		dev_data->version.morse_fw_version, dev_data->version.morselib_version,
		dev_data->version.morse_chip_id);

	/* L1 network layer (physical layer) is up */
	net_if_carrier_on(iface);

	dev_data->sta.status = WIFI_STATE_INACTIVE;
	memcpy(&dev_data->sta.sta_args, &init_args, sizeof(struct mmwlan_sta_args));

	return 0;
}

void morsemicro_iface_init(struct net_if *iface)
{
	const struct device *dev = net_if_get_device(iface);
	struct morsemicro_data *dev_data = dev->data;
	struct ethernet_context *eth_ctx = net_if_l2_data(iface);
	const char *region;

	eth_ctx->eth_if_type = L2_ETH_IF_TYPE_WIFI;
	dev_data->sta.iface = iface;
	dev_data->sta.vif = MMWLAN_VIF_STA;
	dev_data->sta.status = WIFI_STATE_INTERFACE_DISABLED;
	dev_data->mmwlan_state = MMWLAN_UNINITIALIZED;
	k_work_init_delayable(&dev_data->sta.connect_timeout, morsemicro_connect_timeout_handler);
	net_if_carrier_off(iface);
	net_if_dormant_on(iface);

	LOG_DBG("%s: initialising Morse Micro interface\n", __func__);

	/* Initialize Ethernet L2 stack, done once regardless of mmwlan start outcome */
	ethernet_init(dev_data->sta.iface);
#if defined(CONFIG_WIFI_NM)
	wifi_nm_register_mgd_type_iface(&wifi_nm_morsemicro, WIFI_TYPE_STA, iface);
#endif /* CONFIG_WIFI_NM */

	if (!IS_ENABLED(CONFIG_WIFI_MORSEMICRO_IF_AUTO_START)) {
		net_if_flag_set(iface, NET_IF_NO_AUTO_START);
	}

	region = morsemicro_boot_region();
	if ((strcmp(region, CONFIG_WIFI_MORSEMICRO_REGION) != 0) &&
	    (morsemicro_region_validate(region) != 0)) {
		LOG_WRN("Boot region %s unsupported, using %s", region,
			CONFIG_WIFI_MORSEMICRO_REGION);
		region = CONFIG_WIFI_MORSEMICRO_REGION;
	}

	if (morsemicro_wlan_start(iface, dev_data, region) != 0) {
		LOG_DBG("%s: mmwlan start failed, interface left down", __func__);
	}
}

const struct net_wifi_mgmt_offload morsemicro_net_mgmt_ops = {
	.wifi_iface.iface_api.init = morsemicro_iface_init,
	.wifi_iface.send = mmnetif_tx,
	.wifi_mgmt_api = &morsemicro_wifi_mgmt_ops,
};

#if defined(CONFIG_WIFI_MORSEMICRO_AP_MODE)
int mmnetif_tx_ap(const struct device *dev, struct net_pkt *pkt)
{
	struct morsemicro_data *dev_data = dev->data;
	const int pkt_len = net_pkt_get_len(pkt);

	if (dev_data->mmwlan_state == MMWLAN_UNINITIALIZED) {
		return -ENODEV;
	}

	if (pkt_len > NET_ETH_MAX_FRAME_SIZE) {
		return -ENOMEM;
	}

	return mmnetif_vif_tx(&dev_data->ap, pkt);
}

void morsemicro_ap_iface_init(struct net_if *iface)
{
	const struct device *dev = net_if_get_device(iface);
	struct morsemicro_data *dev_data = dev->data;
	struct ethernet_context *eth_ctx = net_if_l2_data(iface);

	eth_ctx->eth_if_type = L2_ETH_IF_TYPE_WIFI;
	dev_data->ap.iface = iface;
	dev_data->ap.status = WIFI_STATE_INTERFACE_DISABLED;

	LOG_DBG("%s: initialising Morse Micro AP interface\n", __func__);

	ethernet_init(iface);

#if defined(CONFIG_WIFI_NM)
	wifi_nm_register_mgd_type_iface(&wifi_nm_morsemicro, WIFI_TYPE_SAP, iface);
#endif /* CONFIG_WIFI_NM */
}

const struct net_wifi_mgmt_offload morsemicro_net_mgmt_ap_ops = {
	.wifi_iface.iface_api.init = morsemicro_ap_iface_init,
	.wifi_iface.send = mmnetif_tx_ap,
	.wifi_mgmt_api = &morsemicro_wifi_mgmt_ops,
};
#endif /* defined(CONFIG_WIFI_MORSEMICRO_AP_MODE) */
