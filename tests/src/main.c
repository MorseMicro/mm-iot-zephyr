/*
 * Copyright 2026 Morse Micro
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdlib.h>

#include <zephyr/net/sntp.h>
#include <zephyr/net/socket.h>
#include <zephyr/shell/shell.h>

#define ACCEPT_POLL_TIMEOUT_MS 15000
#define CYCLE_POLL_TIMEOUT_MS  10000

static int accept_once(const struct shell *sh, uint16_t port)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_ANY),
	};
	char byte;
	int listener;
	int client;
	int ret = 0;

	listener = zsock_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (listener < 0) {
		return -errno;
	}

	if (zsock_bind(listener, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    zsock_listen(listener, 1) < 0) {
		ret = -errno;
		goto close_listener;
	}

	shell_print(sh, "halow_test: listening %u", port);

	struct zsock_pollfd pfd = {
		.fd = listener,
		.events = ZSOCK_POLLIN,
	};

	ret = zsock_poll(&pfd, 1, ACCEPT_POLL_TIMEOUT_MS);
	if (ret <= 0) {
		ret = ret == 0 ? -ETIMEDOUT : -errno;
		goto close_listener;
	}

	client = zsock_accept(listener, NULL, NULL);
	if (client < 0) {
		ret = -errno;
		goto close_listener;
	}

	pfd.fd = client;
	ret = zsock_poll(&pfd, 1, CYCLE_POLL_TIMEOUT_MS);
	if (ret <= 0) {
		ret = ret == 0 ? -ETIMEDOUT : -errno;
		goto close_client;
	}

	ret = zsock_recv(client, &byte, sizeof(byte), 0) < 0 ? -errno : 0;

close_client:
	zsock_close(client);

close_listener:
	zsock_close(listener);
	return ret;
}

static int cmd_accept(const struct shell *sh, size_t argc, char **argv)
{
	uint16_t port = (uint16_t)strtoul(argv[1], NULL, 0);
	unsigned long count = strtoul(argv[2], NULL, 0);

	for (unsigned long i = 0; i < count; i++) {
		int ret = accept_once(sh, port);

		if (ret < 0) {
			shell_error(sh, "halow_test: error %d", ret);
			return ret;
		}
		shell_print(sh, "halow_test: accepted %lu", i);
	}

	shell_print(sh, "halow_test: done");
	return 0;
}

static int tcp_connect_once(const struct sockaddr_in *peer)
{
	struct zsock_pollfd pfd = {
		.events = ZSOCK_POLLIN,
	};
	char byte;
	int sock;
	int ret;

	sock = zsock_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (sock < 0) {
		return -errno;
	}

	if (zsock_connect(sock, (const struct sockaddr *)peer, sizeof(*peer)) < 0) {
		ret = -errno;
		goto close_sock;
	}

	/* Let the host close first so it holds TIME_WAIT, not the DUT */
	pfd.fd = sock;
	ret = zsock_poll(&pfd, 1, CYCLE_POLL_TIMEOUT_MS);
	if (ret <= 0) {
		ret = ret == 0 ? -ETIMEDOUT : -errno;
		goto close_sock;
	}

	ret = zsock_recv(sock, &byte, sizeof(byte), 0) < 0 ? -errno : 0;

close_sock:
	zsock_close(sock);
	return ret;
}

static int udp_send_once(const struct sockaddr_in *peer)
{
	int sock;
	int ret = 0;

	sock = zsock_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock < 0) {
		return -errno;
	}

	if (zsock_sendto(sock, "x", 1, 0, (const struct sockaddr *)peer, sizeof(*peer)) < 0) {
		ret = -errno;
	}

	zsock_close(sock);
	return ret;
}

static int listen_once(const struct sockaddr_in *addr)
{
	int sock;
	int ret = 0;

	sock = zsock_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (sock < 0) {
		return -errno;
	}

	if (zsock_bind(sock, (const struct sockaddr *)addr, sizeof(*addr)) < 0 ||
	    zsock_listen(sock, 1) < 0) {
		ret = -errno;
	}

	zsock_close(sock);
	return ret;
}

typedef int (*cycle_fn)(const struct sockaddr_in *addr);

static int run_cycles(const struct shell *sh, const char *count_arg, cycle_fn once,
		      const struct sockaddr_in *addr)
{
	unsigned long count = strtoul(count_arg, NULL, 0);

	for (unsigned long i = 0; i < count; i++) {
		int ret = once(addr);

		if (ret < 0) {
			shell_error(sh, "halow_test: cycle %lu error %d", i, ret);
			return ret;
		}
	}

	shell_print(sh, "halow_test: done");
	return 0;
}

static int parse_peer(const struct shell *sh, const char *ip, const char *port,
		      struct sockaddr_in *peer)
{
	*peer = (struct sockaddr_in){
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)strtoul(port, NULL, 0)),
	};

	if (net_addr_pton(AF_INET, ip, &peer->sin_addr) < 0) {
		shell_error(sh, "halow_test: bad address %s", ip);
		return -EINVAL;
	}

	return 0;
}

static int cmd_cycle_tcp(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);

	struct sockaddr_in peer;
	int ret = parse_peer(sh, argv[1], argv[2], &peer);

	if (ret < 0) {
		return ret;
	}

	return run_cycles(sh, argv[3], tcp_connect_once, &peer);
}

static int cmd_cycle_udp(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);

	struct sockaddr_in peer;
	int ret = parse_peer(sh, argv[1], argv[2], &peer);

	if (ret < 0) {
		return ret;
	}

	return run_cycles(sh, argv[3], udp_send_once, &peer);
}

static int cmd_cycle_listen(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);

	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)strtoul(argv[1], NULL, 0)),
		.sin_addr.s_addr = htonl(INADDR_ANY),
	};

	return run_cycles(sh, argv[2], listen_once, &addr);
}

static int cmd_sntp(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);

	uint32_t timeout_ms = strtoul(argv[2], NULL, 0);
	unsigned long count = strtoul(argv[3], NULL, 0);

	for (unsigned long i = 0; i < count; i++) {
		struct sntp_time ts;
		int ret = sntp_simple(argv[1], timeout_ms, &ts);

		if (ret < 0) {
			shell_print(sh, "halow_test: sntp error %d", ret);
		} else {
			shell_print(sh, "halow_test: sntp time %llu",
				    (unsigned long long)ts.seconds);
		}
	}

	shell_print(sh, "halow_test: done");

	return 0;
}

static int cmd_resolve(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);

	struct zsock_addrinfo hints = {.ai_family = NET_AF_INET};
	struct zsock_addrinfo *res = NULL;
	char buf[NET_IPV4_ADDR_LEN];
	int ret = zsock_getaddrinfo(argv[1], NULL, &hints, &res);

	if (ret != 0) {
		shell_error(sh, "halow_test: error %d", ret);
		return ret;
	}

	shell_print(sh, "halow_test: resolved %s",
		    net_addr_ntop(NET_AF_INET, &net_sin(res->ai_addr)->sin_addr, buf, sizeof(buf)));
	zsock_freeaddrinfo(res);
	return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(
	halow_test_cycle_cmds,
	SHELL_CMD_ARG(listen, NULL,
		      "Bind and listen on a TCP socket, then close it, <count> times.\n"
		      "Usage: cycle listen <port> <count>",
		      cmd_cycle_listen, 3, 0),
	SHELL_CMD_ARG(tcp, NULL,
		      "Connect a TCP socket, wait for the peer to close, then close it, "
		      "<count> times.\n"
		      "Usage: cycle tcp <ip> <port> <count>",
		      cmd_cycle_tcp, 4, 0),
	SHELL_CMD_ARG(udp, NULL,
		      "Send one UDP datagram from a new socket, then close it, <count> times.\n"
		      "Usage: cycle udp <ip> <port> <count>",
		      cmd_cycle_udp, 4, 0),
	SHELL_SUBCMD_SET_END);

SHELL_STATIC_SUBCMD_SET_CREATE(
	halow_test_cmds,
	SHELL_CMD_ARG(accept, NULL,
		      "Accept <count> TCP connections, one listener per connection.\n"
		      "Usage: accept <port> <count>",
		      cmd_accept, 3, 0),
	SHELL_CMD(cycle, &halow_test_cycle_cmds, "Open, use and close sockets repeatedly", NULL),
	SHELL_CMD_ARG(sntp, NULL,
		      "Query an SNTP server <count> times.\n"
		      "Usage: sntp <server> <timeout_ms> <count>",
		      cmd_sntp, 4, 0),
	SHELL_CMD_ARG(resolve, NULL, "Look up the IPv4 address of <name>", cmd_resolve, 2, 0),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(halow_test, &halow_test_cmds, "HaLow driver test helpers", NULL);

int main(void)
{
	return 0;
}
