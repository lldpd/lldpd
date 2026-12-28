/* -*- mode: c; c-file-style: "openbsd" -*- */
/*
 * Copyright (c) 2026 Roman Ondráček <mail@romanondracek.cz>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <check.h>
#include "common.h"

char filenameprefix[] = "mndp_send";

#ifdef ENABLE_MNDP

/* MikroTik CSS326-24G-2S+ running SwOS 2.20 (MAC and IP addresses have been
 * anonymized):

Ethernet II, Src: 00:00:5e:00:53:02, Dst: Broadcast (ff:ff:ff:ff:ff:ff)
Internet Protocol Version 4, Src: 192.0.2.2, Dst: 255.255.255.255
User Datagram Protocol, Src Port: 5678, Dst Port: 5678
Mikrotik Neighbor Discovery Protocol
    Header Unknown: 654d
    SeqNo: 0
    T 1, L 6: MAC-Address: 00:00:5e:00:53:02
    T 5, L 8: Identity: MikroTik
    T 7, L 4: Version: 2.20
    T 8, L 8: Platform: MikroTik
    T 10, L 4: Uptime: 6 days, 20 hours, 24 minutes, 1 second
    T 12, L 14: Board: CSS326-24G-2S+
    T 13, L 0: Unknown
*/
static char swos[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x5e, 0x00, 0x53,
	0x02, 0x08, 0x00, 0x45, 0x00, 0x00, 0x68, 0x63, 0xdc, 0x00, 0x00, 0xff, 0x11,
	0x95, 0xa6, 0xc0, 0x00, 0x02, 0x02, 0xff, 0xff, 0xff, 0xff, 0x16, 0x2e, 0x16,
	0x2e, 0x00, 0x54, 0xde, 0x02, 0x65, 0x4d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x06,
	0x00, 0x00, 0x5e, 0x00, 0x53, 0x02, 0x00, 0x05, 0x00, 0x08, 0x4d, 0x69, 0x6b,
	0x72, 0x6f, 0x54, 0x69, 0x6b, 0x00, 0x07, 0x00, 0x04, 0x32, 0x2e, 0x32, 0x30,
	0x00, 0x08, 0x00, 0x08, 0x4d, 0x69, 0x6b, 0x72, 0x6f, 0x54, 0x69, 0x6b, 0x00,
	0x0a, 0x00, 0x04, 0xe1, 0x07, 0x09, 0x00, 0x00, 0x0c, 0x00, 0x0e, 0x43, 0x53,
	0x53, 0x33, 0x32, 0x36, 0x2d, 0x32, 0x34, 0x47, 0x2d, 0x32, 0x53, 0x2b, 0x00,
	0x0d, 0x00, 0x00 };

/* MikroTik CRS112-8P-4S running RouterOS 7.25.3 (MAC and IP addresses and
 * software ID have been anonymized):

Ethernet II, Src: 00:00:5e:00:53:01, Dst: Broadcast (ff:ff:ff:ff:ff:ff)
Internet Protocol Version 4, Src: 192.0.2.1, Dst: 255.255.255.255
User Datagram Protocol, Src Port: 5678, Dst Port: 5678
Mikrotik Neighbor Discovery Protocol
    Header Unknown: 0000
    SeqNo: 20
    T 1, L 6: MAC-Address: 00:00:5e:00:53:01
    T 5, L 8: Identity: MikroTik
    T 7, L 26: Version: 7.25.3 2026-12-07 12:09:26
    T 8, L 8: Platform: MikroTik
    T 10, L 4: Uptime: 9 minutes, 41 seconds
    T 11, L 9: Software-ID: ABCD-EFGH
    T 12, L 12: Board: CRS112-8P-4S
    T 14, L 1: Unpack: None (1)
    T 16, L 13: Interface name: bridge/ether1
    T 18, L 1: Unknown: 00
    T 19, L 1: Unknown: 79
    T 17, L 4: IPv4-Address: 192.0.2.1
    T 15, L 16: IPv6-Address: fe80::200:5eff:fe00:5301
*/
static char routeros[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x5e, 0x00,
	0x53, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0xc1, 0x00, 0x00, 0x00, 0x00, 0x40,
	0x11, 0xb8, 0x2b, 0xc0, 0x00, 0x02, 0x01, 0xff, 0xff, 0xff, 0xff, 0x16, 0x2e,
	0x16, 0x2e, 0x00, 0xad, 0xe4, 0x54, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
	0x06, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x00, 0x05, 0x00, 0x08, 0x4d, 0x69,
	0x6b, 0x72, 0x6f, 0x54, 0x69, 0x6b, 0x00, 0x07, 0x00, 0x1a, 0x37, 0x2e, 0x32,
	0x35, 0x2e, 0x33, 0x20, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x31, 0x32, 0x2d, 0x30,
	0x37, 0x20, 0x31, 0x32, 0x3a, 0x30, 0x39, 0x3a, 0x32, 0x36, 0x00, 0x08, 0x00,
	0x08, 0x4d, 0x69, 0x6b, 0x72, 0x6f, 0x54, 0x69, 0x6b, 0x00, 0x0a, 0x00, 0x04,
	0x45, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x09, 0x41, 0x42, 0x43, 0x44, 0x2d,
	0x45, 0x46, 0x47, 0x48, 0x00, 0x0c, 0x00, 0x0c, 0x43, 0x52, 0x53, 0x31, 0x31,
	0x32, 0x2d, 0x38, 0x50, 0x2d, 0x34, 0x53, 0x00, 0x0e, 0x00, 0x01, 0x01, 0x00,
	0x10, 0x00, 0x0d, 0x62, 0x72, 0x69, 0x64, 0x67, 0x65, 0x2f, 0x65, 0x74, 0x68,
	0x65, 0x72, 0x31, 0x00, 0x12, 0x00, 0x01, 0x00, 0x00, 0x13, 0x00, 0x01, 0x79,
	0x00, 0x11, 0x00, 0x04, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x0f, 0x00, 0x10, 0xfe,
	0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00,
	0x53, 0x01 };

static struct lldpd cfg;

static int
decode(char *frame, int size, struct lldpd_chassis **nchassis,
    struct lldpd_port **nport)
{
	*nchassis = NULL;
	*nport = NULL;
	return mndp_decode(&cfg, frame, size, &hardware, nchassis, nport);
}

static void
cleanup(struct lldpd_chassis *nchassis, struct lldpd_port *nport)
{
	lldpd_chassis_cleanup(nchassis, 1);
	lldpd_port_cleanup(nport, 1);
	free(nport);
}

/* Build an Ethernet frame carrying the given MNDP message (header included)
 * from the given source address. Return the size of the frame. */
static int
build(char *frame, size_t size, const u_int8_t *message, int length, const char *source)
{
	u_int8_t *p = (u_int8_t *)frame;
	struct in_addr src;
	int ip_len = 20 + 8 + length;

	fail_unless(14 + (size_t)ip_len <= size);
	memset(frame, 0, size);
	memset(p, 0xff, 6);
	memcpy(p + 6, "\x00\x00\x5e\x00\x53\x03", 6);
	p[12] = 0x08;
	p[13] = 0x00;
	p += 14;
	p[0] = 0x45;
	p[2] = ip_len >> 8;
	p[3] = ip_len & 0xff;
	p[8] = 64;
	p[9] = IPPROTO_UDP;
	fail_unless(inet_pton(AF_INET, source, &src) == 1);
	memcpy(p + 12, &src, 4);
	memset(p + 16, 0xff, 4);
	p += 20;
	p[0] = MNDP_PORT >> 8;
	p[1] = MNDP_PORT & 0xff;
	p[2] = MNDP_PORT >> 8;
	p[3] = MNDP_PORT & 0xff;
	p[4] = (8 + length) >> 8;
	p[5] = (8 + length) & 0xff;
	p += 8;
	memcpy(p, message, length);
	return 14 + ip_len;
}

/* Same as build(), over IPv6 to ff02::1. */
static int
build6(char *frame, size_t size, const u_int8_t *message, int length,
    const char *source)
{
	u_int8_t *p = (u_int8_t *)frame;
	struct in6_addr src;
	int udp_len = 8 + length;

	fail_unless(14 + 40 + (size_t)udp_len <= size);
	memset(frame, 0, size);
	memcpy(p, "\x33\x33\x00\x00\x00\x01", 6);
	memcpy(p + 6, "\x00\x00\x5e\x00\x53\x03", 6);
	p[12] = 0x86;
	p[13] = 0xdd;
	p += 14;
	p[0] = 0x60;
	p[4] = udp_len >> 8;
	p[5] = udp_len & 0xff;
	p[6] = IPPROTO_UDP;
	p[7] = 1;
	fail_unless(inet_pton(AF_INET6, source, &src) == 1);
	memcpy(p + 8, &src, 16);
	fail_unless(inet_pton(AF_INET6, "ff02::1", p + 24) == 1);
	p += 40;
	p[0] = MNDP_PORT >> 8;
	p[1] = MNDP_PORT & 0xff;
	p[2] = MNDP_PORT >> 8;
	p[3] = MNDP_PORT & 0xff;
	p[4] = udp_len >> 8;
	p[5] = udp_len & 0xff;
	p += 8;
	memcpy(p, message, length);
	return 14 + 40 + udp_len;
}

#  define MNDP_HEADER 0x00, 0x00, 0x00, 0x01
#  define MNDP_MAC 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x03

static int
has_mgmt(struct lldpd_chassis *nchassis, int family, const char *address)
{
	struct lldpd_mgmt *mgmt;
	union lldpd_address addr;
	fail_unless(inet_pton((family == LLDPD_AF_IPV4) ? AF_INET : AF_INET6, address,
			&addr) == 1);
	TAILQ_FOREACH (mgmt, &nchassis->c_mgmt, m_entries) {
		if (mgmt->m_family == family &&
		    memcmp(&mgmt->m_addr, &addr, mgmt->m_addrsize) == 0)
			return 1;
	}
	return 0;
}

static int
count_mgmt(struct lldpd_chassis *nchassis)
{
	struct lldpd_mgmt *mgmt;
	int n = 0;
	TAILQ_FOREACH (mgmt, &nchassis->c_mgmt, m_entries)
		n++;
	return n;
}

START_TEST(test_recv_swos)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char mac[] = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02 };

	fail_unless(mndp_guess(swos, sizeof(swos)));
	fail_unless(decode(swos, sizeof(swos), &nchassis, &nport) != -1);
	ck_assert_int_eq(nchassis->c_id_subtype, LLDP_CHASSISID_SUBTYPE_LLADDR);
	ck_assert_int_eq(nchassis->c_id_len, ETHER_ADDR_LEN);
	fail_unless(memcmp(nchassis->c_id, mac, ETHER_ADDR_LEN) == 0);
	/* SwOS does not send its interface name */
	ck_assert_int_eq(nport->p_id_subtype, LLDP_PORTID_SUBTYPE_LLADDR);
	ck_assert_int_eq(nport->p_id_len, ETHER_ADDR_LEN);
	fail_unless(memcmp(nport->p_id, mac, ETHER_ADDR_LEN) == 0);
	fail_unless(nport->p_descr == NULL);
	ck_assert_str_eq(nchassis->c_name, "MikroTik");
	ck_assert_str_eq(nchassis->c_descr, "MikroTik 2.20 (CSS326-24G-2S+)");
	ck_assert_int_eq(nport->p_ttl, MNDP_DEFAULT_TTL);
	/* Nor its IP address: use the source address */
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV4, "192.0.2.2"));
	/* TLV 13 is known */
	ck_assert_int_eq(hardware.h_rx_unrecognized_cnt, 0);
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_routeros)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char mac[] = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 };

	fail_unless(mndp_guess(routeros, sizeof(routeros)));
	fail_unless(decode(routeros, sizeof(routeros), &nchassis, &nport) != -1);
	ck_assert_int_eq(nchassis->c_id_subtype, LLDP_CHASSISID_SUBTYPE_LLADDR);
	fail_unless(memcmp(nchassis->c_id, mac, ETHER_ADDR_LEN) == 0);
	ck_assert_int_eq(nport->p_id_subtype, LLDP_PORTID_SUBTYPE_IFNAME);
	ck_assert_int_eq(nport->p_id_len, strlen("bridge/ether1"));
	fail_unless(memcmp(nport->p_id, "bridge/ether1", nport->p_id_len) == 0);
	ck_assert_str_eq(nchassis->c_name, "MikroTik");
	ck_assert_str_eq(nchassis->c_descr,
	    "MikroTik 7.25.3 2026-12-07 12:09:26 (CRS112-8P-4S)");
	/* The link-local IPv6 address is not used */
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV4, "192.0.2.1"));
	/* TLV 18 and 19 are known */
	ck_assert_int_eq(hardware.h_rx_unrecognized_cnt, 0);
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_addresses)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	/* The IPv4 TLV is preferred over the source address, a global IPv6
	 * address is used, an empty interface name is ignored. */
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x11, 0x00, 0x04,
		0xc0, 0x00, 0x02, 0x04, 0x00, 0x0f, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x00, 0x10, 0x00, 0x00 };
	/* Without any address in TLV and without source address */
	const u_int8_t noaddr[] = { MNDP_HEADER, MNDP_MAC };
	/* Interface name starting with NUL */
	const u_int8_t nulname[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x10, 0x00, 0x02,
		0x00, 0x61 };
	/* IPv4 TLV 0.0.0.0: no address, not even the source address */
	const u_int8_t zeroaddr[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x11, 0x00, 0x04,
		0x00, 0x00, 0x00, 0x00 };
	/* IPv4 TLV 255.255.255.255: ignored */
	const u_int8_t bcastaddr[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x11, 0x00, 0x04,
		0xff, 0xff, 0xff, 0xff };

	n = build(frame, sizeof(frame), message, sizeof(message), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 2);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV4, "192.0.2.4"));
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV6, "2001:db8::1"));
	ck_assert_int_eq(nport->p_id_subtype, LLDP_PORTID_SUBTYPE_LLADDR);
	fail_unless(nchassis->c_name == NULL);
	fail_unless(nchassis->c_descr == NULL);
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), noaddr, sizeof(noaddr), "0.0.0.0");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 0);
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), nulname, sizeof(nulname), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(nport->p_id_subtype, LLDP_PORTID_SUBTYPE_LLADDR);
	ck_assert_int_eq(nport->p_id_len, ETHER_ADDR_LEN);
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), zeroaddr, sizeof(zeroaddr), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 0);
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), bcastaddr, sizeof(bcastaddr), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV4, "192.0.2.3"));
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_description)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	/* Only a board */
	const u_int8_t board[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x0c, 0x00, 0x03, 'R',
		'B', '1' };
	/* A version and a board, a duplicate identity and a duplicate MAC
	 * address with an incorrect size: the first TLV of each type is used */
	const u_int8_t version[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x05, 0x00, 0x01, 'a',
		0x00, 0x07, 0x00, 0x03, '1', '.', '0', 0x00, 0x0c, 0x00, 0x03, 'R', 'B',
		'1', 0x00, 0x05, 0x00, 0x01, 'b', 0x00, 0x01, 0x00, 0x01, 0x02 };

	n = build(frame, sizeof(frame), board, sizeof(board), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_str_eq(nchassis->c_descr, "RB1");
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), version, sizeof(version), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_str_eq(nchassis->c_descr, "1.0 (RB1)");
	ck_assert_str_eq(nchassis->c_name, "a");
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_ip_header)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;

	/* IP options */
	memset(frame, 0, sizeof(frame));
	memcpy(frame, swos, 34);
	memcpy(frame + 38, swos + 34, sizeof(swos) - 34);
	frame[14] = 0x46;
	frame[17] += 4;
	fail_unless(mndp_guess(frame, sizeof(swos) + 4));
	fail_unless(decode(frame, sizeof(swos) + 4, &nchassis, &nport) != -1);
	ck_assert_str_eq(nchassis->c_name, "MikroTik");
	cleanup(nchassis, nport);

	/* Ethernet padding is not decoded */
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC };
	n = build(frame, sizeof(frame), message, sizeof(message), "192.0.2.3");
	fail_unless(n < 60);
	memset(frame + n, 0xee, 60 - n);
	fail_unless(decode(frame, 60, &nchassis, &nport) != -1);
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_invalid)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	const u_int8_t request[] = { 0x00, 0x00, 0x00, 0x00 };
	const u_int8_t nomac[] = { MNDP_HEADER, 0x00, 0x05, 0x00, 0x01, 'a' };
	const u_int8_t badmac[] = { MNDP_HEADER, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00,
		0x5e, 0x00, 0x53 };
	const u_int8_t toolong[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x05, 0x00, 0x08,
		'a' };
	const u_int8_t truncated[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x05, 0x00 };

	n = build(frame, sizeof(frame), request, sizeof(request), "192.0.2.3");
	fail_unless(mndp_guess(frame, n));
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	n = build(frame, sizeof(frame), nomac, sizeof(nomac), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	n = build(frame, sizeof(frame), badmac, sizeof(badmac), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	n = build(frame, sizeof(frame), toolong, sizeof(toolong), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	n = build(frame, sizeof(frame), truncated, sizeof(truncated), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);

	/* Fragment */
	memcpy(frame, swos, sizeof(swos));
	frame[20] = 0x20;
	fail_unless(!mndp_guess(frame, sizeof(swos)));
	fail_unless(decode(frame, sizeof(swos), &nchassis, &nport) == -1);
	/* Other port */
	memcpy(frame, swos, sizeof(swos));
	frame[37] = 0x2f;
	fail_unless(!mndp_guess(frame, sizeof(swos)));
	/* Not UDP */
	memcpy(frame, swos, sizeof(swos));
	frame[23] = IPPROTO_TCP;
	fail_unless(!mndp_guess(frame, sizeof(swos)));
	/* Not IPv4 */
	memcpy(frame, swos, sizeof(swos));
	frame[12] = 0x86;
	frame[13] = 0xdd;
	fail_unless(!mndp_guess(frame, sizeof(swos)));
	/* IP length larger than the frame */
	memcpy(frame, swos, sizeof(swos));
	fail_unless(!mndp_guess(frame, sizeof(swos) - 1));
	/* UDP length larger than IP payload */
	memcpy(frame, swos, sizeof(swos));
	frame[39] += 1;
	fail_unless(!mndp_guess(frame, sizeof(swos)));
	/* Too short */
	fail_unless(!mndp_guess(swos, 41));
	fail_unless(decode(swos, 41, &nchassis, &nport) == -1);
}
END_TEST

/* MNDP message sent by the CRS112 (see `routeros') */
#  define ROUTEROS_MESSAGE (routeros + 42)
#  define ROUTEROS_MESSAGE_LEN (sizeof(routeros) - 42)

START_TEST(test_recv_ipv6)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[300];
	int n;
	char mac[] = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 };

	/* Same message as the one received over IPv4 */
	n = build6(frame, sizeof(frame), (u_int8_t *)ROUTEROS_MESSAGE,
	    ROUTEROS_MESSAGE_LEN, "fe80::200:5eff:fe00:5301");
	fail_unless(mndp_guess(frame, n));
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	fail_unless(memcmp(nchassis->c_id, mac, ETHER_ADDR_LEN) == 0);
	ck_assert_int_eq(nport->p_id_subtype, LLDP_PORTID_SUBTYPE_IFNAME);
	fail_unless(memcmp(nport->p_id, "bridge/ether1", nport->p_id_len) == 0);
	ck_assert_str_eq(nchassis->c_name, "MikroTik");
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV4, "192.0.2.1"));
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_ipv6_only)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	/* Without IPv4 address, with a link-local IPv6 address */
	const u_int8_t linklocal[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x0f, 0x00, 0x10,
		0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x5e, 0xff,
		0xfe, 0x00, 0x53, 0x03 };
	/* Without IPv4 address, with a global IPv6 address */
	const u_int8_t global[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x0f, 0x00, 0x10, 0x20,
		0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x01 };

	/* The link-local address is used as there is no other address */
	n = build6(frame, sizeof(frame), linklocal, sizeof(linklocal),
	    "fe80::200:5eff:fe00:5303");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV6, "fe80::200:5eff:fe00:5303"));
	cleanup(nchassis, nport);

	/* Global and link-local addresses: only the global one is used */
	{
		const u_int8_t both[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x0f, 0x00, 0x10,
			0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0f, 0x00, 0x10,
			0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
			0x5e, 0xff, 0xfe, 0x00, 0x53, 0x03 };
		n = build6(frame, sizeof(frame), both, sizeof(both),
		    "fe80::200:5eff:fe00:5303");
		fail_unless(decode(frame, n, &nchassis, &nport) != -1);
		ck_assert_int_eq(count_mgmt(nchassis), 1);
		fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV6, "2001:db8::3"));
		cleanup(nchassis, nport);
	}

	/* The source address is not used */
	n = build6(frame, sizeof(frame), global, sizeof(global), "2001:db8::2");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV6, "2001:db8::1"));
	cleanup(nchassis, nport);
}
END_TEST

START_TEST(test_recv_ipv6_invalid)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC };
	const u_int8_t request[] = { 0x00, 0x00, 0x00, 0x00 };

	/* Smallest valid frame */
	n = build6(frame, sizeof(frame), request, 0, "fe80::1");
	ck_assert_int_eq(n, 62);
	fail_unless(mndp_guess(frame, n));
	n = build6(frame, sizeof(frame), request, sizeof(request), "fe80::1");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);

	n = build6(frame, sizeof(frame), message, sizeof(message), "fe80::1");
	fail_unless(mndp_guess(frame, n));
	/* Truncated */
	fail_unless(!mndp_guess(frame, 61));
	fail_unless(!mndp_guess(frame, n - 1));
	/* Not IPv6 */
	frame[14] = 0x40;
	fail_unless(!mndp_guess(frame, n));
	frame[14] = 0x60;
	/* Extension header (hop-by-hop, fragment) */
	frame[20] = 0;
	fail_unless(!mndp_guess(frame, n));
	frame[20] = 44;
	fail_unless(!mndp_guess(frame, n));
	frame[20] = IPPROTO_UDP;
	/* Not to a multicast address */
	frame[38] = 0xfe;
	fail_unless(!mndp_guess(frame, n));
	frame[38] = 0xff;
	/* UDP length larger than IPv6 payload */
	frame[59] += 1;
	fail_unless(!mndp_guess(frame, n));
	frame[59] -= 1;
	/* UDP length smaller than UDP header */
	frame[58] = 0;
	frame[59] = 7;
	fail_unless(!mndp_guess(frame, n));
	/* IPv6 payload length smaller than UDP header */
	n = build6(frame, sizeof(frame), message, sizeof(message), "fe80::1");
	frame[18] = 0;
	frame[19] = 7;
	fail_unless(!mndp_guess(frame, n));
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
}
END_TEST

START_TEST(test_recv_ipv6_copy)
{
	struct lldpd_chassis *nchassis, *ochassis;
	struct lldpd_port *nport, *oport;
	char frame[200];
	int n;
	/* Without IPv4 address (as SwOS or old RouterOS) */
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC };

	TAILQ_INIT(&hardware.h_rports);

	/* Copy received over IPv4 */
	n = build(frame, sizeof(frame), message, sizeof(message), "192.0.2.3");
	fail_unless(decode(frame, n, &ochassis, &oport) != -1);
	fail_unless(has_mgmt(ochassis, LLDPD_AF_IPV4, "192.0.2.3"));
	oport->p_chassis = ochassis;
	oport->p_protocol = LLDPD_MODE_MNDP;
	oport->p_lastframe = malloc(sizeof(struct lldpd_frame) + n);
	fail_unless(oport->p_lastframe != NULL);
	oport->p_lastframe->size = n;
	memcpy(oport->p_lastframe->frame, frame, n);
	TAILQ_INSERT_TAIL(&hardware.h_rports, oport, p_entries);

	/* The address is taken from the last frame, not from the chassis, which
	 * may be shared with other interfaces */
	lldpd_chassis_mgmt_cleanup(ochassis);

	/* The copy received over IPv6 takes its IPv4 address */
	n = build6(frame, sizeof(frame), message, sizeof(message), "fe80::1");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 1);
	fail_unless(has_mgmt(nchassis, LLDPD_AF_IPV4, "192.0.2.3"));
	cleanup(nchassis, nport);

	/* Not when the last message was received over IPv6 */
	memcpy(oport->p_lastframe->frame, frame, 14);
	oport->p_lastframe->frame[12] = 0x86;
	oport->p_lastframe->frame[13] = 0xdd;
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 0);
	cleanup(nchassis, nport);

	/* Not from another neighbor */
	oport->p_lastframe->frame[12] = 0x08;
	oport->p_lastframe->frame[13] = 0x00;
	oport->p_chassis->c_id[5] = 0x04;
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(count_mgmt(nchassis), 0);
	cleanup(nchassis, nport);

	TAILQ_REMOVE(&hardware.h_rports, oport, p_entries);
	oport->p_chassis = NULL;
	cleanup(ochassis, oport);
}
END_TEST

START_TEST(test_recv_ttl)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	/* TTL and the TLVs known but not used */
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x02, 0x00, 0x00,
		0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x09, 0x00, 0x04,
		0xdc, 0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x01,
		0x01, 0x00, 0x12, 0x00, 0x01, 0x05, 0x00, 0x13, 0x00, 0x01, 0x79 };
	/* Empty TTL */
	const u_int8_t emptyttl[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x13, 0x00, 0x00 };
	/* Longer TTL: only the first byte is used */
	const u_int8_t longttl[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x13, 0x00, 0x02,
		0x0a, 0x79 };

	hardware.h_rx_unrecognized_cnt = 0;
	n = build(frame, sizeof(frame), message, sizeof(message), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(nport->p_ttl, 121);
	ck_assert_int_eq(hardware.h_rx_unrecognized_cnt, 0);
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), emptyttl, sizeof(emptyttl), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(nport->p_ttl, MNDP_DEFAULT_TTL);
	cleanup(nchassis, nport);

	n = build(frame, sizeof(frame), longttl, sizeof(longttl), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(nport->p_ttl, 10);
	cleanup(nchassis, nport);
}
END_TEST

/* Add a neighbor to the list of remote ports, as lldpd_decode() does */
static struct lldpd_port *
add_neighbor(const u_int8_t *message, size_t size, int protocol)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;

	n = build(frame, sizeof(frame), message, size, "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	nport->p_chassis = nchassis;
	nport->p_protocol = protocol;
	TAILQ_INSERT_TAIL(&hardware.h_rports, nport, p_entries);
	return nport;
}

static void
remove_neighbor(struct lldpd_port *port)
{
	struct lldpd_chassis *chassis = port->p_chassis;
	TAILQ_REMOVE(&hardware.h_rports, port, p_entries);
	port->p_chassis = NULL;
	cleanup(chassis, port);
}

START_TEST(test_recv_shutdown)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport, *port1, *port2, *other, *lldp;
	char frame[200];
	int n;
	const u_int8_t ether1[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x10, 0x00, 0x06, 'e',
		't', 'h', 'e', 'r', '1' };
	const u_int8_t vlan10[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x10, 0x00, 0x06, 'v',
		'l', 'a', 'n', '1', '0' };
	const u_int8_t another[] = { MNDP_HEADER, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00,
		0x5e, 0x00, 0x53, 0x04, 0x00, 0x10, 0x00, 0x06, 'e', 't', 'h', 'e', 'r',
		'1' };
	/* Shutdown: MAC, TTL 0 and IPv4 address */
	const u_int8_t shutdown[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x13, 0x00, 0x01,
		0x00, 0x00, 0x11, 0x00, 0x04, 0xc0, 0x00, 0x02, 0x03 };
	/* Request with TTL 0: nothing is expired */
	const u_int8_t request[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x13, 0x00, 0x01,
		0x00, 0x00, 0x06, 0x00, 0x00 };

	TAILQ_INIT(&hardware.h_rports);
	port1 = add_neighbor(ether1, sizeof(ether1), LLDPD_MODE_MNDP);
	port2 = add_neighbor(vlan10, sizeof(vlan10), LLDPD_MODE_MNDP);
	other = add_neighbor(another, sizeof(another), LLDPD_MODE_MNDP);
	/* Same chassis ID, another protocol */
	lldp = add_neighbor(ether1, sizeof(ether1), LLDPD_MODE_LLDP);

	n = build(frame, sizeof(frame), request, sizeof(request), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	ck_assert_int_eq(port1->p_ttl, MNDP_DEFAULT_TTL);
	ck_assert_int_eq(port2->p_ttl, MNDP_DEFAULT_TTL);

	/* The shutdown is not added, it expires the neighbors with the same MAC
	 * address */
	n = build(frame, sizeof(frame), shutdown, sizeof(shutdown), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	ck_assert_int_eq(port1->p_ttl, 0);
	ck_assert_int_eq(port2->p_ttl, 0);
	ck_assert_int_eq(other->p_ttl, MNDP_DEFAULT_TTL);
	ck_assert_int_eq(lldp->p_ttl, MNDP_DEFAULT_TTL);

	remove_neighbor(port1);
	remove_neighbor(port2);
	remove_neighbor(other);
	remove_neighbor(lldp);
}
END_TEST

START_TEST(test_recv_request_tlv)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	/* A request may contain a MAC address and an identity */
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x05, 0x00, 0x01, 'x',
		0x00, 0x06, 0x00, 0x00 };

	hardware.h_rx_unrecognized_cnt = 0;
	n = build(frame, sizeof(frame), message, sizeof(message), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) == -1);
	ck_assert_int_eq(hardware.h_rx_unrecognized_cnt, 0);
}
END_TEST

START_TEST(test_recv_unknown_tlv)
{
	struct lldpd_chassis *nchassis;
	struct lldpd_port *nport;
	char frame[200];
	int n;
	const u_int8_t message[] = { MNDP_HEADER, MNDP_MAC, 0x00, 0x63, 0x00, 0x01,
		0x00 };

	hardware.h_rx_unrecognized_cnt = 0;
	n = build(frame, sizeof(frame), message, sizeof(message), "192.0.2.3");
	fail_unless(decode(frame, n, &nchassis, &nport) != -1);
	ck_assert_int_eq(hardware.h_rx_unrecognized_cnt, 1);
	cleanup(nchassis, nport);
	hardware.h_rx_unrecognized_cnt = 0;
}
END_TEST

#endif

static Suite *
mndp_suite(void)
{
	Suite *s = suite_create("MNDP");

#ifdef ENABLE_MNDP
	TCase *tc_receive = tcase_create("Receive MNDP packets");
	tcase_add_test(tc_receive, test_recv_swos);
	tcase_add_test(tc_receive, test_recv_routeros);
	tcase_add_test(tc_receive, test_recv_addresses);
	tcase_add_test(tc_receive, test_recv_description);
	tcase_add_test(tc_receive, test_recv_ip_header);
	tcase_add_test(tc_receive, test_recv_invalid);
	tcase_add_test(tc_receive, test_recv_unknown_tlv);
	tcase_add_test(tc_receive, test_recv_ttl);
	tcase_add_test(tc_receive, test_recv_shutdown);
	tcase_add_test(tc_receive, test_recv_request_tlv);
	tcase_add_test(tc_receive, test_recv_ipv6);
	tcase_add_test(tc_receive, test_recv_ipv6_only);
	tcase_add_test(tc_receive, test_recv_ipv6_invalid);
	tcase_add_test(tc_receive, test_recv_ipv6_copy);
	suite_add_tcase(s, tc_receive);
#endif

	return s;
}

int
main()
{
	int number_failed;
	Suite *s = mndp_suite();
	SRunner *sr = srunner_create(s);
	srunner_run_all(sr, CK_ENV);
	number_failed = srunner_ntests_failed(sr);
	srunner_free(sr);
	return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
