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

#ifndef _MNDP_H
#define _MNDP_H

/* MikroTik Neighbor Discovery Protocol. MNDP messages are sent in UDP
 * datagrams to port 5678 of the IPv4 broadcast address and, when IPv6 is
 * enabled, of ff02::1. A message is a 4-byte header (a message counter in the
 * byte order of the sender) followed by TLVs with a 16-bit type and a 16-bit
 * length (both in network byte order). There is no end TLV. A message with
 * the header only or with a request TLV asks to advertise. A message with a
 * TTL of 0 is sent on shutdown: it contains neither the identity nor the
 * interface name. */

/* Ethernet address of ff02::1 */
#define MNDP_MULTICAST_ADDR { 0x33, 0x33, 0x00, 0x00, 0x00, 0x01 }
#define MNDP_PORT 5678
#define MNDP_HEADER_LEN 4
#define MNDP_TLV_HEADER_LEN 4
/* TTL when the message has no TTL TLV (RouterOS before 7.24, SwOS), which
 * send a message every 30 or 60 seconds. RouterOS uses 64 seconds, too short
 * to survive a lost message from SwOS. */
#define MNDP_DEFAULT_TTL 180

enum {
	MNDP_TLV_MAC_ADDRESS = 1,
	MNDP_TLV_UNPACK_SIMPLE = 2,  /* Empty */
	MNDP_TLV_UNPACK_HEADERS = 3, /* Empty */
	MNDP_TLV_UNPACK_ALL = 4,     /* Empty */
	MNDP_TLV_IDENTITY = 5,
	MNDP_TLV_REQUEST = 6, /* Empty */
	MNDP_TLV_VERSION = 7,
	MNDP_TLV_PLATFORM = 8,
	MNDP_TLV_AGGREGATED_SIZE = 9, /* 32-bit, sent with MNDP_TLV_UNPACK_* */
	MNDP_TLV_UPTIME = 10,	      /* 32-bit, little endian */
	MNDP_TLV_SOFTWARE_ID = 11,
	MNDP_TLV_BOARD = 12,
	MNDP_TLV_UNKNOWN_13 = 13,   /* Sent empty by SwOS */
	MNDP_TLV_IPV6_ENABLED = 14, /* 1 byte */
	MNDP_TLV_IPV6_ADDRESS = 15,
	MNDP_TLV_INTERFACE_NAME = 16,
	MNDP_TLV_IPV4_ADDRESS = 17,
	MNDP_TLV_RUNNING = 18, /* 1 byte, wireless controllers */
	MNDP_TLV_TTL = 19,     /* 1 byte, in seconds, RouterOS 7.24+ */
};

#endif /* _MNDP_H */
