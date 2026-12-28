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

/* MikroTik Neighbor Discovery Protocol. We only decode it: this is useful
 * for MikroTik switches running SwOS, which do not speak LLDP. */

#include "../lldpd.h"

#ifdef ENABLE_MNDP

#  include <stdio.h>
#  include <string.h>
#  include <arpa/inet.h>

#  ifndef ETHERTYPE_IPV6
#    define ETHERTYPE_IPV6 0x86dd
#  endif

#  define MNDP_ETHER_HDR_LEN 14
#  define MNDP_IPV4_HDR_MIN_LEN 20
#  define MNDP_IPV6_HDR_LEN 40
#  define MNDP_UDP_HDR_LEN 8
/* RouterOS sends one TLV for each address (for example, a global and a
 * link-local IPv6 address) */
#  define MNDP_MAX_ADDRESSES 8

static u_int16_t
mndp_get16(const u_int8_t *p)
{
	return (u_int16_t)((p[0] << 8) | p[1]);
}

/* Find the UDP datagram in an IPv4 packet. Return a pointer to the UDP header
 * and set `ip_len` to the length of the IP payload, or return NULL. */
static const u_int8_t *
mndp_locate_ipv4(const u_int8_t *ip, int s, int *ip_len, struct in_addr *source)
{
	int ip_hdr_len, len;

	if (s < MNDP_IPV4_HDR_MIN_LEN) return NULL;
	if ((ip[0] >> 4) != 4) return NULL;
	ip_hdr_len = (ip[0] & 0x0f) * 4;
	len = mndp_get16(ip + 2);
	if (ip_hdr_len < MNDP_IPV4_HDR_MIN_LEN || len < ip_hdr_len + MNDP_UDP_HDR_LEN ||
	    len > s)
		return NULL;
	if (ip[9] != IPPROTO_UDP) return NULL;
	/* No fragment: more fragments flag and fragment offset are 0 */
	if (mndp_get16(ip + 6) & 0x3fff) return NULL;

	*ip_len = len - ip_hdr_len;
	memcpy(source, ip + 12, sizeof(struct in_addr));
	return ip + ip_hdr_len;
}

/* Same for an IPv6 packet, without source address (it is not used). Extension
 * headers are not supported. */
static const u_int8_t *
mndp_locate_ipv6(const u_int8_t *ip, int s, int *ip_len)
{
	int len;

	if (s < MNDP_IPV6_HDR_LEN + MNDP_UDP_HDR_LEN) return NULL;
	if ((ip[0] >> 4) != 6) return NULL;
	len = mndp_get16(ip + 4);
	if (len < MNDP_UDP_HDR_LEN || len > s - MNDP_IPV6_HDR_LEN) return NULL;
	if (ip[6] != IPPROTO_UDP) return NULL;
	/* MNDP is sent to ff02::1 */
	if (ip[24] != 0xff) return NULL;

	*ip_len = len;
	return ip + MNDP_IPV6_HDR_LEN;
}

/* Find the MNDP message in an Ethernet frame (VLAN tag already removed). On
 * success, return 0, set `offset` and `length` to the position and the length
 * of the MNDP message in the frame, `family` to the IP version (LLDPD_AF_IPV4
 * or LLDPD_AF_IPV6) and, for IPv4, copy the source address to `source`.
 * Otherwise, return -1. */
static int
mndp_locate(const u_int8_t *frame, int s, int *offset, int *length, int *family,
    struct in_addr *source)
{
	const u_int8_t *udp;
	int ip_len, udp_len;

	if (s < MNDP_ETHER_HDR_LEN) return -1;
	switch (mndp_get16(frame + 2 * ETHER_ADDR_LEN)) {
	case ETHERTYPE_IP:
		*family = LLDPD_AF_IPV4;
		udp = mndp_locate_ipv4(frame + MNDP_ETHER_HDR_LEN,
		    s - MNDP_ETHER_HDR_LEN, &ip_len, source);
		break;
	case ETHERTYPE_IPV6:
		*family = LLDPD_AF_IPV6;
		udp = mndp_locate_ipv6(frame + MNDP_ETHER_HDR_LEN,
		    s - MNDP_ETHER_HDR_LEN, &ip_len);
		break;
	default:
		return -1;
	}
	if (udp == NULL) return -1;

	if (mndp_get16(udp + 2) != MNDP_PORT) return -1;
	udp_len = mndp_get16(udp + 4);
	if (udp_len < MNDP_UDP_HDR_LEN || udp_len > ip_len) return -1;

	*offset = (int)(udp + MNDP_UDP_HDR_LEN - frame);
	*length = udp_len - MNDP_UDP_HDR_LEN;
	return 0;
}

int
mndp_guess(char *frame, int s)
{
	int offset, length, family;
	struct in_addr source;
	return mndp_locate((u_int8_t *)frame, s, &offset, &length, &family, &source) ==
	    0;
}

/* Replace `*dst` by a NUL-terminated copy of the TLV value. Return -1 if
 * memory cannot be allocated. */
static int
mndp_copy_string(char **dst, const u_int8_t *value, int len)
{
	char *s;
	if ((s = calloc(1, len + 1)) == NULL) return -1;
	memcpy(s, value, len);
	free(*dst);
	*dst = s;
	return 0;
}

static int
mndp_add_mgmt(struct lldpd_chassis *chassis, int family, void *addr, size_t size)
{
	struct lldpd_mgmt *mgmt;
	if ((mgmt = lldpd_alloc_mgmt(family, addr, size, 0)) == NULL) return -1;
	TAILQ_INSERT_TAIL(&chassis->c_mgmt, mgmt, m_entries);
	return 0;
}

/* When IPv6 is enabled, RouterOS sends each message over IPv4 and IPv6. When
 * the message does not contain the IPv4 address, the copy received over IPv4
 * gets the source address as management address, but not the copy received
 * over IPv6. To not change the management addresses with each copy, the copy
 * received over IPv6 takes the source address of the last message of the
 * neighbor, if it was received over IPv4. The chassis is not used as it may be
 * shared with other interfaces of the neighbor. */
static int
mndp_copy_ipv4_source(struct lldpd_hardware *hardware, struct lldpd_chassis *chassis,
    struct lldpd_port *port)
{
	struct lldpd_port *oport;
	int offset, length, family;
	struct in_addr source;

	TAILQ_FOREACH (oport, &hardware->h_rports, p_entries) {
		if (oport->p_protocol != LLDPD_MODE_MNDP || oport->p_chassis == NULL ||
		    oport->p_lastframe == NULL)
			continue;
		if (oport->p_id_subtype != port->p_id_subtype ||
		    oport->p_id_len != port->p_id_len ||
		    memcmp(oport->p_id, port->p_id, port->p_id_len) != 0 ||
		    oport->p_chassis->c_id_subtype != chassis->c_id_subtype ||
		    oport->p_chassis->c_id_len != chassis->c_id_len ||
		    memcmp(oport->p_chassis->c_id, chassis->c_id, chassis->c_id_len) !=
			0)
			continue;
		if (mndp_locate((u_int8_t *)oport->p_lastframe->frame,
			oport->p_lastframe->size, &offset, &length, &family,
			&source) == -1 ||
		    family != LLDPD_AF_IPV4 || source.s_addr == htonl(INADDR_ANY) ||
		    source.s_addr == htonl(INADDR_BROADCAST))
			return 0;
		return mndp_add_mgmt(chassis, LLDPD_AF_IPV4, &source,
		    sizeof(struct in_addr));
	}
	return 0;
}

/* Expire the MNDP neighbors with the MAC address `mac'. They are removed
 * by the next cleanup, which follows the reception of the frame. RouterOS
 * interfaces may share their MAC address: all of them are expired. */
static void
mndp_expire(struct lldpd_hardware *hardware, const u_int8_t *mac)
{
	struct lldpd_port *oport;

	TAILQ_FOREACH (oport, &hardware->h_rports, p_entries) {
		if (oport->p_protocol != LLDPD_MODE_MNDP || oport->p_chassis == NULL)
			continue;
		if (oport->p_chassis->c_id_subtype != LLDP_CHASSISID_SUBTYPE_LLADDR ||
		    oport->p_chassis->c_id_len != ETHER_ADDR_LEN ||
		    memcmp(oport->p_chassis->c_id, mac, ETHER_ADDR_LEN) != 0)
			continue;
		oport->p_ttl = 0;
	}
}

int
mndp_decode(struct lldpd *cfg, char *frame, int s, struct lldpd_hardware *hardware,
    struct lldpd_chassis **newchassis, struct lldpd_port **newport)
{
	struct lldpd_chassis *chassis;
	struct lldpd_port *port;
	const u_int8_t *pos;
	int offset, length, family, tlv_type, tlv_len;
	u_int8_t mac[ETHER_ADDR_LEN];
	int got_mac = 0, request = 0, ttl = MNDP_DEFAULT_TTL, n_ipv4 = 0, n_ipv6 = 0, i;
	int no_ipv4 = 0;
	u_int32_t seen = 0;
	struct in_addr source, ipv4[MNDP_MAX_ADDRESSES];
	struct in6_addr ipv6[MNDP_MAX_ADDRESSES];
	char *ifname = NULL, *platform = NULL, *version = NULL, *board = NULL;
	char *base = NULL, **dst;

	log_debug("mndp", "decode MNDP frame on port %s", hardware->h_ifname);

	if ((chassis = calloc(1, sizeof(struct lldpd_chassis))) == NULL) {
		log_warn("mndp", "failed to allocate remote chassis");
		return -1;
	}
	TAILQ_INIT(&chassis->c_mgmt);
	if ((port = calloc(1, sizeof(struct lldpd_port))) == NULL) {
		log_warn("mndp", "failed to allocate remote port");
		free(chassis);
		return -1;
	}
#  ifdef ENABLE_DOT1
	TAILQ_INIT(&port->p_vlans);
	TAILQ_INIT(&port->p_ppvids);
	TAILQ_INIT(&port->p_pids);
#  endif
#  ifdef ENABLE_CUSTOM
	TAILQ_INIT(&port->p_custom_list);
#  endif

	if (mndp_locate((u_int8_t *)frame, s, &offset, &length, &family, &source) ==
	    -1) {
		log_warnx("mndp", "not an MNDP frame received on %s",
		    hardware->h_ifname);
		goto malformed;
	}
	if (length <= MNDP_HEADER_LEN) {
		/* An empty message is a request to advertise */
		log_debug("mndp", "MNDP request received on %s, ignore it",
		    hardware->h_ifname);
		goto malformed;
	}
	pos = (u_int8_t *)frame + offset + MNDP_HEADER_LEN;
	length -= MNDP_HEADER_LEN;

	while (length > 0) {
		if (length < MNDP_TLV_HEADER_LEN) {
			log_warnx("mndp",
			    "MNDP TLV header is too large for frame received on %s",
			    hardware->h_ifname);
			goto malformed;
		}
		tlv_type = mndp_get16(pos);
		tlv_len = mndp_get16(pos + 2);
		pos += MNDP_TLV_HEADER_LEN;
		length -= MNDP_TLV_HEADER_LEN;
		if (tlv_len > length) {
			log_warnx("mndp",
			    "incorrect size in MNDP TLV header for frame received on %s",
			    hardware->h_ifname);
			goto malformed;
		}

		/* Like RouterOS, keep the first TLV of each type, except for the
		 * addresses, of which there may be several */
		if (tlv_type < 32 && tlv_type != MNDP_TLV_IPV4_ADDRESS &&
		    tlv_type != MNDP_TLV_IPV6_ADDRESS) {
			if (seen & (1U << tlv_type))
				tlv_type = -1;
			else
				seen |= 1U << tlv_type;
		}

		switch (tlv_type) {
		case -1:
			/* Duplicate */
			break;
		case MNDP_TLV_MAC_ADDRESS:
			if (tlv_len != ETHER_ADDR_LEN) {
				log_warnx("mndp",
				    "incorrect size for MAC address TLV received on %s",
				    hardware->h_ifname);
				goto malformed;
			}
			memcpy(mac, pos, ETHER_ADDR_LEN);
			got_mac = 1;
			break;
		case MNDP_TLV_IDENTITY:
		case MNDP_TLV_PLATFORM:
		case MNDP_TLV_VERSION:
		case MNDP_TLV_BOARD:
		case MNDP_TLV_INTERFACE_NAME:
			/* Empty strings are ignored */
			if (tlv_len == 0 || pos[0] == '\0') break;
			dst = (tlv_type == MNDP_TLV_IDENTITY) ? &chassis->c_name :
			    (tlv_type == MNDP_TLV_PLATFORM)   ? &platform :
			    (tlv_type == MNDP_TLV_VERSION)    ? &version :
			    (tlv_type == MNDP_TLV_BOARD)      ? &board :
								&ifname;
			if (mndp_copy_string(dst, pos, tlv_len) == -1) {
				log_warn("mndp",
				    "unable to allocate memory for string");
				goto malformed;
			}
			break;
		case MNDP_TLV_IPV4_ADDRESS:
			if (tlv_len != sizeof(struct in_addr)) {
				log_debug("mndp",
				    "incorrect size for IPv4 address TLV received on %s",
				    hardware->h_ifname);
				break;
			}
			if (n_ipv4 == MNDP_MAX_ADDRESSES) {
				log_debug("mndp",
				    "too many IPv4 addresses received on %s",
				    hardware->h_ifname);
				break;
			}
			memcpy(&ipv4[n_ipv4], pos, sizeof(struct in_addr));
			/* 0.0.0.0 means no address, 255.255.255.255 is ignored */
			if (ipv4[n_ipv4].s_addr == htonl(INADDR_ANY))
				no_ipv4 = 1;
			else if (ipv4[n_ipv4].s_addr != htonl(INADDR_BROADCAST))
				n_ipv4++;
			break;
		case MNDP_TLV_IPV6_ADDRESS:
			if (tlv_len != sizeof(struct in6_addr)) {
				log_debug("mndp",
				    "incorrect size for IPv6 address TLV received on %s",
				    hardware->h_ifname);
				break;
			}
			if (n_ipv6 == MNDP_MAX_ADDRESSES) {
				log_debug("mndp",
				    "too many IPv6 addresses received on %s",
				    hardware->h_ifname);
				break;
			}
			memcpy(&ipv6[n_ipv6], pos, sizeof(struct in6_addr));
			if (!IN6_IS_ADDR_UNSPECIFIED(&ipv6[n_ipv6])) n_ipv6++;
			break;
		case MNDP_TLV_REQUEST:
			request = 1;
			break;
		case MNDP_TLV_TTL:
			/* Only the first byte is used */
			if (tlv_len == 0) {
				log_debug("mndp", "empty TTL TLV received on %s",
				    hardware->h_ifname);
				break;
			}
			ttl = pos[0];
			break;
		case MNDP_TLV_UNPACK_SIMPLE:
		case MNDP_TLV_UNPACK_HEADERS:
		case MNDP_TLV_UNPACK_ALL:
		case MNDP_TLV_AGGREGATED_SIZE:
		case MNDP_TLV_UPTIME:
		case MNDP_TLV_SOFTWARE_ID:
		case MNDP_TLV_UNKNOWN_13:
		case MNDP_TLV_IPV6_ENABLED:
		case MNDP_TLV_RUNNING:
			/* Known, but not used */
			break;
		default:
			log_debug("mndp", "unknown MNDP TLV type (%d) received on %s",
			    tlv_type, hardware->h_ifname);
			hardware->h_rx_unrecognized_cnt++;
		}
		pos += tlv_len;
		length -= tlv_len;
	}

	if (!got_mac) {
		log_warnx("mndp", "no MAC address in MNDP frame received on %s",
		    hardware->h_ifname);
		goto malformed;
	}
	if (request) {
		log_debug("mndp", "MNDP request received on %s, ignore it",
		    hardware->h_ifname);
		goto malformed;
	}
	if (ttl == 0) {
		/* The shutdown message does not contain the interface name. As
		 * the port ID would not match, expire all the neighbors with
		 * this MAC address instead of adding a new one. */
		log_debug("mndp", "MNDP shutdown received on %s", hardware->h_ifname);
		mndp_expire(hardware, mac);
		goto malformed;
	}

	/* Chassis ID: MAC address */
	if ((chassis->c_id = malloc(ETHER_ADDR_LEN)) == NULL) {
		log_warn("mndp", "unable to allocate memory for chassis ID");
		goto malformed;
	}
	memcpy(chassis->c_id, mac, ETHER_ADDR_LEN);
	chassis->c_id_len = ETHER_ADDR_LEN;
	chassis->c_id_subtype = LLDP_CHASSISID_SUBTYPE_LLADDR;

	/* Port ID: interface name or, if absent (SwOS), MAC address */
	if (ifname != NULL) {
		port->p_id = ifname;
		port->p_id_len = strlen(ifname);
		port->p_id_subtype = LLDP_PORTID_SUBTYPE_IFNAME;
		ifname = NULL;
	} else {
		if ((port->p_id = malloc(ETHER_ADDR_LEN)) == NULL) {
			log_warn("mndp", "unable to allocate memory for port ID");
			goto malformed;
		}
		memcpy(port->p_id, mac, ETHER_ADDR_LEN);
		port->p_id_len = ETHER_ADDR_LEN;
		port->p_id_subtype = LLDP_PORTID_SUBTYPE_LLADDR;
	}

	/* Chassis description: "platform version (board)" */
	if (platform != NULL && version != NULL) {
		if (asprintf(&base, "%s %s", platform, version) == -1) {
			base = NULL;
			goto nomem;
		}
	} else if (platform != NULL || version != NULL) {
		if ((base = strdup(platform ? platform : version)) == NULL) goto nomem;
	}
	if (base != NULL && board != NULL) {
		if (asprintf(&chassis->c_descr, "%s (%s)", base, board) == -1) {
			chassis->c_descr = NULL;
			goto nomem;
		}
	} else if (base != NULL) {
		chassis->c_descr = base;
		base = NULL;
	} else if (board != NULL) {
		chassis->c_descr = board;
		board = NULL;
	}

	/* Management addresses. SwOS does not send its IPv4 address in a TLV,
	 * use the source address of the datagram instead. */
	if (n_ipv4 == 0 && !no_ipv4 && family == LLDPD_AF_IPV4 &&
	    source.s_addr != htonl(INADDR_ANY) &&
	    source.s_addr != htonl(INADDR_BROADCAST))
		ipv4[n_ipv4++] = source;
	for (i = 0; i < n_ipv4; i++) {
		if (mndp_add_mgmt(chassis, LLDPD_AF_IPV4, &ipv4[i],
			sizeof(struct in_addr)) == -1)
			goto nomem;
	}
	if (n_ipv4 == 0 && !no_ipv4 && family == LLDPD_AF_IPV6 &&
	    mndp_copy_ipv4_source(hardware, chassis, port) == -1)
		goto nomem;
	/* RouterOS also sends its link-local IPv6 address. It is only used when
	 * there is no other management address, for example on an IPv6-only
	 * network without global address. */
	for (i = 0; i < n_ipv6; i++) {
		if (IN6_IS_ADDR_LINKLOCAL(&ipv6[i])) continue;
		if (mndp_add_mgmt(chassis, LLDPD_AF_IPV6, &ipv6[i],
			sizeof(struct in6_addr)) == -1)
			goto nomem;
	}
	if (TAILQ_EMPTY(&chassis->c_mgmt)) {
		for (i = 0; i < n_ipv6; i++) {
			if (mndp_add_mgmt(chassis, LLDPD_AF_IPV6, &ipv6[i],
				sizeof(struct in6_addr)) == -1)
				goto nomem;
		}
	}

	port->p_ttl = ttl;

	free(platform);
	free(version);
	free(board);
	free(base);
	*newchassis = chassis;
	*newport = port;
	return 1;

nomem:
	log_warn("mndp", "unable to allocate memory for MNDP frame received on %s",
	    hardware->h_ifname);
malformed:
	free(ifname);
	free(platform);
	free(version);
	free(board);
	free(base);
	lldpd_chassis_cleanup(chassis, 1);
	lldpd_port_cleanup(port, 1);
	free(port);
	return -1;
}

#endif /* ENABLE_MNDP */
