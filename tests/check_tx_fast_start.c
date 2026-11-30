/* -*- mode: c; c-file-style: "openbsd" -*- */
/*
 * Copyright (c) 2026
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "../src/daemon/lldpd.h"

#include <check.h>
#include <stdio.h>
#if defined(__clang__)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wdocumentation"
#endif
#include <event2/event.h>
#if defined(__clang__)
#  pragma clang diagnostic pop
#endif

static struct lldpd cfg;
static struct lldpd_chassis chassis;
static struct lldpd_hardware ports[2];
static int sends;

static int
send_packet(struct lldpd *unused, struct lldpd_hardware *hardware)
{
	sends++;
	return 0;
}

static struct protocol protocols[] = {
	{ .mode = LLDPD_MODE_LLDP, .enabled = 2, .name = "LLDP", .send = send_packet },
	{ 0 }
};

static void
setup(void)
{
	int i;

	memset(&cfg, 0, sizeof(cfg));
	memset(&chassis, 0, sizeof(chassis));
	memset(ports, 0, sizeof(ports));
	sends = 0;
	TAILQ_INIT(&cfg.g_chassis);
	TAILQ_INIT(&cfg.g_hardware);
	TAILQ_INIT(&chassis.c_mgmt);
	TAILQ_INSERT_TAIL(&cfg.g_chassis, &chassis, c_entries);
	cfg.g_base = event_base_new();
	ck_assert(cfg.g_base != NULL);
	cfg.g_protocols = protocols;
	cfg.g_config.c_enable_fast_start = 1;
	cfg.g_config.c_tx_fast_init = 4;
	cfg.g_config.c_tx_fast_interval = 2;
	cfg.g_config.c_tx_interval = 30000;
	for (i = 0; i < 2; i++) {
		struct lldpd_hardware *port = &ports[i];
		port->h_cfg = &cfg;
		port->h_flags = IFF_RUNNING;
		port->h_ifindex = i + 1;
		snprintf(port->h_ifname, sizeof(port->h_ifname), "test%d", i);
		TAILQ_INIT(&port->h_rports);
		port->h_lport.p_chassis = &chassis;
#ifdef ENABLE_DOT1
		TAILQ_INIT(&port->h_lport.p_vlans);
		TAILQ_INIT(&port->h_lport.p_ppvids);
		TAILQ_INIT(&port->h_lport.p_pids);
#endif
#ifdef ENABLE_CUSTOM
		TAILQ_INIT(&port->h_lport.p_custom_list);
#endif
		TAILQ_INSERT_TAIL(&cfg.g_hardware, port, h_entries);
	}
}

static void
teardown(void)
{
	int i;
	for (i = 0; i < 2; i++) {
		if (ports[i].h_timer) event_free(ports[i].h_timer);
		free(ports[i].h_lport_previous);
		ports[i].h_lport.p_chassis = NULL;
		lldpd_port_cleanup(&ports[i].h_lport, 1);
	}
	free(cfg.g_chassis_previous);
	lldpd_chassis_cleanup(&chassis, 0);
	event_base_free(cfg.g_base);
}

static int
pending(struct lldpd_hardware *port)
{
	return port->h_timer && event_pending(port->h_timer, EV_TIMEOUT, NULL);
}

static void
clear_timer(struct lldpd_hardware *port)
{
	if (port->h_timer) event_del(port->h_timer);
	port->h_tx_fast = 0;
}

static void
assert_interval(struct lldpd_hardware *port, int seconds)
{
	struct timeval expires, now;
	long remaining;
	ck_assert(event_pending(port->h_timer, EV_TIMEOUT, &expires) != 0);
	ck_assert_int_eq(event_base_gettimeofday_cached(cfg.g_base, &now), 0);
	remaining =
	    (expires.tv_sec - now.tv_sec) * 1000000L + expires.tv_usec - now.tv_usec;
	ck_assert_msg(remaining > (seconds - 1) * 1000000L &&
		remaining <= (seconds + 1) * 1000000L,
	    "unexpected remaining interval: %ld microseconds", remaining);
}

static void
fire_timer(struct lldpd_hardware *port)
{
	event_active(port->h_timer, EV_TIMEOUT, 1);
	ck_assert_int_eq(event_base_loop(cfg.g_base, EVLOOP_ONCE | EVLOOP_NONBLOCK), 0);
}

START_TEST(test_burst_and_restart)
{
	int i;
	cfg.g_config.c_tx_fast_init = 3;
	lldpd_set_local_change(&ports[0], "test");
	ck_assert_int_eq(ports[0].h_tx_fast, 3);
	ck_assert(pending(&ports[0]));
	assert_interval(&ports[0], 0);
	ck_assert(!pending(&ports[1]));
	fire_timer(&ports[0]);
	ck_assert_int_eq(sends, 1);
	ck_assert_int_eq(ports[0].h_tx_fast, 2);
	assert_interval(&ports[0], 2);
	lldpd_set_local_change(&ports[0], "restart");
	ck_assert_int_eq(ports[0].h_tx_fast, 3);
	for (i = 2; i >= 0; i--) {
		fire_timer(&ports[0]);
		ck_assert_int_eq(ports[0].h_tx_fast, i);
		assert_interval(&ports[0], i ? 2 : 30);
	}
	ck_assert_int_eq(sends, 4);
}
END_TEST

START_TEST(test_disabled)
{
	cfg.g_config.c_enable_fast_start = 0;
	ports[0].h_tx_fast = 2;
	lldpd_set_local_change(&ports[0], "test");
	ck_assert_int_eq(ports[0].h_tx_fast, 2);
	ck_assert(pending(&ports[0]));
	clear_timer(&ports[0]);
	lldpd_set_local_change(&ports[0], "test");
	fire_timer(&ports[0]);
	ck_assert_int_eq(ports[0].h_tx_fast, 0);
	assert_interval(&ports[0], 30);
}
END_TEST

START_TEST(test_port_snapshots)
{
	lldpd_reset_timer(&cfg);
	ck_assert_int_eq(ports[0].h_tx_fast, 4);
	ck_assert_int_eq(ports[1].h_tx_fast, 4);
	clear_timer(&ports[0]);
	clear_timer(&ports[1]);
	lldpd_reset_timer(&cfg);
	ck_assert(!pending(&ports[0]));
	ck_assert(!pending(&ports[1]));
	ports[0].h_lport.p_descr = strdup("changed");
	lldpd_reset_timer(&cfg);
	ck_assert_int_eq(ports[0].h_tx_fast, 4);
	ck_assert(pending(&ports[0]));
	ck_assert(!pending(&ports[1]));
	clear_timer(&ports[0]);
	ports[1].h_ifindex_changed = 1;
	lldpd_reset_timer(&cfg);
	ck_assert(!pending(&ports[0]));
	ck_assert_int_eq(ports[1].h_tx_fast, 4);
	ck_assert(pending(&ports[1]));
	ck_assert_int_eq(ports[1].h_ifindex_changed, 0);
	clear_timer(&ports[1]);
	ports[1].h_lport.p_disable_tx = 1;
	lldpd_reset_timer(&cfg);
	clear_timer(&ports[1]);
	ports[1].h_lport.p_disable_tx = 0;
	lldpd_reset_timer(&cfg);
	ck_assert_int_eq(ports[1].h_tx_fast, 4);
	ck_assert(pending(&ports[1]));
	ck_assert(!pending(&ports[0]));
}
END_TEST

START_TEST(test_chassis_snapshots)
{
	struct in_addr address = { .s_addr = htonl(0xc0000201) };
	struct lldpd_mgmt *mgmt;
	chassis.c_name = strdup("first");
	lldpd_check_chassis_change(&cfg);
	ck_assert_int_eq(ports[0].h_tx_fast, 4);
	ck_assert_int_eq(ports[1].h_tx_fast, 4);
	clear_timer(&ports[0]);
	clear_timer(&ports[1]);
	lldpd_check_chassis_change(&cfg);
	ck_assert(!pending(&ports[0]));
	ck_assert(!pending(&ports[1]));
	free(chassis.c_name);
	chassis.c_name = strdup("other");
	lldpd_check_chassis_change(&cfg);
	ck_assert(pending(&ports[0]));
	ck_assert(pending(&ports[1]));
	clear_timer(&ports[0]);
	clear_timer(&ports[1]);
	free(chassis.c_name);
	chassis.c_name = strdup("a longer name");
	lldpd_check_chassis_change(&cfg);
	ck_assert_int_eq(ports[0].h_tx_fast, 4);
	ck_assert_int_eq(ports[1].h_tx_fast, 4);
	ck_assert(pending(&ports[0]));
	ck_assert(pending(&ports[1]));
	clear_timer(&ports[0]);
	clear_timer(&ports[1]);
	cfg.g_config.c_enable_fast_start = 0;
	chassis.c_cap_enabled = LLDP_CAP_ROUTER;
	mgmt = lldpd_alloc_mgmt(LLDPD_AF_IPV4, &address, sizeof(address), 1);
	ck_assert(mgmt != NULL);
	TAILQ_INSERT_TAIL(&chassis.c_mgmt, mgmt, m_entries);
	lldpd_check_chassis_change(&cfg);
	ck_assert_int_eq(ports[0].h_tx_fast, 0);
	ck_assert_int_eq(ports[1].h_tx_fast, 0);
	ck_assert(pending(&ports[0]));
	ck_assert(pending(&ports[1]));
}
END_TEST

int
main(void)
{
	int failures;
	Suite *suite = suite_create("TX fast start");
	TCase *tc = tcase_create("Behavior");
	SRunner *runner;
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_burst_and_restart);
	tcase_add_test(tc, test_disabled);
	tcase_add_test(tc, test_port_snapshots);
	tcase_add_test(tc, test_chassis_snapshots);
	suite_add_tcase(suite, tc);
	runner = srunner_create(suite);
	srunner_run_all(runner, CK_ENV);
	failures = srunner_ntests_failed(runner);
	srunner_free(runner);
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
