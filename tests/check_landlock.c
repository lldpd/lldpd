/* -*- mode: c; c-file-style: "openbsd" -*- */
/*
 * Copyright (c) 2026 Ievgen Bondarenko <hi@ibondarenko.com>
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

#include "../src/daemon/lldpd.h"

#include <check.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#define CTL_DIR "run"
#define CTL_SOCKET CTL_DIR "/lldpd.socket"
#define CTL_LOCK CTL_SOCKET ".lock"

static char dir[] = "/tmp/lldpd-landlock-XXXXXX";
static int version;
static int pathname, abstract;
static struct sockaddr_un pathname_addr = { .sun_family = AF_UNIX,
	.sun_path = "listener" };
static struct sockaddr_un abstract_addr = { .sun_family = AF_UNIX };

static int
listener(struct sockaddr_un *addr)
{
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	ck_assert_int_ne(s, -1);
	ck_assert_int_eq(bind(s, (struct sockaddr *)addr, sizeof(*addr)), 0);
	ck_assert_int_eq(listen(s, 10), 0);
	return s;
}

/* Run outside of the test process, which is not able to clean up. */
static void
setup(void)
{
	int fd;

	version = syscall(SYS_landlock_create_ruleset, NULL, 0,
	    LANDLOCK_CREATE_RULESET_VERSION);
	ck_assert_ptr_ne(mkdtemp(dir), NULL);
	ck_assert_int_eq(chdir(dir), 0);
	ck_assert_int_eq(mkdir(CTL_DIR, 0755), 0);
	ck_assert_int_ne(fd = open(CTL_SOCKET, O_WRONLY | O_CREAT, 0644), -1);
	close(fd);
	ck_assert_int_ne(fd = open(CTL_LOCK, O_WRONLY | O_CREAT, 0644), -1);
	close(fd);
	ck_assert_int_ne(fd = open("file", O_WRONLY | O_CREAT, 0644), -1);
	close(fd);

	pathname = listener(&pathname_addr);
	snprintf(abstract_addr.sun_path + 1, sizeof(abstract_addr.sun_path) - 1, "%s",
	    dir);
	abstract = listener(&abstract_addr);
}

static void
teardown(void)
{
	close(pathname);
	close(abstract);
	unlink("listener");
	unlink("file");
	unlink(CTL_SOCKET);
	unlink(CTL_LOCK);
	rmdir(CTL_DIR);
	rmdir(dir);
}

/* The following functions return 0 or the error. */

static int
try_open(const char *path, int flags)
{
	int fd = open(path, flags, 0644);
	if (fd == -1) return errno;
	close(fd);
	return 0;
}

static int
try_unlink(const char *path)
{
	return unlink(path) == -1 ? errno : 0;
}

static int
try_connect(const void *addr, socklen_t len)
{
	int rc = 0;
	int s = socket(((const struct sockaddr *)addr)->sa_family, SOCK_STREAM, 0);
	ck_assert_int_ne(s, -1);
	if (connect(s, addr, len) == -1) rc = errno;
	close(s);
	return rc;
}

static int
try_unix(const struct sockaddr_un *addr)
{
	return try_connect(addr, sizeof(*addr));
}

static int
try_tcp(void)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(1),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	return try_connect(&addr, sizeof(addr));
}

static int
try_exec(void)
{
	execl("/bin/sh", "sh", "-c", "exit 0", NULL);
	return errno;
}

START_TEST(test_monitor)
{
	int snmp = _i;
	if (version < 1) return;
	priv_landlock_monitor(CTL_SOCKET, snmp);

	ck_assert_int_eq(try_open("file", O_RDONLY), 0);
	ck_assert_int_eq(try_open("file", O_WRONLY), EACCES);
	ck_assert_int_eq(try_open("new", O_WRONLY | O_CREAT), EACCES);
	ck_assert_int_eq(try_open(CTL_DIR "/new", O_WRONLY | O_CREAT), EACCES);
	ck_assert_int_eq(try_unlink("file"), EACCES);
	ck_assert_int_eq(try_unlink(snmp ? CTL_LOCK : CTL_SOCKET), 0);
	ck_assert_int_eq(try_exec(), EACCES);
	ck_assert_int_eq(kill(getppid(), 0), 0);
	if (version >= 6) ck_assert_int_eq(try_unix(&abstract_addr), EPERM);
	if (version >= 9) ck_assert_int_eq(try_unix(&pathname_addr), snmp ? 0 : EACCES);
}
END_TEST

START_TEST(test_child)
{
	int snmp = _i;
	if (version < 1) return;
	priv_landlock_child(snmp);

	ck_assert_int_eq(try_open("file", O_RDONLY), 0);
	ck_assert_int_eq(try_open("file", O_WRONLY), EACCES);
	ck_assert_int_eq(try_open("new", O_WRONLY | O_CREAT), EACCES);
	ck_assert_int_eq(try_unlink("file"), EACCES);
	ck_assert_int_eq(try_exec(), EACCES);
	/* Nobody is listening. */
	if (version >= 4) ck_assert_int_eq(try_tcp() == EACCES, !snmp);
	if (version >= 6) {
		ck_assert_int_eq(kill(getppid(), 0), -1);
		ck_assert_int_eq(errno, EPERM);
		ck_assert_int_eq(try_unix(&abstract_addr), EPERM);
	}
	if (version >= 9) ck_assert_int_eq(try_unix(&pathname_addr), EACCES);
}
END_TEST

int
main(void)
{
	int failures;
	Suite *suite = suite_create("Landlock");
	TCase *tc = tcase_create("Privilege separation");
	SRunner *runner;
	tcase_add_unchecked_fixture(tc, setup, teardown);
	tcase_add_loop_test(tc, test_monitor, 0, 2);
	tcase_add_loop_test(tc, test_child, 0, 2);
	suite_add_tcase(suite, tc);
	runner = srunner_create(suite);
	/* Each test needs its own process. */
	srunner_set_fork_status(runner, CK_FORK);
	srunner_run_all(runner, CK_ENV);
	failures = srunner_ntests_failed(runner);
	srunner_free(runner);
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
