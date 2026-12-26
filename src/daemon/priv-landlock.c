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

#include "lldpd.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <linux/landlock.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LANDLOCK_READ (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)

/* Get the version of Landlock supported by the running kernel. Return 0 if it
 * is missing or not enabled. */
static int
landlock_version(void)
{
	int version = syscall(SYS_landlock_create_ruleset, NULL, 0,
	    LANDLOCK_CREATE_RULESET_VERSION);
	if (version == -1) {
		log_debug("privsep", "Landlock is not available: %s", strerror(errno));
		return 0;
	}
	return version;
}

/* Get all the filesystem access rights a version of Landlock knows about. */
static __u64
landlock_fs(int version)
{
	__u64 access = (LANDLOCK_ACCESS_FS_MAKE_SYM << 1) - 1;
	if (version >= 2) access |= LANDLOCK_ACCESS_FS_REFER;
	if (version >= 3) access |= LANDLOCK_ACCESS_FS_TRUNCATE;
	if (version >= 5) access |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
	if (version >= 9) access |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
	return access;
}

static int
landlock_create(const struct landlock_ruleset_attr *attr)
{
	int ruleset = syscall(SYS_landlock_create_ruleset, attr, sizeof(*attr), 0);
	if (ruleset == -1) log_warn("privsep", "unable to create Landlock ruleset");
	return ruleset;
}

/* Allow the provided access rights below a directory. Rights not handled by
 * the ruleset are ignored. */
static void
landlock_allow(int ruleset, const struct landlock_ruleset_attr *attr, const char *path,
    __u64 access)
{
	struct landlock_path_beneath_attr rule = {
		.allowed_access = access & attr->handled_access_fs,
	};
	if (rule.allowed_access == 0) return;
	if ((rule.parent_fd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC)) == -1) {
		if (errno != ENOENT)
			log_warn("privsep", "unable to open %s for Landlock", path);
		return;
	}
	if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule,
		0) == -1)
		log_warn("privsep", "unable to add Landlock rule for %s", path);
	close(rule.parent_fd);
}

static void
landlock_enforce(int ruleset)
{
	if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == -1 ||
	    syscall(SYS_landlock_restrict_self, ruleset, 0) == -1)
		log_warn("privsep", "unable to enforce Landlock ruleset");
	else
		log_debug("privsep", "Landlock ruleset enforced");
	close(ruleset);
}

/* Restrict the monitor. It keeps CAP_DAC_OVERRIDE: without this, it is able to
 * modify any file. */
void
priv_landlock_monitor(const char *ctlname, int snmp)
{
	/* The monitor resolves the name of the host. NSS modules may need to
	 * read any file, but they can only connect to the following places. */
	const char *sockets[] = {
		"/dev", /* syslog */
		"/run/avahi-daemon",
		"/run/nscd",
		"/run/nslcd",
		"/run/samba/winbindd",
		"/run/systemd/journal",
		"/run/systemd/machine",
		"/run/systemd/resolve",
		"/var/lib/sss/pipes",
		NULL,
	};
	int version, ruleset;

	if ((version = landlock_version()) <= 0) return;
	struct landlock_ruleset_attr attr = {
		.handled_access_fs = landlock_fs(version) & ~LANDLOCK_READ,
	};
	if (version >= 6) attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
	/* The socket of the SNMP master agent can be anywhere. */
	if (snmp) attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
	if ((ruleset = landlock_create(&attr)) == -1) return;

	for (const char **path = sockets; *path; path++)
		landlock_allow(ruleset, &attr, *path, LANDLOCK_ACCESS_FS_RESOLVE_UNIX);

	/* asroot_iface_description_os(), interfaces may appear later */
	landlock_allow(ruleset, &attr, "/sys/devices", LANDLOCK_ACCESS_FS_WRITE_FILE);
	/* asroot_iface_init_quirks() */
	landlock_allow(ruleset, &attr, "/sys/kernel/debug/i40e",
	    LANDLOCK_ACCESS_FS_WRITE_FILE);
	/* asroot_ctl_cleanup() */
	if (ctlname) {
		char *path = strdup(ctlname);
		if (path == NULL) fatal("privsep", NULL);
		landlock_allow(ruleset, &attr, dirname(path),
		    LANDLOCK_ACCESS_FS_REMOVE_FILE);
		free(path);
	}

	landlock_enforce(ruleset);
}

/* Restrict the unprivileged process. It is already in a chroot. */
void
priv_landlock_child(int snmp)
{
	int version, ruleset;

	if ((version = landlock_version()) <= 0) return;
	struct landlock_ruleset_attr attr = {
		.handled_access_fs = landlock_fs(version),
	};
	/* The SNMP master agent can be reached with TCP or UDP. */
	if (!snmp) {
		if (version >= 4)
			attr.handled_access_net |= LANDLOCK_ACCESS_NET_BIND_TCP |
			    LANDLOCK_ACCESS_NET_CONNECT_TCP;
		if (version >= 10)
			attr.handled_access_net |= LANDLOCK_ACCESS_NET_BIND_UDP |
			    LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
	}
	/* The monitor has the same user ID. */
	if (version >= 6)
		attr.scoped =
		    LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
	if ((ruleset = landlock_create(&attr)) == -1) return;
	landlock_allow(ruleset, &attr, "/", LANDLOCK_READ);
	landlock_enforce(ruleset);
}
