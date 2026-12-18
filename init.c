// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <linux/reboot.h>

#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include <net/if.h>

#include <netinet/in.h>
#include <netinet/ip.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void
powerdown(void)
{
	for (;;) {
		/*
		 * Powering off is a very tricky thing, make sure we never
		 * return or busy loop. Mostly out of scare of AWS bills.
		 */
		reboot(RB_POWER_OFF);
		sleep(1);
	}
}

static void
display_banner(char *argv[])
{
	struct utsname	  uts;
	char		**pp;

	if (uname(&uts) == -1)
		warn("uname");
	else {
		putchar('`');
		for (pp = argv; *pp != 0; pp++) {
			if (pp != argv)
				putchar(' ');
			printf("%s", *pp);
		}
		putchar('`');
		printf(" on %s %s\n", uts.release, uts.machine);
	}
}

/*
 * Give the children of the cgroup root a pids controller of their own, as
 * systemd does on a host. The EBPF backend reports the cgroup of the pids
 * controller, so without it every new cgroup reports as the root.
 */
static void
cgroup_pids_up(void)
{
	int	fd;

	if ((fd = open("/sys/fs/cgroup/cgroup.subtree_control",
	    O_WRONLY)) == -1) {
		warn("open cgroup.subtree_control");
		return;
	}
	if (write(fd, "+pids", 5) != 5)
		warn("enable the pids controller");
	close(fd);
}

static void
net_up(void)
{
	struct ifreq	ifr;
	int		fd;

	if ((fd = socket(AF_INET, SOCK_STREAM, 0)) == -1)
		err(1, "socket");

	bzero(&ifr, sizeof(ifr));
	strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) == -1)
		err(1, "SIOCGIFFLAGS");
	ifr.ifr_flags |= IFF_UP;
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) == -1)
		err(1, "SIOCSIFFLAGS");
	close(fd);
}

int
main(int argc, char *argv[])
{
	pid_t	pid;
	int	status;

	/*
	 * Cut the kernel some slack until it is in a good shape, I see TSC
	 * recalibration messages after init is forked.
	 */
	sleep(3);

	if (argc < 2) {
		warnx("no binary to execute");
		powerdown();
	}

	argc--;
	argv++;

	pid = fork();
	if (pid == -1) {
		warn("fork");
		powerdown();
	}

	/* child */
	if (pid == 0) {
		if (setenv("PATH", "/bin", 1) != 0)
			err(1, "setenv PATH");

		if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) == -1)
			err(1, "mount /dev");

		if (mkdir("/dev/shm", 0777) == -1)
			err(1, "mkdir /dev/shm");
		if (mkdir("/dev/pts", 0755) == -1 && errno != EEXIST)
			err(1, "mkdir /dev/pts");
		if (mkdir("/tmp", 0777) == -1)
			err(1, "mkdir /tmp");
		if (mkdir("/proc", 0666) == -1)
			err(1, "mkdir /proc");
		if (mkdir("/sys", 0666) == -1)
			err(1, "mkdir /sys");

		if (mount("tmpfs", "/dev/shm", "tmpfs", MS_NODEV, NULL) == -1)
			err(1, "mount /dev/shm");
		/*
		 * The pseudo terminals of posix_openpt(3): since Linux 4.7
		 * /dev/ptmx makes them in the devpts on /dev/pts.
		 */
		if (mount("devpts", "/dev/pts", "devpts", 0, NULL) == -1)
			err(1, "mount /dev/pts");
		if (mount("tmpfs", "/tmp", "tmpfs", 0, NULL) == -1)
			err(1, "mount /tmp");
		if (mount("proc", "/proc", "proc", 0, NULL) == -1)
			err(1, "mount /proc");
		/*
		 * udev would make this one. fexecve() has the kernel name the
		 * binary /dev/fd/N, and TOMOYO, before Linux 6.12 and the
		 * stable trees that took the fix, fails the exec with ENOENT
		 * if it can't resolve that name.
		 */
		if (symlink("/proc/self/fd", "/dev/fd") == -1)
			err(1, "symlink /dev/fd");
		if (mount("sysfs", "/sys", "sysfs", 0, NULL) == -1)
			err(1, "mount /sys");
		if (mount("tracefs", "/sys/kernel/tracing", "tracefs",
		    0, NULL) == -1) {
			warn("mount /sys/kernel/tracing");
			warnx("trying debugfs...");
			if (mount(NULL, "/sys/kernel/debug", "debugfs",
			    0, NULL) == -1) {
				warn("mount /sys/kernel/debug");
				errx(1, "couldn't mount tracefs or debugfs");
			}
		}
		/* ENODEV: no cgroup2 on kernels < 4.5, continue for RHEL7 tests */
		if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL) == -1) {
			if (errno == ENODEV)
				warn("mount /sys/fs/cgroup");
			else
				err(1, "mount /sys/fs/cgroup");
		} else
			cgroup_pids_up();

		net_up();

		display_banner(argv);

		if (setenv("QUARK_INITRAMFS", "1", 1) == -1)
			err(1, "setenv");

		return (execv(argv[0], argv));
	}

	/* parent */
	if (waitpid(pid, &status, 0) == -1) {
		warn("waitpid");
		powerdown();
	}

	if (WIFEXITED(status))
		printf("%s exited with %d\n", argv[0], WEXITSTATUS(status));
	else if (WIFSIGNALED(status))
		printf("%s exited with signal %d (%s)\n", argv[0],
		    WTERMSIG(status), strsignal(WTERMSIG(status)));
	else if (WCOREDUMP(status))
		printf("%s core dumped\n", argv[0]);
	else
		printf("%s didn't exit cleanly\n", argv[0]);

	powerdown();

	return (0);		/* NOTREACHED */
}
