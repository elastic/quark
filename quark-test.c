// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <asm/termbits.h>
#include <linux/perf_event.h>
#include <linux/loop.h>
#include <linux/magic.h>

#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <linux/fs.h>

#include <bpf/bpf.h>
#include <cjson/cJSON.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>

#include <arpa/inet.h>

#include <assert.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "quark.h"
#include "quark-test.h"

/* For bypass tests */
#include "elastic-ebpf/GPL/Events/EbpfEventProto.h"

#define MAN_QUARK_TEST
#include "manpages.h"

#define PATTERN		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
#define MAXTESTS	512

#define STATUS_LINELEN_MIN	32

#ifndef O_TMPFILE
#define O_TMPFILE	(020000000 | O_DIRECTORY)	/* Linux 3.11, glibc 2.19 */
#endif

struct udphdr {
	u16 source;
	u16 dest;
	u16 len;
	u16 check;
};

struct progress {
	int green;
	int red;
	int total;
	int state[MAXTESTS];
};

struct test {
	char	 *name;
	int	(*func)(const struct test *, struct quark_queue_attr *);
	int	  backend;
	int	  excluded;
};

#define msleep(_x)	usleep((uint64_t)_x * 1000ULL)

enum {
	SANE,
	RED,
	GREEN,
	YELLOW
};

static int	noforkflag;	/* don't fork on each test */
static int	bflag;		/* run bpf tests */
static int	kflag;		/* run kprobe tests */
static int	nflag;		/* run nova tests */
static int	Rflag;		/* QQ_MNTNS_PATHS on EBPF tests */
static int	tflag;		/* listen to the tracepipe */
static int	fancy_tty;
static int	status_linelen = STATUS_LINELEN_MIN;
static int	in_valgrind;

static const char *
test_fs_image(void)
{
	const char *image = getenv("QUARK_TEST_FS_IMAGE");

	if (image != NULL)
		return (image);
	return (getenv("QUARK_INITRAMFS") != NULL ?
	    "/quark-test.ext4" : "quark-test.ext4");
}

/* A private ext4 mount for tests which must exercise inode-number reuse. */
struct test_fs {
	char	dir[64];
	int	loop_fd;
};

static void test_fs_tmpfs(struct test_fs *);
static int test_fs_create(const char *);

static int
test_fs_open(struct test_fs *fs)
{
	struct loop_info64	 info = { .lo_flags = LO_FLAGS_AUTOCLEAR };
	const char		*image = test_fs_image(), *step;
	char			 device[64], attach[96], buf[8192];
	char			 tmp[] = "/tmp/quark-test-image.XXXXXX";
	ssize_t			 n;
	int			 fd = -1, srcfd = -1, ctl = -1;
	int			 bound = 0, number, saved;

	bzero(fs, sizeof(*fs));
	fs->loop_fd = -1;
	step = image;
	if ((srcfd = open(image, O_RDONLY | O_CLOEXEC)) == -1)
		goto fail;
	step = "temporary image";
	if ((fd = mkstemp(tmp)) == -1)
		goto fail;
	if (unlink(tmp) == -1)
		goto fail;
	tmp[0] = '\0';
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1)
		goto fail;
	step = "copy test filesystem image";
	while ((n = qread(srcfd, buf, sizeof(buf))) > 0) {
		if (qwrite(fd, buf, (size_t)n) == -1)
			goto fail;
	}
	if (n == -1)
		goto fail;
	close(srcfd);
	srcfd = -1;
	/*
	 * A failed test must not leave a mount in its parent's namespace.
	 * With -1, a successful unshare also changes the runner's namespace.
	 * Later tests keep that namespace, even if the rest of setup fails.
	 */
	step = "private mount namespace";
	if (unshare(CLONE_NEWNS) == -1 ||
	    mount(NULL, "/", "", MS_REC | MS_PRIVATE, NULL) == -1)
		goto fail;
	step = "/dev/loop-control";
	if ((ctl = open("/dev/loop-control", O_RDWR | O_CLOEXEC)) == -1)
		goto fail;
	if ((number = ioctl(ctl, LOOP_CTL_GET_FREE)) == -1)
		goto fail;
	snprintf(device, sizeof(device), "/dev/loop%d", number);
	step = device;
	if ((fs->loop_fd = open(device, O_RDWR | O_CLOEXEC)) == -1)
		goto fail;
	/* GET_FREE does not reserve the device; attachment can fail with EBUSY. */
	snprintf(attach, sizeof(attach), "attach selected loop device %s", device);
	step = attach;
	if (ioctl(fs->loop_fd, LOOP_SET_FD, fd) == -1)
		goto fail;
	bound = 1;
	step = device;
	if (ioctl(fs->loop_fd, LOOP_SET_STATUS64, &info) == -1)
		goto fail;
	strlcpy(fs->dir, "/tmp/quark-test-fs.XXXXXX", sizeof(fs->dir));
	step = fs->dir;
	if (mkdtemp(fs->dir) == NULL)
		goto fail;
	step = "ext4 mount";
	if (mount(device, fs->dir, "ext4", MS_NODEV | MS_NOSUID, NULL) == -1)
		goto fail;
	close(ctl);
	close(fd);
	return (0);

fail:
	saved = errno;
	if (fs->loop_fd != -1) {
		if (bound)
			(void)ioctl(fs->loop_fd, LOOP_CLR_FD, 0);
		close(fs->loop_fd);
	}
	if (ctl != -1)
		close(ctl);
	if (fd != -1) {
		close(fd);
		if (tmp[0] != '\0')
			(void)unlink(tmp);
	}
	if (srcfd != -1)
		close(srcfd);
	if (fs->dir[0] != '\0')
		(void)rmdir(fs->dir);
	errno = saved;
	if (getenv("QUARK_TEST_FS_REQUIRED") != NULL)
		err(1, "required ext4 test filesystem %s: %s", image, step);
	warn("SKIP: optional ext4 test filesystem %s: %s", image, step);
	return (-1);
}

static void
test_fs_close(struct test_fs *fs)
{
	if (umount(fs->dir) == -1)
		err(1, "umount test filesystem");
	if ((fs->loop_fd != -1 &&
	    (ioctl(fs->loop_fd, LOOP_CLR_FD, 0) == -1 ||
	    close(fs->loop_fd) == -1)) || rmdir(fs->dir) == -1)
		err(1, "close test filesystem");
}

static int
t_test_fs(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs	fs;
	struct statfs	sfs;
	struct stat	st;
	const char	*image = test_fs_image();
	char		*before, *after;
	char		path[128];
	size_t		before_size, after_size;
	int		fd, generation;

	before = load_file_path_nostat(image, &before_size);
	if (test_fs_open(&fs) == -1) {
		free(before);
		return (0);
	}
	assert(before != NULL);
	if (statfs(fs.dir, &sfs) == -1)
		err(1, "statfs");
	assert(sfs.f_type == EXT4_SUPER_MAGIC);
	snprintf(path, sizeof(path), "%s/smoke", fs.dir);
	if ((fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600)) == -1 ||
	    ftruncate(fd, 4096) == -1 || fstat(fd, &st) == -1 ||
	    ioctl(fd, FS_IOC_GETVERSION, &generation) == -1)
		err(1, "test filesystem smoke");
	assert(st.st_size == 4096 && st.st_ino != 0);
	if (close(fd) == -1 || unlink(path) == -1)
		err(1, "remove smoke file");
	/* Leave data in this copy to check that the next copy starts clean. */
	snprintf(path, sizeof(path), "%s/left-in-copy", fs.dir);
	if ((fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600)) == -1 ||
	    qwrite(fd, PATTERN, sizeof(PATTERN) - 1) == -1 || close(fd) == -1)
		err(1, "write isolation marker");
	test_fs_close(&fs);
	assert(access(fs.dir, F_OK) == -1 && errno == ENOENT);

	if (test_fs_open(&fs) == -1)
		errx(1, "reopen test filesystem");
	snprintf(path, sizeof(path), "%s/left-in-copy", fs.dir);
	assert(access(path, F_OK) == -1 && errno == ENOENT);
	test_fs_close(&fs);
	assert(access(fs.dir, F_OK) == -1 && errno == ENOENT);
	after = load_file_path_nostat(image, &after_size);
	assert(after != NULL && before_size == after_size);
	assert(memcmp(before, after, before_size) == 0);
	free(before);
	free(after);
	return (0);
}

static int
probe_fancy_tty(void)
{
	char	*term = getenv("TERM");

	if (term == NULL || !strcmp(term, "dumb"))
		return (0);

	return (isatty(STDOUT_FILENO) == 1);
}

static int
color(int color)
{
	static int	 old;
	int		 ret;

	if (!fancy_tty)
		return (SANE);

	ret = old;

	switch (color) {
	case SANE:
		printf("\033[0m");
		break;
	case RED:
		printf("\033[31m");
		break;
	case GREEN:
		printf("\033[32m");
		break;
	case YELLOW:
		printf("\033[33m");
		break;
	default:
		errx(1, "bad color %d", color);
	}

	old = color;

	return (ret);
}

static int
backend_of_attr(struct quark_queue_attr *qa)
{
	int	be;

	if (qa == NULL)
		return (-1);
	else if (((qa->flags & (QQ_EBPF | QQ_KPROBE)) == (QQ_EBPF | QQ_KPROBE)))
		errx(1, "backend must be explicit");
	else if (qa->flags & QQ_EBPF)
		be = QQ_EBPF;
	else if (qa->flags & QQ_KPROBE)
		be = QQ_KPROBE;
	else if (qa->flags & QQ_NOVA)
		be = QQ_NOVA;
	else
		errx(1, "bad flags");

	return (be);
}

static const char *
backend_name(int be)
{
	switch (be) {
	case QQ_EBPF:
		return ("ebpf");
	case QQ_KPROBE:
		return ("kprobe");
	case QQ_NOVA:
		return ("nova");
	default:
		return ("unknown");
	}
}

static void
spin(void)
{
	static int ch;

	if (!fancy_tty || in_valgrind)
		return;

	/* -\|/ */
	switch (ch) {
	case 0:			/* FALLTHROUGH */
	case '-':
		ch = '\\';
		break;
	case '\\':
		ch = '|';
		break;
	case '|':
		ch = '/';
		break;
	case '/':
		ch = '-';
		break;
	default:
		ch = '?';
	}

	printf("%c\b", ch);
	fflush(stdout);
}

#define erase_from_cursor()	printf("\033[0K")
#define cursor_up(_n)		printf("\033[%dA", _n)

static void
progress_add(struct progress *progress, int state)
{
	int	idx;

	idx = progress->green + progress->red;
	if (idx == MAXTESTS)
		err(1, "max tests reached! bump MAXTESTS!");
	if (state == GREEN)
		progress->green++;
	else if (state == RED)
		progress->red++;
	else
		err(1, "bad progress state");
	progress->state[idx] = state;
}

static void
progress_print(struct progress *progress)
{
	int	i, x, finished;

	if (!fancy_tty || progress->total == 1)
		return;

	finished = progress->green + progress->red;

	erase_from_cursor();
	putchar('\n');
	if (finished != progress->total) {
		erase_from_cursor();
		putchar('\n');
	}
	putchar('[');
	for (i = 0; i < finished; i++) {
		x = color(progress->state[i]);
		putchar('#');
		color(x);
	}
	for (i = 0; i < (progress->total - finished); i++)
		putchar(' ');
	putchar(']');
	putchar(' ');
	x = color(GREEN);
	printf("%d", progress->green);
	color(x);
	putchar('/');
	x = color(RED);
	printf("%d", progress->red);
	color(x);
	putchar('/');
	printf("%d", progress->total);

	if (finished == progress->total)
		putchar('\n');
	else {
		/* go up two lines*/
		cursor_up(2);
		putchar('\r');
	}

	fflush(stdout);
}

static void
hide_cursor(void)
{
	if (!fancy_tty || noforkflag)
		return;
	printf("\e[?25l");
	fflush(stdout);
}

static void
show_cursor(void)
{
	if (!fancy_tty)
		return;
	printf("\e[?25h");
	fflush(stdout);
}

static u64
ns_clock(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_BOOTTIME, &ts) == -1)
		err(1, "clock_gettime");

	return (TS_TO_NS(ts));
}

static u32
sproc_self_namespace(const char *path)
{
	const char	*errstr;
	char		 buf[512], *start, *end;
	ssize_t		 n;
	u32		 v;
	int		 dfd;

	if ((dfd = open("/proc/self", O_PATH)) == -1)
		err(1, "open /proc/self");
	n = qreadlinkat(dfd, path, buf, sizeof(buf));
	close(dfd);
	if (n == -1)
		err(1, "qreadlinkat %s", path);
	else if (n >= (ssize_t)sizeof(buf))
		errx(1, "qreadlinkat %s truncation", path);
	if ((start = strchr(buf, '[')) == NULL)
		errx(1, "no [");
	if ((end = strchr(buf, ']')) == NULL)
		errx(1, "no ]");
	start++;
	*end = 0;

	v = strtonum(start, 0, UINT32_MAX, &errstr);
	if (errstr != NULL)
		errx(1, "strtonum %s: %s", start, errstr);

	return (v);
}

static int
openfmt(int flags, const char *fmt, ...)
{
	va_list	ap;
	int	fd;
	char	path[PATH_MAX];
	int	r;

	va_start(ap, fmt);
	r = vsnprintf(path, sizeof(path), fmt, ap);
	if (r < 0 || r >= (int)sizeof(path)) {
		va_end(ap);
		return(-1);
	}
	fd = open(path, flags);
	va_end(ap);

	return (fd);
}

static void
sproc_cgroup_of_pid(u32 pid, char *buf, size_t len)
{
	int	 fd;
	char	*load_buf;
	size_t	 load_len;

	if ((fd = openfmt(O_RDONLY, "/proc/%d/cgroup", pid)) == -1)
		err(1, "can't open /proc/%d/cgroup", pid);
	if ((load_buf = load_file_nostat(fd, &load_len)) == NULL)
		err(1, "can't load /proc/%d/cgroup", pid);
	close(fd);
	if (load_buf[load_len - 1] != '\n')
		errx(1, "/proc/%d/cgroup expected newline", pid);
	load_buf[load_len - 1] = 0; /* chomp \n */
	if (load_len < 4)
		errx(1, "/proc/%d/cgroup is too short", pid);
	if (strncmp(load_buf, "0::", 3))
		errx(1, "no 0:: in /proc/%d/cgroup, likely not cgroup v2", pid);
	if (strlcpy(buf, load_buf + 3, len) >= len)
		errx(1, "cgroup truncated");
	free(load_buf);
}

static int
num_open_fd(void)
{
	DIR		*dirp;
	struct dirent	*d;
	int		 n;

	if ((dirp = opendir("/proc/self/fd")) == NULL)
		err(1, "opendir");

	for (n = 0; (d = readdir(dirp)) != NULL;) {
		if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
			continue;
		n++;
	}
	/* Has to be at least one, since opendir does open */
	assert(n >= 1);
	closedir(dirp);

	/* Discount the FD from dirp */
	return (n - 1);
}

static void
dump_open_fd(FILE *f)
{
	int		 dfd;
	DIR		*dirp;
	struct dirent	*d;
	ssize_t		 n;
	char		 self[512], buf[512];

	if ((dfd = open("/proc/self/fd", O_DIRECTORY)) == -1)
		err(1, "open /proc/self/fd");
	if ((dirp = fdopendir(dfd)) == NULL)
		err(1, "fdopendir");

	snprintf(self, sizeof(self), "/proc/%d/fd", getpid());
	for (n = 0; (d = readdir(dirp)) != NULL;) {
		if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
			continue;
		n = qreadlinkat(dfd, d->d_name, buf, sizeof(buf));
		if (n == -1)
			err(1, "qreadlinkat");
		if (!strcmp(buf, self))
			continue;
		fprintf(f, "%s -> %s\n", d->d_name, buf);
	}

	closedir(dirp);		/* closes dfd */
	fflush(f);
}

static void
display_version(void)
{
	printf("%s-%s\n", program_invocation_short_name, QUARK_VERSION);
	printf("License: Apache-2.0\n");
	printf("Copyright (c) 2024-2026 Elastic NV\n");

	exit(0);
}

static void
usage(void)
{
	fprintf(stderr, "usage: %s -h\n",
	    program_invocation_short_name);
	fprintf(stderr, "usage: %s [-1bKkRtv] [-x test[,...]] [tests ...]\n",
	    program_invocation_short_name);
	fprintf(stderr, "usage: %s -l\n",
	    program_invocation_short_name);
	fprintf(stderr, "usage: %s -V\n",
	    program_invocation_short_name);

	exit(1);
}

static pid_t
fork_exec_nop1(int relative, uid_t id)
{
	pid_t		child;
	int		status;
	char *const	argv[] = {
		"true",
		"this",
		"is",
		"nop!",
		NULL
	};

	if ((child = fork()) == -1)
		err(1, "fork");
	/* child */
	else if (child == 0) {
		struct stat	 st;
		char		*true_path, *true_dir;

		if (stat("/usr/bin/true", &st) == 0) {
			true_path = "/usr/bin/true";
			true_dir = "/usr/bin";
		}
		else if (stat("/bin/true", &st) == 0) {
			true_path = "/bin/true";
			true_dir = "/bin";
		} else
			errx(1, "can't find true binary");

		if (setenv("IM_A_QUARK_TEST_CHILD", "OHYES", 1) == -1)
			err(1, "setenv");
		if (id != 0) {
			if (setresgid(id, id, id) == -1)
				err(1, "setresgid");
			if (setresuid(id, id, id) == -1)
				err(1, "setresuid");
			if (setsid() == -1)
				err(1, "setsid");
		}
		if (!relative)
			return (execv(true_path, argv));

		/*
		 * Chdir to the parent of true, /bin, or /usr/bin and so on...
		 */
		if (true_dir == NULL || *true_dir == 0)
			errx(1, "bad true_dir");
		if (chdir(true_dir) == -1)
			err(1, "chdir true_dir");
		return (execv("./true", argv));
	}

	/* parent */
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child didn't exit cleanly");

	return (child);
}

static pid_t
fork_exec_nop(void)
{
	return (fork_exec_nop1(0, 0));
}

/*
 * Fork and exec true with an environment of len bytes, a single variable
 * that starts with PAD=, and wait for it.
 */
static pid_t
fork_exec_env(size_t len)
{
	pid_t		 child;
	int		 status;
	char		*pad, *envp[2];
	char *const	 argv[] = { "true", NULL };

	if (len < 5)
		errx(1, "%s: environment too short", __func__);
	if ((pad = malloc(len)) == NULL)
		err(1, "malloc");
	memset(pad, 'e', len);
	memcpy(pad, "PAD=", 4);
	pad[len - 1] = 0;
	envp[0] = pad;
	envp[1] = NULL;

	if ((child = fork()) == -1)
		err(1, "fork");
	/* child */
	else if (child == 0) {
		execve("/usr/bin/true", argv, envp);
		execve("/bin/true", argv, envp);
		err(1, "execve true");
	}

	/* parent */
	free(pad);
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child didn't exit cleanly");

	return (child);
}

static void
fork_n(int n)
{
	pid_t	pid;
	int	status;

	if (n == 0)
		return;

	if ((pid = fork()) == -1)
		err(1, "fork");
	/* parent */
	if (pid != 0) {
		if (waitpid(pid, &status, 0) == -1)
			err(1, "waitpid");
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			errx(1, "child didn't exit cleanly");

		return;
	} else {
		fork_n(--n);
		exit(0);
	}
}

#ifndef NO_MEMFD
static pid_t
fork_memfd_exec(void)
{
	pid_t	 child;
	int	 status, fd;
	char	 fd_path[256];
	ssize_t	 n;
	size_t	 size;
	void	*bin;

	if ((child = fork()) == -1)
		err(1, "fork");
	if (child != 0) {
		if (waitpid(child, &status, 0) == -1)
			err(1, "waitpid");
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			errx(1, "memfd child didn't exit cleanly");
		return (child);
	}
	/* child */
	bin = load_file_path_nostat("/usr/bin/true", &size);
	if (bin == NULL)
		bin = load_file_path_nostat("/bin/true", &size);
	if (bin == NULL)
		errx(1, "can't find true binary");
	if ((fd = memfd_create("quark-test-memfd-exec", 0)) == -1)
		err(1, "memfd_create");
	n = qwrite(fd, bin, size);
	if (n == -1)
		err(1, "qwrite");
	free(bin);
	bin = NULL;
	if (snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd)
	    >= (int)sizeof(fd_path))
		errx(1, "snprintf fd_path");
	execl(fd_path, "true", "memfd-exec-fileless", (char *)NULL);
	err(1, "execl memfd");

	/* NOTREACHED */
	return (0);
}
#endif	/* NO_MEMFD */

static int
clone_start(void *nada)
{
	_exit(0);

	/* NOTREACHED */
	return (0);
}

#define STACK_SIZE (1024UL * 128UL)

static pid_t
fork_clone_and_exit(void)
{
	int	 flags;
	u8	*stack, *stack_start;
	pid_t	 pid;

	/*
	 * First we do a normal fork, in this new process we will clone a new
	 * thread and call exit.
	 */
	if ((pid = fork()) == -1)
		err(1, "fork");
	/* parent just returns */
	if (pid != 0)
		return (pid);
	/* continue on child ... */

	/*
	 * Set up a stack, clone() is like fork and we just give it a stack
	 * without a starting addr.
	 */
	stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	if (stack == MAP_FAILED)
		err(1, "mmap");
	stack_start = stack + STACK_SIZE;

	flags =
	    CLONE_VM |
	    CLONE_FS |
	    CLONE_FILES |
	    CLONE_SIGHAND |
	    CLONE_THREAD |
	    CLONE_SYSVSEM;

	/*
	 * clone the new thread, pid is tid
	 */
	pid = clone(clone_start, stack_start, flags, NULL);
	if (pid == -1)
		err(1, "clone3");

	/* Wait for the clone thread to exit */
	for (;;)
		sleep(1);

	/* NOTREACHED */
	if (munmap(stack, STACK_SIZE) == -1)
		err(1, "munmap");

	return 0;
}

#undef STACK_SIZE

static const struct quark_event *
drain_for_pid(struct quark_queue *qq, pid_t pid)
{
	const struct quark_event	*qev;
	struct timespec			 start, now;

	qev = NULL;
	if (clock_gettime(CLOCK_MONOTONIC, &start) == -1)
		err(1, "clock_gettime");
	now = start;

	for (; ; (void)clock_gettime(CLOCK_MONOTONIC, &now)) {
		if ((now.tv_sec - start.tv_sec) >= 5) {
			errno = ETIME;
			err(1, "drain_for_pid");
		}

		qev = quark_queue_get_event(qq);

		if (qev == NULL) {
			if (quark_queue_block(qq) == -1)
				err(1, "quark_queue_block");
			continue;
		}

		if (pid == -1)
			break;
		if (qev->process == NULL)
			continue;
		if (qev->process->pid != (u32)pid)
			continue;
		break;
	}

	return (qev);
}

static const struct quark_event *
drain_any(struct quark_queue *qq)
{
	return (drain_for_pid(qq, -1));
}

static void
assert_localhost(void)
{
	struct ifaddrs	*ifa;

	if (getifaddrs(&ifa) == -1)
		err(1, "getifaddrs");
	if (ifa == NULL)
		errx(1, "getifaddrs: no addresses");
	assert(!strcmp(ifa->ifa_name, "lo"));
	assert(ifa->ifa_addr != NULL);

	freeifaddrs(ifa);
}

/*
 * Fill ss with the loopback address of af on port (network byte order).
 * With mapped set, AF_INET6 yields the IPv4 loopback as a v4-mapped address
 * (::ffff:127.0.0.1), the way a dual-stack socket names an IPv4 peer or
 * binds to an IPv4 address; it is ignored for AF_INET. Returns the sockaddr
 * length.
 */
static socklen_t
sockaddr_local(int af, u16 port, int mapped, struct sockaddr_storage *ss)
{
	bzero(ss, sizeof(*ss));

	switch (af) {
	case AF_INET: {
		struct sockaddr_in	*sin = (struct sockaddr_in *)ss;

		sin->sin_family = AF_INET;
		sin->sin_port = port;
		sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

		return (sizeof(*sin));
	}
	case AF_INET6: {
		struct sockaddr_in6	*sin6 = (struct sockaddr_in6 *)ss;

		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = port;
		if (mapped) {
			if (inet_pton(AF_INET6, "::ffff:127.0.0.1",
			    &sin6->sin6_addr) != 1)
				errx(1, "inet_pton");
		} else
			sin6->sin6_addr = in6addr_loopback;

		return (sizeof(*sin6));
	}
	default:
		errx(1, "bad address family %d", af);
	}
}

static u16
sockaddr_port(struct sockaddr_storage *ss)
{
	switch (ss->ss_family) {
	case AF_INET:
		return (((struct sockaddr_in *)ss)->sin_port);
	case AF_INET6:
		return (((struct sockaddr_in6 *)ss)->sin6_port);
	default:
		errx(1, "bad address family %d", ss->ss_family);
	}
}

/*
 * Whether the kernel has IPv6 and ::1 on loopback, tests that need it skip
 * otherwise instead of failing.
 */
static int
have_ipv6(void)
{
	struct sockaddr_storage	ss;
	socklen_t		sslen;
	int			fd, r;

	if ((fd = socket(AF_INET6, SOCK_DGRAM, 0)) == -1) {
		if (errno == EAFNOSUPPORT)
			return (0);
		err(1, "socket");
	}
	sslen = sockaddr_local(AF_INET6, 0, 0, &ss);
	r = bind(fd, (struct sockaddr *)&ss, sslen);
	if (r == -1 && errno != EADDRNOTAVAIL)
		err(1, "bind");
	close(fd);

	return (r == 0);
}

/*
 * Listen on the loopback of af. With mapped set, an AF_INET6 socket is made
 * dual-stack and bound to the v4-mapped IPv4 loopback, so it receives IPv4
 * datagrams sent to 127.0.0.1. We bind a specific address rather than the
 * wildcard, as a wildcard UDP bind conflicts with any other socket on the
 * port, like a local resolver on 127.0.0.53:53.
 */
static int
local_listen(int af, u16 port, int type, int mapped)
{
	struct sockaddr_storage	ss;
	socklen_t		sslen;
	int			fd;

	sslen = sockaddr_local(af, ntohs(port), mapped, &ss);
	if ((fd = socket(af, type, 0)) == -1)
		err(1, "socket");
	if (af == AF_INET6 && mapped) {
		int	zero = 0;

		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero,
		    sizeof(zero)) == -1)
			err(1, "setsockopt IPV6_V6ONLY");
	}
	if (bind(fd, (struct sockaddr *)&ss, sslen) == -1)
		err(1, "bind");
	if (type == SOCK_STREAM && listen(fd, 32) == -1)
		err(1, "listen");

	return (fd);
}

/*
 * A 16 byte IPv6 extension header for IPV6_HOPOPTS and IPV6_DSTOPTS. The
 * kernel fills in nexthdr; hdrlen is in 8 octet units not counting the first
 * 8, so this is two units, which makes the probe honor hdrlen instead of
 * assuming the minimum. Receivers reject more than 7 octets of PadN, so the
 * body is one RFC 4727 experimental option (type 0x1e) whose action bits
 * (00) tell the receiver to skip it.
 */
#define IP6OPT_EXP_1E	0x1e
static const u8 dns_exthdr[16] = {
	0, 1, IP6OPT_EXP_1E, 12,	/* nexthdr, hdrlen, type, len */
};

/*
 * Connect to the loopback of af on port. With mapped set, an AF_INET6 socket
 * is made dual-stack and connects to the v4-mapped IPv4 loopback, so it sends
 * IPv4 datagrams. With exthdrs set, which needs AF_INET6, every datagram
 * carries a Hop-by-Hop and a Destination Options header ahead of UDP.
 */
static int
local_connect(int af, u16 port, int type, int mapped, int exthdrs,
    u16 *bound_port)
{
	struct sockaddr_storage	ss;
	socklen_t		sslen;
	int			fd;

	sslen = sockaddr_local(af, ntohs(port), mapped, &ss);
	if ((fd = socket(af, type, 0)) == -1)
		err(1, "socket");
	if (af == AF_INET6 && mapped) {
		int	zero = 0;

		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero,
		    sizeof(zero)) == -1)
			err(1, "setsockopt IPV6_V6ONLY");
	}
	if (exthdrs) {
		assert(af == AF_INET6);
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_HOPOPTS, dns_exthdr,
		    sizeof(dns_exthdr)) == -1)
			err(1, "setsockopt IPV6_HOPOPTS");
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_DSTOPTS, dns_exthdr,
		    sizeof(dns_exthdr)) == -1)
			err(1, "setsockopt IPV6_DSTOPTS");
	}
	if (connect(fd, (struct sockaddr *)&ss, sslen) == -1)
		err(1, "connect");
	if (bound_port != NULL) {
		sslen = sizeof(ss);
		if (getsockname(fd, (struct sockaddr *)&ss, &sslen) == -1)
			err(1, "getsockname");
		*bound_port = sockaddr_port(&ss);
	}

	return (fd);
}

/*
 * Fork a child that listens with a listen_af socket, connects to it with a
 * connect_af socket and writes PATTERN over it. When the families differ the
 * AF_INET6 side is a dual-stack socket on the v4-mapped loopback and the
 * datagram is IPv4 on the wire: an AF_INET6 listener receives it from an
 * AF_INET sender, or an AF_INET6 sender sends it to an AF_INET listener. With
 * exthdrs the sender adds IPv6 extension headers, see local_connect().
 */
static pid_t
fork_sock_write_af(int listen_af, int connect_af, u16 port, int type,
    int exthdrs, u16 *bound_port)
{
	pid_t	child;
	int	status, listen_fd, conn_fd;
	ssize_t	n;
	int	pipefd[2];

	assert_localhost();

	/*
	 * We do the connect in the child, we use a pipe to send the bound port
	 * up to us.
	 */
	if (bound_port != NULL && pipe(pipefd) == -1)
		err(1, "pipe");

	if ((child = fork()) == -1) {
		err(1, "fork");
	} else if (child == 0) { /* child */
		listen_fd = local_listen(listen_af, port, type,
		    listen_af != connect_af);
		conn_fd = local_connect(connect_af, port, type,
		    listen_af != connect_af, exthdrs, bound_port);
		n = qwrite(conn_fd, PATTERN, strlen(PATTERN));
		if (n == -1)
			err(1, "qwrite");
		close(listen_fd);
		close(conn_fd);
		if (bound_port != NULL) {
			close(pipefd[0]);
			n = qwrite(pipefd[1], bound_port, sizeof(*bound_port));
			if (n == -1)
				err(1, "qwrite");
			close(pipefd[1]);
		}

		exit(0);
	}

	/* parent */
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child didn't exit cleanly");
	if (bound_port != NULL) {
		close(pipefd[1]);
		n = qread(pipefd[0], bound_port, sizeof(*bound_port));
		if (n == -1)
			err(1, "qread");
		else if (n == 0)
			err(1, "qread unexpected eof");
		else if (n != sizeof(*bound_port))
			errx(1, "qread short buf");
		close(pipefd[0]);
	}

	return (child);
}

static pid_t
fork_sock_write(u16 port, int type, u16 *bound_port)
{
	return (fork_sock_write_af(AF_INET, AF_INET, port, type, 0,
	    bound_port));
}

enum disconnect_how {
	DISCONNECT_REFUSED,
	DISCONNECT_REFUSED_NONBLOCK,
	DISCONNECT_ABORT,
	DISCONNECT_UNSPEC,
};

/*
 * Fork a child that connects to the af loopback in a way that has the kernel
 * call tcp_disconnect() on its socket:
 *  REFUSED		nothing listens and connect() blocks until it fails.
 *  REFUSED_NONBLOCK	nothing listens, the child waits for the socket to
 *			become writable and calls connect() again to learn
 *			the error, as HAProxy does.
 *  ABORT		the child writes PATTERN and closes with a zero linger
 *			timeout, tcp_close() then calls tcp_disconnect().
 *  UNSPEC		the child writes PATTERN and disconnects with
 *			connect(AF_UNSPEC) before closing the socket.
 */
static pid_t
fork_sock_disconnect(int af, enum disconnect_how how, u16 *port)
{
	struct sockaddr_storage	ss;
	struct sockaddr		unspec;
	socklen_t		sslen;
	struct pollfd		pfd;
	struct linger		lg;
	pid_t			child;
	int			status, bound_fd, fd, nonblock;

	assert_localhost();

	sslen = sockaddr_local(af, 0, 0, &ss);
	if ((bound_fd = socket(af, SOCK_STREAM, 0)) == -1)
		err(1, "socket");
	if (bind(bound_fd, (struct sockaddr *)&ss, sslen) == -1)
		err(1, "bind");
	if ((how == DISCONNECT_ABORT || how == DISCONNECT_UNSPEC) &&
	    listen(bound_fd, 1) == -1)
		err(1, "listen");
	sslen = sizeof(ss);
	if (getsockname(bound_fd, (struct sockaddr *)&ss, &sslen) == -1)
		err(1, "getsockname");
	*port = sockaddr_port(&ss);

	if ((child = fork()) == -1) {
		err(1, "fork");
	} else if (child == 0) { /* child */
		nonblock = how == DISCONNECT_REFUSED_NONBLOCK;
		if ((fd = socket(af, SOCK_STREAM | (nonblock ? SOCK_NONBLOCK : 0),
		    0)) == -1)
			err(1, "socket");
		switch (how) {
		case DISCONNECT_REFUSED_NONBLOCK:
			if (connect(fd, (struct sockaddr *)&ss, sslen) == 0)
				errx(1, "connect succeeded");
			if (errno != EINPROGRESS)
				err(1, "connect");
			pfd.fd = fd;
			pfd.events = POLLOUT;
			if (poll(&pfd, 1, 5000) != 1)
				err(1, "poll");
			/* FALLTHROUGH */
		case DISCONNECT_REFUSED:
			if (connect(fd, (struct sockaddr *)&ss, sslen) == 0)
				errx(1, "connect succeeded");
			if (errno != ECONNREFUSED)
				err(1, "connect");
			break;
		case DISCONNECT_ABORT:
			if (connect(fd, (struct sockaddr *)&ss, sslen) == -1)
				err(1, "connect");
			if (qwrite(fd, PATTERN, strlen(PATTERN)) == -1)
				err(1, "qwrite");
			lg.l_onoff = 1;
			lg.l_linger = 0;
			if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg,
			    sizeof(lg)) == -1)
				err(1, "setsockopt SO_LINGER");
			break;
		case DISCONNECT_UNSPEC:
			if (connect(fd, (struct sockaddr *)&ss, sslen) == -1)
				err(1, "connect");
			if (qwrite(fd, PATTERN, strlen(PATTERN)) == -1)
				err(1, "qwrite");
			bzero(&unspec, sizeof(unspec));
			unspec.sa_family = AF_UNSPEC;
			if (connect(fd, &unspec, sizeof(unspec)) == -1)
				err(1, "connect AF_UNSPEC");
			break;
		}
		close(fd);

		exit(0);
	}

	/* parent */
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child didn't exit cleanly");
	close(bound_fd);

	return (child);
}

static int
ruleset_from_string1(struct quark_ruleset *ruleset, char *s,
    char *err_buf, size_t err_buf_len)
{
	FILE	*in;
	int	 r;

	if ((in = fmemopen(s, strlen(s), "r")) == NULL)
		err(1, "fmemopen");

	r = quark_ruleset_parse(ruleset, in, err_buf, err_buf_len);

	fclose(in);

	return (r);
}

static void
ruleset_from_string(struct quark_ruleset *ruleset, char *s)
{
	char	 parse_error[1024];

	if (ruleset_from_string1(ruleset, s,
	    parse_error, sizeof(parse_error)) != 0)
		errx(1, "can't parse ruleset: %s", parse_error);
}

static int
t_probe(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "%s: quark_queue_open", t->name);
	quark_queue_close(&qq);

	return (0);
}

/*
 * Open a queue with all the flags that select BPF programs, so that all the
 * programs load. No other test sets QQ_PTRACE, QQ_MODULE_LOAD or QQ_GETPID.
 * QQ_FE_ALL loads the programs of every file event class.
 */
static int
t_probe_all(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;

	qa->flags |= QQ_SOCK_CONN | QQ_DNS | QQ_FILE | QQ_FILE_ACCESS | QQ_SHM | QQ_TTY |
	    QQ_PTRACE | QQ_MODULE_LOAD | QQ_GETPID | QQ_MPROTECT;
	qa->file_events = QQ_FE_ALL;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "%s: quark_queue_open", t->name);
	quark_queue_close(&qq);

	return (0);
}

/*
 * Maps are only created for the features that use them, and a program
 * doesn't load without a map it refers to, so each feature must open on its
 * own. The file tests do that for QQ_FILE, which not every kernel loads.
 */
static int
t_probe_each(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	const int		 features[] = {
		QQ_SOCK_CONN, QQ_DNS, QQ_SHM, QQ_TTY, QQ_PTRACE,
		QQ_MODULE_LOAD, QQ_GETPID, QQ_MPROTECT
	};
	const int		 base = qa->flags;
	size_t			 i;

	for (i = 0; i < nitems(features); i++) {
		qa->flags = base | features[i];
		if (quark_queue_open(&qq, qa) != 0)
			err(1, "%s: quark_queue_open with flag 0x%x",
			    t->name, features[i]);
		quark_queue_close(&qq);
	}

	return (0);
}

static void
dump_file(const char *path)
{
	char	 line[256];
	FILE	*f;

	if ((f = fopen(path, "r")) == NULL) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return;
	}
	fprintf(stderr, "== %s\n", path);
	while (fgets(line, sizeof(line), f) != NULL)
		fputs(line, stderr);
	fclose(f);
}

/*
 * Print what the memory looked like when the ringbuf could not be
 * created. CI guests are gone after the run, so the log is all we get.
 */
static void
ringbuf_max_dump(void)
{
	char	 line[PATH_MAX], path[PATH_MAX + 64];
	char	*cg = NULL;
	FILE	*f;

	dump_file("/proc/sys/kernel/osrelease");
	dump_file("/proc/meminfo");
	dump_file("/proc/buddyinfo");

	/* The ringbuf is charged to our cgroup, which may have a limit */
	if ((f = fopen("/proc/self/cgroup", "r")) != NULL) {
		while (fgets(line, sizeof(line), f) != NULL) {
			if (strncmp(line, "0::", 3) == 0) {
				line[strcspn(line, "\n")] = 0;
				cg = line + 3;
				break;
			}
		}
		fclose(f);
	}
	if (cg == NULL) {
		fprintf(stderr, "no cgroup v2 path in /proc/self/cgroup\n");
		return;
	}
	if (strcmp(cg, "/") == 0)
		cg = "";
	snprintf(path, sizeof(path), "/sys/fs/cgroup%s/memory.max", cg);
	dump_file(path);
	snprintf(path, sizeof(path), "/sys/fs/cgroup%s/memory.stat", cg);
	dump_file(path);
}

/*
 * CI boxes are small, so quark_queue_open() only allocates the 4 MiB
 * floor. Create a 64 MiB ringbuf so RLIMIT_MEMLOCK / memcg accounting
 * is exercised on every kernel we test.
 */
static int
t_ringbuf_max(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	int			 fd, retry;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "%s: quark_queue_open", t->name);

	/*
	 * Memory freed by earlier tests may not be back yet, so retry a
	 * transient failure before reporting it.
	 */
	for (retry = 0; retry <= 5; retry++) {
		if (retry > 0)
			sleep(1);
		fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "quark_test_ringbuf",
		    0, 0, 1U << 26, NULL);
		if (fd >= 0)
			break;
	}
	if (fd < 0) {
		warn("%s: bpf_map_create 64MiB ringbuf, %d retries",
		    t->name, retry - 1);
		ringbuf_max_dump();
		errx(1, "%s: bpf_map_create 64MiB ringbuf", t->name);
	}
	close(fd);

	quark_queue_close(&qq);

	return (0);
}

/*
 * List the descriptors of this process that would be inherited on exec.
 * The caller frees the list.
 */
static int *
inheritable_fds(size_t *nfds)
{
	DIR		*dir;
	struct dirent	*d;
	struct rlimit	 rl;
	int		*fds, *tmp, fd, fl;
	size_t		 n;

	if (getrlimit(RLIMIT_NOFILE, &rl) == -1)
		err(1, "getrlimit");
	if ((dir = opendir("/proc/self/fd")) == NULL)
		err(1, "opendir /proc/self/fd");
	fds = NULL;
	n = 0;
	while ((d = readdir(dir)) != NULL) {
		if (!isnumber(d->d_name))
			continue;
		fd = atoi(d->d_name);
		if ((rlim_t)fd >= rl.rlim_cur)
			/*
			 * A descriptor at or above the soft limit is not ours
			 * (e.g. it is where valgrind keeps its own fds).
			 */
			continue;
		if ((fl = fcntl(fd, F_GETFD)) == -1)
			err(1, "fcntl descriptor %d", fd);
		if (fl & FD_CLOEXEC)
			continue;
		if ((tmp = realloc(fds, (n + 1) * sizeof(*fds))) == NULL)
			err(1, "realloc");
		fds = tmp;
		fds[n++] = fd;
	}
	closedir(dir);
	*nfds = n;

	return (fds);
}

/*
 * A queue must not add descriptors that survive an exec. An inherited
 * perf descriptor of the KPROBE backend keeps its event alive in the
 * child, quark_queue_close() can then no longer uninstall the kprobes and
 * leaves them behind for good.
 */
static int
t_cloexec(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	int			*before, *after;
	size_t			 nbefore, nafter, i, j;
	char			 path[64], target[256];
	ssize_t			 n;
	int			 leaked;

	before = inheritable_fds(&nbefore);
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	after = inheritable_fds(&nafter);

	leaked = 0;
	/*
	 * Report each descriptor that is inheritable now and wasn't before the
	 * open (so it must have been added by the queue). The inner loop
	 * only scans and it stops short of nbefore when after[i] was in the old
	 * list.
	 */
	for (i = 0; i < nafter; i++) {
		for (j = 0; j < nbefore && before[j] != after[i]; j++)
			;	/* Nothing */
		if (j < nbefore)
			continue;
		snprintf(path, sizeof(path), "/proc/self/fd/%d", after[i]);
		if ((n = readlink(path, target, sizeof(target) - 1)) == -1)
			n = 0;
		target[n] = 0;
		warnx("descriptor %d (%s) lacks close-on-exec", after[i],
		    target);
		leaked++;
	}
	quark_queue_close(&qq);
	free(before);
	free(after);
	if (leaked != 0)
		errx(1, "%d descriptors would be inherited", leaked);

	return (0);
}

/*
 * Return 1 if perf can stamp samples with a selectable clock,
 * kernels >= 4.1 and RHEL >= 7.4.
 */
static int
perf_supports_clockid(void)
{
	struct perf_event_attr	attr;
	int			fd;

	bzero(&attr, sizeof(attr));
	attr.type = PERF_TYPE_SOFTWARE;
	attr.size = sizeof(attr);
	/* Not SW_DUMMY as it postdates centos7's kernel headers */
	attr.config = PERF_COUNT_SW_CPU_CLOCK;
	attr.disabled = 1;
	attr.use_clockid = 1;
	attr.clockid = CLOCK_MONOTONIC;
	fd = syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
	if (fd == -1)
		return (0);
	close(fd);

	return (1);
}

/*
 * The KPROBE backend needs a perf clock to stamp samples with
 * CLOCK_MONOTONIC: test that open succeeds on kernels that have
 * it, and fails on kernels without it with EINVAL.
 * This is the only kprobe test expected to pass on RHEL < 7.4.
 */
static int
t_kprobe_clockid(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	int			 r, saved_errno;

	r = quark_queue_open(&qq, qa);
	/* Save it as perf_supports_clockid() clobbers errno */
	saved_errno = errno;
	if (perf_supports_clockid()) {
		assert(r == 0);
		quark_queue_close(&qq);
	} else
		assert(r == -1 && saved_errno == EINVAL);

	return (0);
}

static int
t_os_release(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_sysinfo	*si;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	si = &qq.sysinfo;

	assert(si->os_name != NULL);

	if (getenv("QUARK_INITRAMFS") != NULL) {
		assert(!strcmp(si->os_name, "quark kernel testing"));
		assert(!strcmp(si->os_version, "1.23.4 iota"));
		assert(!strcmp(si->os_release_type, "testing"));
		assert(!strcmp(si->os_id, "quark"));
		assert(!strcmp(si->os_version_id, "1.23.4"));
		assert(!strcmp(si->os_version_codename, "iota"));
		assert(!strcmp(si->os_pretty_name, "Quark kernel testing initramfs"));
	}

	quark_queue_close(&qq);

	return (0);
}

/*
 * proc_time_boot of a process forked between the before and after clock
 * reads.
 */
static void
assert_start_time(const struct quark_process *qp, u64 before, u64 after)
{
	assert(qp->proc_time_boot >= before);
	assert(qp->proc_time_boot <= after);
}

/*
 * ECS object obj, say process or process.parent, describes qp
 */
static void
assert_ecs_entity_id(const cJSON *obj, const struct quark_process *qp)
{
	const cJSON	*pid, *entity_id;

	pid = cJSON_GetObjectItemCaseSensitive(obj, "pid");
	entity_id = cJSON_GetObjectItemCaseSensitive(obj, "entity_id");
	assert(cJSON_IsNumber(pid) && pid->valuedouble == qp->pid);
	assert(cJSON_IsString(entity_id) &&
	    !strcmp(entity_id->valuestring, qp->proc_entity_id));
}

static int
fork_exec_exit(const struct test *t, struct quark_queue_attr *qa, int relative)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;
	struct quark_cmdline_iter	 qcmdi;
	const char			*arg;
	size_t				 expected_args_len;
	int				 argc;
	char				 path[PATH_MAX];
	u64				 before, after;
	const struct quark_process	*parent;
	char				*ecs = NULL;
	size_t				 ecs_len = 0;
	cJSON				*json, *json_process;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	before = ns_clock();
	child = fork_exec_nop1(relative, 0);
	qev = drain_for_pid(&qq, child);
	after = ns_clock();

	/* check qev.events */
	assert(qev->events & QUARK_EV_FORK);
	assert(qev->events & QUARK_EV_EXEC);
	assert(qev->events & QUARK_EV_EXIT);
	assert(qev->time >= before);
	assert(qev->time <= after);
	/* check qev.process */
	qp = qev->process;
	assert(qp != NULL);
	assert(qp->flags & QUARK_F_EXIT);
	assert(qp->comm[0] != 0);
	assert(qp->exe != NULL);
	assert(qp->cmdline != NULL && qp->cmdline_len > 0);
	assert(qp->cwd != NULL);
	if (qa->flags & QQ_EBPF)
		assert(qp->cgroup != NULL);
	assert((pid_t)qp->pid == child);
	assert((pid_t)qp->proc_ppid == getpid());
	/* Same clock as qev->time, see t_suspend */
	assert_start_time(qp, before, after);
	assert(qp->proc_uid == getuid());
	assert(qp->proc_gid == getgid());
	assert(qp->proc_suid == geteuid());
	assert(qp->proc_sgid == getegid());
	assert(qp->proc_euid == geteuid());
	assert(qp->proc_egid == getegid());
	assert((pid_t)qp->proc_pgid == getpgid(0));
	assert((pid_t)qp->proc_sid == getsid(0));
	/* check capabilities */
	/* XXX: assumes too much */
	/* Newer kernels default to 0x800000000 */
	assert(qp->proc_cap_inheritable == 0 ||
	    qp->proc_cap_inheritable == 0x800000000);
	/*
	 * We don't know the exact set since it varies from kernel,
	 * improve this in the future.
	 */
	assert(qp->proc_cap_effective != 0);
	assert(qp->proc_cap_permitted != 0);
	/* check entry leader */
	/*
	 * XXX TODO This depends how we're running the test, if we're over ssh
	 * it will show ssh, if not it will show init and whatnot, for now
	 * assert that it is not unknown at least.
	 */
	assert(qp->proc_entry_leader != 0);
	assert(qp->proc_entry_leader_type != QUARK_ELT_UNKNOWN);
	assert(strlen(qp->proc_entity_id) == 16);
	/* XXX TODO check tty_major and tty_minor for self in the future */
#if 0
	assert(qp->proc_tty_major != QUARK_TTY_UNKNOWN);
	assert(qp->proc_tty_minor != 0);
#endif
	/* check strings */
	assert(!strcmp(qp->comm, "true"));
	assert(!strcmp(qp->exe, "/bin/true") ||
	    !strcmp(qp->exe, "/usr/bin/true"));
	/* check args */
	quark_cmdline_iter_init(&qcmdi, qp->cmdline, qp->cmdline_len);
	argc = 0;
	expected_args_len = 0;
	while ((arg = quark_cmdline_iter_next(&qcmdi)) != NULL) {
		/*
		 * Expected len is the length of the arguments summed up, plus one byte
		 * for each argument(the NUL after each argument, including the last
		 * one), so we just start at 'argc' bytes.
		 */
		expected_args_len += strlen(arg) + 1;

		switch (argc) {
		case 0:
			assert(!strcmp(arg, "true"));
			break;
		case 1:
			assert(!strcmp(arg, "this"));
			break;
		case 2:
			assert(!strcmp(arg, "is"));
			break;
		case 3:
			assert(!strcmp(arg, "nop!"));
			break;
		default:
			errx(1, "unexpected argc");
		}
		argc++;
	}
	assert(argc == 4);
	assert(qp->cmdline_len == expected_args_len);

	if (getcwd(path, sizeof(path)) == NULL)
		err(1, "getcwd");
	/*
	 * If we did a relative exec, the child changes current directory to
	 * either /bin or /usr/bin
	 */
	if (relative)
		assert(!strcmp("/bin", qp->cwd) || !strcmp("/usr/bin",
		    qp->cwd));
	else
		assert(!strcmp(path, qp->cwd));

	/*
	 * We haven't changed the cgroup, so the child cgroup should be the same
	 * as getpid()
	 */
	if (qa->flags & QQ_EBPF) {
		sproc_cgroup_of_pid(getpid(), path, sizeof(path));
		assert(!strcmp(path, qp->cgroup));
	}

	/*
	 * Check env, we should have set IM_A_QUARK_TEST_CHILD=OHYES
	 */
	if (qa->flags & QQ_EBPF) {
		const char *needle = "IM_A_QUARK_TEST_CHILD=OHYES";

		assert(qp->env != NULL);
		assert(memmem(qp->env, qp->env_len, needle, strlen(needle)) != NULL);
	}

	/*
	 * ECS carries entity_id for process and process.parent
	 */
	parent = quark_process_lookup(&qq, getpid());
	assert(parent != NULL);
	assert(strlen(parent->proc_entity_id) == 16);
	assert(quark_event_to_ecs(&qq, qev, &ecs, &ecs_len) == 0);
	json = cJSON_Parse(ecs);
	assert(json != NULL);
	json_process = cJSON_GetObjectItemCaseSensitive(json, "process");
	assert_ecs_entity_id(json_process, qp);
	assert_ecs_entity_id(
	    cJSON_GetObjectItemCaseSensitive(json_process, "parent"), parent);
	cJSON_Delete(json);
	free(ecs);

	quark_queue_close(&qq);

	return (0);
}

static int
t_siphash(const struct test *t, struct quark_queue_attr *qa)
{
	/* Reference vector of 12 bytes, the length of an entity_id message */
	const u8	expected[16] = {
		0xd6, 0x26, 0xb2, 0x66, 0x90, 0x5e, 0xf3, 0x58,
		0x82, 0x63, 0x4d, 0xf6, 0x85, 0x32, 0xc1, 0x25
	};
	u8		key[16], msg[16], digest[16];
	size_t		i;

	for (i = 0; i < sizeof(key); i++)
		key[i] = msg[i] = i;
	siphash128(key, msg, 12, digest);
	assert(!memcmp(digest, expected, sizeof(digest)));

	return (0);
}

/*
 * Compute entity_id from /proc alone, an event of the process must end up with
 * the same.
 */
static void
expected_entity_id(pid_t pid, char out[17])
{
	char		 path[64], buf[4096], *p;
	FILE		*f;
	size_t		 n;
	unsigned int	 byte;
	u8		 key[16], msg[12], digest[16];
	u32		 pid_le;
	u64		 ticks_le;
	int		 i;

	if ((f = fopen("/proc/sys/kernel/random/boot_id", "r")) == NULL)
		err(1, "boot_id");
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = 0;
	for (p = buf, i = 0; i < (int)sizeof(key); i++, p += 2) {
		if (*p == '-')
			p++;
		if (sscanf(p, "%2x", &byte) != 1)
			errx(1, "bad boot_id");
		key[i] = byte;
	}

	/* starttime is field 22, comm may have spaces, so skip past ')' */
	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	if ((f = fopen(path, "r")) == NULL)
		err(1, "%s", path);
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = 0;
	if ((p = strrchr(buf, ')')) == NULL)
		errx(1, "bad stat");
	p += 2;				/* now at field 3 */
	for (i = 3; i < 22; i++) {
		if ((p = strchr(p, ' ')) == NULL)
			errx(1, "bad stat");
		p++;
	}

	pid_le = htole32(pid);
	ticks_le = htole64(strtoull(p, NULL, 10));
	memcpy(msg, &pid_le, sizeof(pid_le));
	memcpy(msg + sizeof(pid_le), &ticks_le, sizeof(ticks_le));
	siphash128(key, msg, sizeof(msg), digest);
	if (qb64_ntop(digest, 12, out, 17) == -1)
		errx(1, "qb64_ntop");
}

/*
 * The id of a process must be the same if seen by /proc or by events.
 */
static int
t_entity_id(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_process	*qp;
	const struct quark_event	*qev;
	char				 expected[17];
	pid_t				 child;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Seen by /proc when the queue opened */
	qp = quark_process_lookup(&qq, getpid());
	assert(qp != NULL);
	assert(qp->flags & QUARK_F_PROC);
	expected_entity_id(getpid(), expected);
	assert(!strcmp(qp->proc_entity_id, expected));

	/* Seen by events, /proc has the child until it is reaped */
	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0)
		_exit(0);
	expected_entity_id(child, expected);
	qev = drain_for_pid(&qq, child);
	assert(!strcmp(qev->process->proc_entity_id, expected));
	if (waitpid(child, NULL, 0) == -1)
		err(1, "waitpid");

	quark_queue_close(&qq);

	return (0);
}

/*
 * Queues a made up process event, as if the kernel had sent it. inject_task()
 * also returns the event quark makes of it. With connector_first, a kprobe
 * exec is queued after its connector, as when they come from the rings of two
 * CPUs, but still sorts first by time.
 */
static void
queue_task(struct quark_queue *qq, int type, u32 pid, u64 start_boottime,
    int connector_first)
{
	struct raw_event	*raw;
	struct raw_task		*task;

	if ((raw = raw_event_alloc(type)) == NULL)
		err(1, "raw_event_alloc");
	raw->pid = pid;
	raw->tid = pid;
	raw->time = ns_clock();
	task = type == RAW_EXEC_CONNECTOR ?
	    &raw->exec_connector.task : &raw->task;
	/* Like EBPF, else like kprobe: no task, the connector after it has */
	if (type == RAW_EXEC && (qq->flags & QQ_EBPF)) {
		raw->exec.flags = RAW_EXEC_F_EXT;
		task = &raw->exec.ext.task;
	} else if (type == RAW_EXEC)
		task = NULL;
	if (task != NULL) {
		task->start_boottime = start_boottime;
		task->ppid = 1;
	}
	if (task == NULL && connector_first)
		queue_task(qq, RAW_EXEC_CONNECTOR, pid, start_boottime, 0);
	if (raw_event_insert(qq, raw) == -1)
		errx(1, "raw_event_insert");
	if (task == NULL && !connector_first)
		queue_task(qq, RAW_EXEC_CONNECTOR, pid, start_boottime, 0);
}

static const struct quark_event *
inject_task(struct quark_queue *qq, int type, u32 pid, u64 start_boottime)
{
	queue_task(qq, type, pid, start_boottime, 0);

	return (drain_for_pid(qq, pid));
}

/*
 * Three processes use the same pid one after the other, told apart only by
 * their start times. Events of one process must keep its entity_id, even when
 * their start times differ by less than a clock tick, as /proc only has ticks.
 * A process with a later start time is a new one and must get a new entity_id,
 * whether or not we saw the exit of the one before.
 */
static int
t_entity_id_pid_reuse(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	char				 first[17], second[17];
	/* Above the highest possible pid (4194304), no real process has it */
	const u32			 pid = 0x7ffffff0;
	const u64			 tick = NS_PER_S / sysconf(_SC_CLK_TCK);
	const u64			 start1 = 1000 * NS_PER_S + 3 * tick;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	qev = inject_task(&qq, RAW_WAKE_UP_NEW_TASK, pid, start1 + 1234);
	assert(qev->process != NULL);
	assert(qev->process->proc_entity_id[0] != 0);
	strlcpy(first, qev->process->proc_entity_id, sizeof(first));

	/* Same process, start time differs by less than a tick: same id */
	qev = inject_task(&qq, RAW_EXIT_THREAD, pid, start1 + 5678);
	assert(!strcmp(qev->process->proc_entity_id, first));
	assert(qev->process->flags & QUARK_F_EXIT);

	/* A fork while the exited process is still cached: a new process */
	qev = inject_task(&qq, RAW_WAKE_UP_NEW_TASK, pid, start1 + 10 * tick);
	assert(qev->process->proc_entity_id[0] != 0);
	assert(strcmp(qev->process->proc_entity_id, first));
	assert(!(qev->process->flags & QUARK_F_EXIT));
	assert(qev->process->proc_time_boot == start1 + 10 * tick);
	strlcpy(second, qev->process->proc_entity_id, sizeof(second));

	/* Its exit is missed, and the next process is first seen by its exit */
	qev = inject_task(&qq, RAW_EXIT_THREAD, pid, start1 + 20 * tick);
	assert(strcmp(qev->process->proc_entity_id, second));
	assert(strcmp(qev->process->proc_entity_id, first));

	quark_queue_close(&qq);

	return (0);
}

/*
 * The exit of a process is missed, and a new process with its pid is first
 * seen by an event of type, an exec, id change or getpid. The new process must
 * not keep the entity_id, poison tag or entry leader of the old one.
 */
static int
entity_id_reuse_event(struct quark_queue_attr *qa, int type)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_process		*qp;
	char				 first[17];
	const u32			 pid = 0x7ffffff0;
	const u64			 tick = NS_PER_S / sysconf(_SC_CLK_TCK);
	const u64			 start1 = 1000 * NS_PER_S + 3 * tick;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	qev = inject_task(&qq, RAW_WAKE_UP_NEW_TASK, pid, start1);
	assert(qev->process != NULL);
	assert(qev->process->proc_entity_id[0] != 0);
	strlcpy(first, qev->process->proc_entity_id, sizeof(first));
	qp = (struct quark_process *)qev->process;
	qp->poison_tag = 1805;
	qp->proc_entry_leader = 4242;
	qp->proc_entry_leader_type = QUARK_ELT_TERM;

	/* The exit is missed, a new process is first seen by this event */
	qev = inject_task(&qq, type, pid, start1 + 10 * tick);
	assert(qev->process != NULL);
	assert(qev->process->proc_entity_id[0] != 0);
	assert(strcmp(qev->process->proc_entity_id, first));
	assert(qev->process->proc_time_boot == start1 + 10 * tick);
	assert(qev->process->poison_tag == 0);
	assert(qev->process->proc_entry_leader != 4242);

	quark_queue_close(&qq);

	return (0);
}

static int
t_entity_id_reuse_exec(const struct test *t, struct quark_queue_attr *qa)
{
	return (entity_id_reuse_event(qa, RAW_EXEC));
}

static int
t_entity_id_reuse_id_change(const struct test *t, struct quark_queue_attr *qa)
{
	return (entity_id_reuse_event(qa, RAW_ID_CHANGE));
}

static int
t_entity_id_reuse_getpid(const struct test *t, struct quark_queue_attr *qa)
{
	return (entity_id_reuse_event(qa, RAW_GETPID));
}

/*
 * The fork of a process and the exec of the next one with its pid are queued
 * together. quark must not merge them into one event, even though the kprobe
 * exec has no task, and the second process gets its own entity_id. Then an
 * event of the older process arrives after we know the newer one, as when a pid
 * is reused while the queue opens. It must be dropped and counted, and leave
 * the newer process as it is.
 */
static int
entity_id_pid_reuse_queued(struct quark_queue_attr *qa, int connector_first)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	char				 first[17], second[17];
	const u32			 pid = 0x7ffffff0;
	const u64			 tick = NS_PER_S / sysconf(_SC_CLK_TCK);
	const u64			 start1 = 1000 * NS_PER_S + 3 * tick;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	queue_task(&qq, RAW_WAKE_UP_NEW_TASK, pid, start1, 0);
	queue_task(&qq, RAW_EXEC, pid, start1 + 10 * tick, connector_first);
	qev = drain_for_pid(&qq, pid);
	assert(qev->events == QUARK_EV_FORK);
	strlcpy(first, qev->process->proc_entity_id, sizeof(first));
	qev = drain_for_pid(&qq, pid);
	assert(qev->events == QUARK_EV_EXEC);
	assert(strcmp(qev->process->proc_entity_id, first));
	strlcpy(second, qev->process->proc_entity_id, sizeof(second));

	/* The older process's exit is dropped, the getpid is the newer's */
	queue_task(&qq, RAW_EXIT_THREAD, pid, start1, 0);
	queue_task(&qq, RAW_GETPID, pid, start1 + 10 * tick, 0);
	qev = drain_for_pid(&qq, pid);
	assert(qev->events == QUARK_EV_GETPID);
	assert(!strcmp(qev->process->proc_entity_id, second));
	assert(!(qev->process->flags & QUARK_F_EXIT));
	assert(qq.stats.stale_process_events == 1);

	quark_queue_close(&qq);

	return (0);
}

static int
t_entity_id_pid_reuse_queued(const struct test *t,
    struct quark_queue_attr *qa)
{
	return (entity_id_pid_reuse_queued(qa, 0));
}

/* kprobe only, an EBPF exec has no connector */
static int
t_entity_id_connector_first(const struct test *t, struct quark_queue_attr *qa)
{
	return (entity_id_pid_reuse_queued(qa, 1));
}

static int
entity_thread(void *unused)
{
	char	*argv[] = { "true", NULL };
	char	*envp[] = { NULL };

	if (syscall(SYS_setsid) == -1 || syscall(SYS_setuid, 0) == -1)
		_exit(1);
	execve("/usr/bin/true", argv, envp);
	execve("/bin/true", argv, envp);
	_exit(1);

	/* NOTREACHED */
	return (0);
}

/*
 * Events caused by a thread other than the leader are of the same process, the
 * id must not change, or the start time comparison would split the process. The
 * thread starts ticks after its leader. kprobe only sees the thread's fork with
 * QQ_THREAD_EVENTS, its exec has the leader's start time anyway.
 */
static int
t_entity_id_thread(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	char				 expected[17];
	int				 pfd[2];
	pid_t				 child;
	u8				*stack;
	char				 c;

	qa->flags |= QQ_THREAD_EVENTS;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	if (pipe(pfd) == -1)
		err(1, "pipe");
	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		close(pfd[1]);
		if (read(pfd[0], &c, 1) == -1)
			_exit(1);
		usleep(50000);
		stack = mmap(NULL, 128 * 1024, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
		if (stack == MAP_FAILED)
			_exit(1);
		if (clone(entity_thread, stack + 128 * 1024, CLONE_VM |
		    CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
		    CLONE_SYSVSEM, NULL) == -1)
			_exit(1);
		pause();
		_exit(1);
	}
	close(pfd[0]);
	expected_entity_id(child, expected);
	close(pfd[1]);
	do {
		qev = drain_for_pid(&qq, child);
		assert(!strcmp(qev->process->proc_entity_id, expected));
	} while ((qev->events & QUARK_EV_EXEC) == 0);
	if (waitpid(child, NULL, 0) == -1)
		err(1, "waitpid");

	quark_queue_close(&qq);

	return (0);
}

static int
t_fork_exec_exit(const struct test *t, struct quark_queue_attr *qa)
{
	return (fork_exec_exit(t, qa, 0));
}

static int
t_fork_exec_exit_rel(const struct test *t, struct quark_queue_attr *qa)
{
	return (fork_exec_exit(t, qa, 1));
}

static int
sysfs_write(const char *path, const char *val)
{
	ssize_t	n;
	int	fd;

	if ((fd = open(path, O_WRONLY)) == -1)
		return (-1);
	n = write(fd, val, strlen(val));
	close(fd);

	return (n == (ssize_t)strlen(val) ? 0 : -1);
}

/*
 * Put the whole machine to sleep (S3) for secs seconds, an RTC alarm wakes
 * it up. Only for the test initramfs, never a real host. Not s2idle: the
 * RTC alarm doesn't wake a qemu guest out of it, the VM would hang.
 */
static int
suspend_vm(int secs)
{
	char	alarm[16];

	/* S3 only, s2idle would never return */
	if (sysfs_write("/sys/power/mem_sleep", "deep") == -1)
		return (-1);
	/* Without an RTC that can wake us we would sleep forever */
	if (sysfs_write("/sys/class/rtc/rtc0/device/power/wakeup",
	    "enabled") == -1)
		return (-1);
	if (sysfs_write("/sys/class/rtc/rtc0/wakealarm", "0") == -1)
		return (-1);
	(void)snprintf(alarm, sizeof(alarm), "+%d", secs);
	if (sysfs_write("/sys/class/rtc/rtc0/wakealarm", alarm) == -1)
		return (-1);
	/* Returns once resumed */
	if (sysfs_write("/sys/power/state", "mem") == -1) {
		(void)sysfs_write("/sys/class/rtc/rtc0/wakealarm", "0");
		return (-1);
	}

	return (0);
}

/*
 * Process start and exit times are CLOCK_BOOTTIME like event times. The kernel
 * also keeps a CLOCK_MONOTONIC start (task_struct.start_time), perf stamps
 * with CLOCK_MONOTONIC too, and only a host that has slept tells the two
 * apart: a monotonic time after a suspend is behind by the total time asleep.
 * In the test initramfs, sleep a few seconds first if the VM never did.
 * Elsewhere only test if the host already slept.
 */
#define SUSPEND_SECS	3
#define SUSPEND_MIN_NS	(1000ULL * 1000ULL * 1000ULL)

static int
t_suspend(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;
	u64				 asleep, before, after;

	asleep = clock_diff(CLOCK_BOOTTIME, CLOCK_MONOTONIC);
	if (asleep < SUSPEND_MIN_NS && getenv("QUARK_INITRAMFS") != NULL) {
		if (suspend_vm(SUSPEND_SECS) == -1)
			warn("%s: can't suspend", t->name);
		asleep = clock_diff(CLOCK_BOOTTIME, CLOCK_MONOTONIC);
	}
	if (asleep < SUSPEND_MIN_NS) {
		warnx("%s: host never slept, skipping", t->name);
		return (0);
	}

	/* Standalone exit, its event time is the exit time */
	qa->flags |= QQ_MIN_AGG;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	before = ns_clock();
	child = fork_exec_nop1(0, 0);
	/* A monotonic event time would be behind before by asleep */
	do {
		qev = drain_for_pid(&qq, child);
		assert(qev->time >= before);
		assert(qev->time <= ns_clock());
	} while (!(qev->events & QUARK_EV_EXIT));
	after = ns_clock();

	qp = qev->process;
	assert(qp != NULL);
	assert(qp->flags & QUARK_F_PROC);
	/* A monotonic start would be behind before by asleep */
	assert_start_time(qp, before, after);
	/*
	 * A monotonic exit time would be behind the exit event by asleep,
	 * raw_event_insert() only bumps the event up to 999ns on collisions
	 */
	assert(qp->flags & QUARK_F_EXIT);
	assert(qp->exit_time_event <= qev->time);
	assert(qev->time - qp->exit_time_event < 1000);

	quark_queue_close(&qq);

	return (0);
}

/*
 * Build a directory chain under base and place a copy of true at the leaf,
 * such that strlen of the full path is exactly target. Path components are
 * NAME_MAX 'q's, the leaf consumes whatever is left.
 */
static void
build_long_exec_path(char *path, size_t pathsz, const char *base, size_t target)
{
	size_t	 left, size;
	ssize_t	 n;
	int	 fd;
	void	*bin;
	char	 comp[NAME_MAX + 1];

	assert(target < pathsz);
	if (mkdir("/tmp", 0755) == -1 && errno != EEXIST)
		err(1, "mkdir /tmp");
	strlcpy(path, base, pathsz);
	if (mkdir(path, 0755) == -1 && errno != EEXIST)
		err(1, "mkdir");
	/*
	 * Intermediate directories of NAME_MAX 'q's until only the last
	 * component is missing
	 */
	while (target - strlen(path) > 1 + NAME_MAX) {
		memset(comp, 'q', NAME_MAX);
		comp[NAME_MAX] = 0;
		strlcat(path, "/", pathsz);
		strlcat(path, comp, pathsz);
		if (mkdir(path, 0755) == -1 && errno != EEXIST)
			err(1, "mkdir");
	}
	/* Last component is the binary itself, consume what's left */
	left = target - strlen(path);
	assert(left >= 2 && left <= 1 + NAME_MAX);
	memset(comp, 'q', left - 1);
	comp[left - 1] = 0;
	strlcat(path, "/", pathsz);
	strlcat(path, comp, pathsz);
	assert(strlen(path) == target);

	bin = load_file_path_nostat("/usr/bin/true", &size);
	if (bin == NULL)
		bin = load_file_path_nostat("/bin/true", &size);
	if (bin == NULL)
		errx(1, "can't find true binary");
	if ((fd = open(path, O_WRONLY|O_CREAT|O_TRUNC, 0755)) == -1)
		err(1, "open");
	if ((n = qwrite(fd, bin, size)) == -1)
		err(1, "qwrite");
	close(fd);
	free(bin);
}

static pid_t
fork_exec_path(const char *path)
{
	pid_t	child;
	int	status;

	if ((child = fork()) == -1)
		err(1, "fork");
	else if (child == 0) {
		char *const argv[] = { "true", NULL };

		execv(path, argv);
		err(1, "execv");
	}
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child didn't exit cleanly");

	return (child);
}

/*
 * Exec through long paths on the kprobe backend, where the
 * sched_process_exec tracepoint records the full path. A path just short of
 * PATH_MAX makes the perf record larger than 4096 bytes: such records used to
 * hit a fatal errx() in perf_mmap_read() (the old wrapped_event_buf[4096]
 * guard). Checking exe also proves a record that wraps the ring is linearized
 * intact. Kernels older than 5.16 cap a tracepoint record at
 * PERF_MAX_TRACE_SIZE(2048) and drop anything bigger, so the oversized
 * record can't be delivered (nor could it trigger the old errx); a mid-sized
 * path below the cap is still checked strictly everywhere.
 */
#define LONG_PATH_BASE	"/tmp/quark-test-long-path"

static int
t_exec_long_path(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;
	char				 path[PATH_MAX];

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Fits PERF_MAX_TRACE_SIZE(2048), must work on every kernel */
	build_long_exec_path(path, sizeof(path), LONG_PATH_BASE "-mid", 1500);
	child = fork_exec_path(path);
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_FORK);
	assert(qev->events & QUARK_EV_EXEC);
	assert(qev->events & QUARK_EV_EXIT);
	qp = qev->process;
	assert(qp != NULL);
	assert(qp->exe != NULL);
	assert(!strcmp(qp->exe, path));

	/* Record larger than the old 4096 linearization buffer */
	build_long_exec_path(path, sizeof(path), LONG_PATH_BASE "-big",
	    PATH_MAX - 1);
	child = fork_exec_path(path);
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_FORK);
	assert(qev->events & QUARK_EV_EXIT);
	qp = qev->process;
	assert(qp != NULL);
	assert(qp->exe != NULL);
	if (strcmp(qp->exe, path)) {
		/*
		 * The kernel never delivered the exec record, exe was
		 * inherited on fork and must be untouched: a partial copy of
		 * our path would mean we corrupted the record instead.
		 */
		assert(strncmp(qp->exe, LONG_PATH_BASE,
		    strlen(LONG_PATH_BASE)));
		quark_queue_close(&qq);
		warnx("kernel dropped the oversized exec record "
		    "(PERF_MAX_TRACE_SIZE), skipping");
		return (0);
	}

	quark_queue_close(&qq);

	return (0);
}

/*
 * The kprobe backend fetches the working directory as up to seven names. The
 * last names need the most nested dereferences, and Linux 7.3 takes fewer of
 * those than older kernels. Fork in a directory that needs all the names.
 */
static int
t_cwd_deep(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;
	int				 i, depth, old_cwd;
	char				 path[PATH_MAX], real[PATH_MAX];
	char				 name[16], *dirs[7];

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/*
	 * In the initramfs / is not a mountpoint and all seven names are
	 * directories. Elsewhere /tmp may be a mountpoint.
	 */
	if (getenv("QUARK_INITRAMFS") != NULL) {
		strlcpy(path, "/quark-test-deep-cwd", sizeof(path));
		depth = 1;
	} else {
		if (mkdir("/tmp", 0755) == -1 && errno != EEXIST)
			err(1, "mkdir /tmp");
		strlcpy(path, "/tmp/quark-test-deep-cwd", sizeof(path));
		depth = 2;
	}
	for (i = 0; depth <= (int)nitems(dirs); depth++, i++) {
		/* A different name each time, to catch a wrong order */
		if (i != 0) {
			snprintf(name, sizeof(name), "/d%d", i);
			strlcat(path, name, sizeof(path));
		}
		if (mkdir(path, 0755) == -1 && errno != EEXIST)
			err(1, "mkdir %s", path);
		if ((dirs[i] = strdup(path)) == NULL)
			err(1, "strdup");
	}
	if (realpath(path, real) == NULL)
		err(1, "realpath");

	/* The child gets the working directory of the parent on fork */
	if ((old_cwd = open(".", O_RDONLY | O_DIRECTORY)) == -1)
		err(1, "open");
	if (chdir(path) == -1)
		err(1, "chdir");
	child = fork_exec_nop();
	if (fchdir(old_cwd) == -1)
		err(1, "fchdir");
	close(old_cwd);

	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_FORK);
	qp = qev->process;
	assert(qp != NULL);
	assert(qp->cwd != NULL);
	assert(!strcmp(qp->cwd, real));

	while (--i >= 0) {
		if (rmdir(dirs[i]) == -1)
			warn("rmdir %s", dirs[i]);
		free(dirs[i]);
	}

	quark_queue_close(&qq);

	return (0);
}

static int
t_id_change(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;
	uid_t				 id;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	id = 4242;
	child = fork_exec_nop1(0, id);
	qev = drain_for_pid(&qq, child);

	/* EXEC and EXIT must _not_ have been aggregated */
	assert(qev->events == (QUARK_EV_FORK | QUARK_EV_ID_CHANGE));
	assert(qev->id_change == (QUARK_ID_CHANGE_SETSID |
	    QUARK_ID_CHANGE_SETUID | QUARK_ID_CHANGE_SETGID));

	qp = qev->process;
	assert(qp != NULL);
	assert(qp->proc_uid == id);
	assert(qp->proc_gid == id);
	assert(qp->proc_suid == id);
	assert(qp->proc_sgid == id);
	assert(qp->proc_euid == id);
	assert(qp->proc_egid == id);
	/* make sure pgid and sid changed */
	assert((pid_t)qp->proc_pgid != getpgid(0));
	assert((pid_t)qp->proc_sid != getsid(0));

	quark_queue_close(&qq);

	return (0);
}

/* Make sure an exit comes from tgid, not tid */
static int
t_exit_tgid(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	pid_t				 pid;
	int				 i;

	/* More aggressive since we loop */
	qa->hold_time = 10;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/*
	 * The actual tid is not reliable, sometimes an EBPF event would come
	 * with tid==tgid, so try it a few times
	 */
	for (i = 0; i < 20; i++) {
		pid = fork_clone_and_exit();
		qev = drain_for_pid(&qq, pid);
		assert(qev->process != NULL);
		assert(qev->events & QUARK_EV_FORK);
		/*
		 * The exit is merged into the fork only if it is queued within
		 * the hold time, and a slow child (under valgrind, on a busy
		 * host) can miss it, so read until the exit of pid. An exit
		 * reported for the tid never comes, and drain_for_pid() fails.
		 */
		while (!(qev->events & QUARK_EV_EXIT)) {
			qev = drain_for_pid(&qq, pid);
			assert(qev->process != NULL);
		}
	}

	quark_queue_close(&qq);

	return (0);
}

static int
t_file(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_file		*qf;
	struct stat			 st;
	char				 path[] = "/tmp/quark-test.XXXXXX";
	int				 fd;
	u64				 before, after;

	qa->flags |= QQ_FILE;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	before = ns_clock();
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	after = ns_clock();
	assert(write(fd, "1", 1) == 1);
	assert(write(fd, "2", 1) == 1);
	assert(write(fd, "3", 1) == 1);
	assert(write(fd, "4", 1) == 1);
	assert(write(fd, "5", 1) == 1);

	if (unlink(path) == -1)
		err(1, "unlink");

	/*
	 * unlink(2) might change atime, so unlink before we fstat(2)
	 */
	if (fstat(fd, &st) == -1)
		err(1, "stat");

	close(fd);

	qev = drain_for_pid(&qq, getpid());
	assert(qev->events == QUARK_EV_FILE);
	assert(qev->time >= before);
	assert(qev->time <= after);
	qf = qev->file;
	assert(qf != NULL);
	assert(qf->op_mask & QUARK_FILE_OP_CREATE);
	assert(qf->op_mask & QUARK_FILE_OP_MODIFY);
	assert(qf->op_mask & QUARK_FILE_OP_REMOVE);
	assert(qf->inode == st.st_ino);
	assert(qf->atime == TS_TO_NS(st.st_atim));
	/*
	 * ctime is normalized, see
	 * inode_set_ctime_to_ts()->set_normalized_timespec64()
	 * TODO: Figure out how to make it match at some point.
	 */
	/* assert(qf->ctime == TS_TO_NS(st.st_ctim)); */
	assert(qf->ctime > 0);
	assert(qf->mtime == TS_TO_NS(st.st_mtim));
	assert(qf->mode == st.st_mode);
	assert(qf->uid == getuid());
	assert(qf->gid == getgid());

	quark_queue_close(&qq);

	return (0);
}

static void
assert_no_bpf_state(struct quark_queue *qq, const char *step)
{
	const char	*op;

	if ((op = bpf_queue_test_state_present(qq)) != NULL)
		errx(1, "state map entry leaked after %s (%s)", step, op);
}

static void
assert_file_path(const struct quark_file *qf, const char *want)
{
	if (qf->path == NULL)
		errx(1, "file event has no path, want %s", want);
	if (strcmp(qf->path, want) != 0)
		errx(1, "file event path is %s, want %s", qf->path, want);
}

static void
assert_sym_target(const struct quark_file *qf, const char *want)
{
	if (qf->sym_target == NULL || strcmp(qf->sym_target, want) != 0)
		errx(1, "file event sym_target is %s, want %s (path %s)",
		    qf->sym_target != NULL ? qf->sym_target : "NULL", want,
		    qf->path);
}

static const struct quark_file *
drain_file_event(struct quark_queue *qq, u64 inode, u32 op_mask,
    u32 change_mask, const char *path)
{
	const struct quark_event	*qev;
	const struct quark_file		*qf;

	qev = drain_for_pid(qq, getpid());
	assert(qev->events == QUARK_EV_FILE);
	qf = qev->file;
	assert(qf != NULL);
	assert(qf->inode == inode);
	if (qf->op_mask != op_mask)
		errx(1, "file event op_mask is 0x%x, want 0x%x (path %s)",
		    qf->op_mask, op_mask, qf->path);
	if (qf->change_mask != change_mask)
		errx(1, "file event change_mask is 0x%x, want 0x%x (path %s)",
		    qf->change_mask, change_mask, qf->path);
	assert_file_path(qf, path);

	return (qf);
}

/*
 * Operations on the same inode through different paths must not aggregate,
 * otherwise an operation on one path is reported under the path of its hard
 * link.
 */
static int
t_file_hardlink(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct stat			 st;
	char				 path[] = "/tmp/quark-test.XXXXXX";
	char				 link_path[sizeof(path) + 5];
	int				 fd, link_fd;

	qa->flags |= QQ_FILE;

	/*
	 * Create the file and its link before the probes are loaded, so that
	 * the queue sees only the open of the link below. On 4.18 the open of a
	 * link must not be a create; t_file_open_write checks it with the link
	 * made while the queue is open.
	 */
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	close(fd);
	if (snprintf(link_path, sizeof(link_path), "%s.link", path) >=
	    (int)sizeof(link_path))
		errx(1, "link_path too long");
	if (link(path, link_path) == -1)
		err(1, "link");

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((fd = open(path, O_WRONLY)) == -1)
		err(1, "open");
	if ((link_fd = open(link_path, O_WRONLY)) == -1)
		err(1, "open");

	/*
	 * Nothing is drained until all operations are queued, so each pair of
	 * consecutive operations has the chance to aggregate:
	 *   write(path)  -> write(link)   path to link
	 *   write(link)  -> write(path)   link to path
	 *   write(path)  -> unlink(link)  write, then remove through the link
	 * Without the path check all four merge into one event under the
	 * link path.
	 */
	assert(write(fd, "1", 1) == 1);
	assert(write(link_fd, "2", 1) == 1);
	assert(write(fd, "3", 1) == 1);
	close(fd);
	close(link_fd);
	if (unlink(link_path) == -1)
		err(1, "unlink");

	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, link_path);
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, link_path);

	if (unlink(path) == -1)
		err(1, "unlink");

	quark_queue_close(&qq);

	return (0);
}

/*
 * A failed unlink(2) must not leave stale probe state behind that hides a
 * subsequent rename(2) on the same thread.
 */
static int
t_file_bad_unlink_rename(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_file		*qf;
	char				 gone[] = "/tmp/quark-test-gone.XXXXXX";
	char				 path[] = "/tmp/quark-test.XXXXXX";
	char				 newpath[PATH_MAX];
	int				 fd;

	qa->flags |= QQ_FILE;

	/* Both files exist before we start watching */
	if ((fd = mkstemp(gone)) == -1)
		err(1, "mkstemp");
	close(fd);
	if (unlink(gone) == -1)
		err(1, "unlink");
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	close(fd);
	if (snprintf(newpath, sizeof(newpath), "%s.renamed", path) >=
	    (int)sizeof(newpath))
		errx(1, "snprintf");

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Fails with ENOENT before ever reaching vfs_unlink() */
	if (unlink(gone) != -1 || errno != ENOENT)
		err(1, "unlink %s", gone);

	if (rename(path, newpath) == -1)
		err(1, "rename");

	qev = drain_for_pid(&qq, getpid());
	assert(qev->events == QUARK_EV_FILE);
	qf = qev->file;
	assert(qf != NULL);
	assert(qf->op_mask & QUARK_FILE_OP_MOVE);
	assert(!strcmp(qf->path, newpath));
	assert(qf->old_path != NULL);
	assert(!strcmp(qf->old_path, path));

	quark_queue_close(&qq);

	if (unlink(newpath) == -1)
		err(1, "unlink");

	return (0);
}

/*
 * A rename is the one file event where the probe resolves two paths, the old
 * and the new name; check that both come out right and on the same file.
 */
static int
t_file_rename(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_file		*qf;
	struct stat			 st;
	char				 old_path[] = "/tmp/quark-test.XXXXXX";
	char				 new_path[sizeof(old_path) + 6];
	int				 fd;

	qa->flags |= QQ_FILE;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((fd = mkstemp(old_path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	close(fd);
	if (snprintf(new_path, sizeof(new_path), "%s.moved", old_path) >=
	    (int)sizeof(new_path))
		errx(1, "new_path too long");
	if (rename(old_path, new_path) == -1)
		err(1, "rename");

	/*
	 * A move never aggregates into an earlier operation on the file
	 * (quark_can_aggregate_file()), so the create comes first on its
	 * own; skip to the move.
	 */
	do {
		qev = drain_for_pid(&qq, getpid());
		assert(qev->events == QUARK_EV_FILE);
		qf = qev->file;
		assert(qf != NULL);
		assert(qf->inode == st.st_ino);
	} while (!(qf->op_mask & QUARK_FILE_OP_MOVE));
	assert(qf->path != NULL);
	assert(!strcmp(qf->path, new_path));
	assert(qf->old_path != NULL);
	assert(!strcmp(qf->old_path, old_path));

	if (unlink(new_path) == -1)
		err(1, "unlink");

	quark_queue_close(&qq);

	return (0);
}

static const struct quark_file *
drain_link_event(struct quark_queue *qq, u64 inode, const char *path,
    const char *old_path)
{
	const struct quark_file	*qf;

	qf = drain_file_event(qq, inode, QUARK_FILE_OP_LINK, 0, path);
	if (qf->old_path == NULL)
		errx(1, "link event has no old_path, want %s", old_path);
	if (old_path != NULL && strcmp(qf->old_path, old_path) != 0)
		errx(1, "link event old_path is %s, want %s", qf->old_path,
		    old_path);

	return (qf);
}

static void test_fs_tmpfs(struct test_fs *);

/*
 * link(2) and linkat(2) give a LINK event each, with the new name in path and
 * the linked file in old_path, and a symlink target only for a symlink. A
 * failed link gives nothing, leaves no probe state and does not hide a later
 * unlink(2) or rename(2). Without QQ_FE_LINK there is no event. A LINK never
 * aggregates, not even with the remove of its new name.
 *
 * The symlink is on a tmpfs, which keeps the target of a short symlink where
 * the probes read it on every kernel; not every filesystem does.
 */
static int
t_file_link(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_file		*qf;
	struct stat			 st;
	char				 path[] = "/tmp/quark-test.XXXXXX";
	char				 dir[] = "/tmp/quark-test-dir.XXXXXX";
	char				 link1[sizeof(path) + 6];
	char				 link2[sizeof(path) + 6];
	char				 moved[sizeof(path) + 6];
	char				 dirlink[sizeof(dir) + 5];
	char				 devlink[64];
	struct stat			 devst;
	struct test_fs			 fs;
	struct stat			 symst;
	char				 sym[sizeof(fs.dir) + 4];
	char				 symlink1[sizeof(fs.dir) + 9];
	char				 symmoved[sizeof(fs.dir) + 10];
	int				 fd, devfd, dev_target, have_fs;

	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	qa->file_events = QQ_FE_DEFAULT | QQ_FE_LINK;

	/* Created before the queue, so their creates don't show */
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	close(fd);
	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	if (snprintf(link1, sizeof(link1), "%s.link1", path) >=
	    (int)sizeof(link1) ||
	    snprintf(link2, sizeof(link2), "%s.link2", path) >=
	    (int)sizeof(link2) ||
	    snprintf(moved, sizeof(moved), "%s.moved", path) >=
	    (int)sizeof(moved) ||
	    snprintf(dirlink, sizeof(dirlink), "%s.link", dir) >=
	    (int)sizeof(dirlink))
		errx(1, "snprintf");
	/* test_fs_tmpfs() needs it for its mount */
	if ((have_fs = geteuid() == 0)) {
		test_fs_tmpfs(&fs);
		if (snprintf(sym, sizeof(sym), "%s/sym", fs.dir) >=
		    (int)sizeof(sym) ||
		    snprintf(symlink1, sizeof(symlink1), "%s/sym.link",
		    fs.dir) >= (int)sizeof(symlink1) ||
		    snprintf(symmoved, sizeof(symmoved), "%s/sym.moved",
		    fs.dir) >= (int)sizeof(symmoved))
			errx(1, "snprintf");
		if (symlink(path, sym) == -1)
			err(1, "symlink %s", sym);
		if (lstat(sym, &symst) == -1)
			err(1, "lstat %s", sym);
	} else
		warnx("%s: not root, skipping the symlink case", t->name);

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if (link(path, link1) == -1)
		err(1, "link");
	assert_no_bpf_state(&qq, "link");
	qf = drain_link_event(&qq, st.st_ino, link1, path);
	if (qf->sym_target != NULL)
		errx(1, "link of a regular file has a symlink target");

	/*
	 * On 4.18 link(2) raises fsnotify(FS_CREATE), which the create probe
	 * keys off: a read only open must not turn into a create. The next
	 * event must be the linkat(2).
	 */
	if ((fd = open(link1, O_RDONLY)) == -1)
		err(1, "open");
	close(fd);

	if (linkat(AT_FDCWD, path, AT_FDCWD, link2, 0) == -1)
		err(1, "linkat");
	assert_no_bpf_state(&qq, "linkat");
	drain_link_event(&qq, st.st_ino, link2, path);

	/* EEXIST, before vfs_link() */
	if (link(path, link1) != -1 || errno != EEXIST)
		err(1, "link %s", link1);
	assert_no_bpf_state(&qq, "failed link");
	/* EPERM from vfs_link(), a directory can't be linked */
	if (link(dir, dirlink) != -1 || errno != EPERM)
		err(1, "link %s", dir);
	assert_no_bpf_state(&qq, "failed vfs_link");

	/* Nothing from the failed links, and they hide nothing */
	if (unlink(link2) == -1)
		err(1, "unlink");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, link2);
	if (rename(link1, moved) == -1)
		err(1, "rename");
	qf = drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MOVE, 0, moved);
	assert(qf->old_path != NULL && !strcmp(qf->old_path, link1));
	if (unlink(moved) == -1)
		err(1, "unlink");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, moved);

	/*
	 * An open character device: i_link shares a union with i_cdev, the
	 * LINK and the REMOVE must not take that pointer for a symlink target.
	 * The link is in /dev, which can be a bind mount or read only.
	 */
	if ((devfd = open("/dev/null", O_RDONLY)) == -1)
		err(1, "open /dev/null");
	if (fstat(devfd, &devst) == -1)
		err(1, "fstat /dev/null");
	(void)snprintf(devlink, sizeof(devlink), "/dev/quark-test-null.%d",
	    getpid());
	if (link("/dev/null", devlink) == -1) {
		if (errno != EXDEV && errno != EROFS && errno != EPERM)
			err(1, "link %s", devlink);
		warn("%s: link %s, skipping the device case", t->name, devlink);
	} else {
		qf = drain_file_event(&qq, devst.st_ino, QUARK_FILE_OP_LINK, 0,
		    devlink);
		dev_target = qf->sym_target != NULL;
		if (unlink(devlink) == -1)
			err(1, "unlink %s", devlink);
		qf = drain_file_event(&qq, devst.st_ino, QUARK_FILE_OP_REMOVE, 0,
		    devlink);
		if (dev_target || qf->sym_target != NULL)
			errx(1, "link or remove of a device has a symlink "
			    "target");
	}
	close(devfd);

	/*
	 * Without AT_SYMLINK_FOLLOW linkat(2) links the symlink itself: the
	 * LINK, and the MOVE and the REMOVE of the new name, have its target.
	 */
	if (have_fs) {
		if (linkat(AT_FDCWD, sym, AT_FDCWD, symlink1, 0) == -1)
			err(1, "linkat %s", sym);
		assert_no_bpf_state(&qq, "symlink link");
		qf = drain_link_event(&qq, symst.st_ino, symlink1, sym);
		assert_sym_target(qf, path);
		if (rename(symlink1, symmoved) == -1)
			err(1, "rename %s", symlink1);
		qf = drain_file_event(&qq, symst.st_ino, QUARK_FILE_OP_MOVE, 0,
		    symmoved);
		assert_sym_target(qf, path);
		if (unlink(symmoved) == -1)
			err(1, "unlink %s", symmoved);
		qf = drain_file_event(&qq, symst.st_ino, QUARK_FILE_OP_REMOVE,
		    0, symmoved);
		assert_sym_target(qf, path);
	}

	quark_queue_close(&qq);

	/* Without the class, the remove is the first event */
	qa->file_events = QQ_FE_DEFAULT;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	if (link(path, link1) == -1)
		err(1, "link");
	if (unlink(link1) == -1)
		err(1, "unlink");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, link1);
	quark_queue_close(&qq);

	/*
	 * Without QQ_MIN_AGG: the remove of the new name right after the link
	 * has the same inode and path, but a LINK never aggregates.
	 */
	qa->flags &= ~QQ_MIN_AGG;
	qa->file_events = QQ_FE_DEFAULT | QQ_FE_LINK;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	if (link(path, link1) == -1)
		err(1, "link");
	if (unlink(link1) == -1)
		err(1, "unlink");
	drain_link_event(&qq, st.st_ino, link1, path);
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, link1);
	quark_queue_close(&qq);

	if (unlink(path) == -1)
		err(1, "unlink");
	if (rmdir(dir) == -1)
		err(1, "rmdir");
	if (have_fs)
		test_fs_close(&fs);

	return (0);
}

/*
 * A file made with O_TMPFILE has no name until linkat(2) gives it one, the
 * LINK event is the first event of the file.
 */
static int
t_file_tmpfile_link(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_file		*qf;
	struct stat			 st;
	char				 path[] = "/tmp/quark-test.XXXXXX";
	char				 fdpath[64];
	int				 fd;

	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	qa->file_events = QQ_FE_DEFAULT | QQ_FE_LINK;

	/* A free name for the link */
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	close(fd);
	if (unlink(path) == -1)
		err(1, "unlink");

	if ((fd = open("/tmp", O_TMPFILE | O_RDWR, 0600)) == -1) {
		if (errno == EOPNOTSUPP || errno == EISDIR) {
			warnx("%s: no O_TMPFILE on /tmp, skipping", t->name);
			return (0);
		}
		err(1, "open O_TMPFILE");
	}
	if (fstat(fd, &st) == -1)
		err(1, "fstat");

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* AT_EMPTY_PATH needs CAP_DAC_READ_SEARCH, else go through /proc */
	if (linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH) == -1) {
		if (errno != ENOENT)
			err(1, "linkat AT_EMPTY_PATH");
		(void)snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd);
		if (linkat(AT_FDCWD, fdpath, AT_FDCWD, path,
		    AT_SYMLINK_FOLLOW) == -1)
			err(1, "linkat %s", fdpath);
	}
	close(fd);
	assert_no_bpf_state(&qq, "tmpfile link");

	/* The old path is the name the kernel gave the tmpfile, d_tmpfile() */
	qf = drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_LINK, 0, path);
	(void)snprintf(fdpath, sizeof(fdpath), "/tmp/#%llu",
	    (unsigned long long)st.st_ino);
	if (qf->old_path == NULL || strcmp(qf->old_path, fdpath) != 0)
		errx(1, "tmpfile link old_path is %s, want %s",
		    qf->old_path ? qf->old_path : "NULL", fdpath);
	assert(qf->mode == st.st_mode);

	if (unlink(path) == -1)
		err(1, "unlink");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, path);

	quark_queue_close(&qq);

	return (0);
}

/*
 * An overlayfs on a private tmpfs. Its lower layer has "file", ten bytes made
 * before the mount, so it is in the lower layer only. "plain" is on the tmpfs,
 * outside the overlay: its REMOVE, test_overlay_sentinel(), must be the next
 * event after the one an operation on the overlay gives.
 */
struct test_overlay {
	struct test_fs	fs;
	char		merged[128];
	char		file[128];
	char		plain[128];
	ino_t		plain_ino;
};

/*
 * -1 if overlayfs can't be mounted here, the test skips. With
 * QUARK_TEST_OVERLAY_REQUIRED that is an error instead.
 */
static int
test_overlay_open(struct test_overlay *ov, const struct test *t)
{
	struct stat	 st;
	char		 lower[128], upper[128], work[128], lower_file[128];
	char		 opts[512];
	int		 fd, required;

	required = getenv("QUARK_TEST_OVERLAY_REQUIRED") != NULL;
	/* test_fs_tmpfs() needs it for its mounts */
	if (geteuid() != 0) {
		if (required)
			errx(1, "%s: required overlayfs needs root", t->name);
		warnx("%s: not root, skipping", t->name);
		return (-1);
	}
	test_fs_tmpfs(&ov->fs);
	if (snprintf(lower, sizeof(lower), "%s/lower", ov->fs.dir) >=
	    (int)sizeof(lower) ||
	    snprintf(upper, sizeof(upper), "%s/upper", ov->fs.dir) >=
	    (int)sizeof(upper) ||
	    snprintf(work, sizeof(work), "%s/work", ov->fs.dir) >=
	    (int)sizeof(work) ||
	    snprintf(ov->merged, sizeof(ov->merged), "%s/merged", ov->fs.dir) >=
	    (int)sizeof(ov->merged) ||
	    snprintf(lower_file, sizeof(lower_file), "%s/file", lower) >=
	    (int)sizeof(lower_file) ||
	    snprintf(ov->file, sizeof(ov->file), "%s/file", ov->merged) >=
	    (int)sizeof(ov->file) ||
	    snprintf(ov->plain, sizeof(ov->plain), "%s/plain", ov->fs.dir) >=
	    (int)sizeof(ov->plain) ||
	    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s",
	    lower, upper, work) >= (int)sizeof(opts))
		errx(1, "snprintf");
	if (mkdir(lower, 0755) == -1 || mkdir(upper, 0755) == -1 ||
	    mkdir(work, 0755) == -1 || mkdir(ov->merged, 0755) == -1)
		err(1, "mkdir");
	if ((fd = open(lower_file, O_CREAT | O_EXCL | O_WRONLY, 0644)) == -1)
		err(1, "open %s", lower_file);
	if (write(fd, "0123456789", 10) != 10)
		err(1, "write %s", lower_file);
	close(fd);
	if ((fd = open(ov->plain, O_CREAT | O_EXCL | O_WRONLY, 0644)) == -1)
		err(1, "open %s", ov->plain);
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	ov->plain_ino = st.st_ino;
	close(fd);
	if (mount("overlay", ov->merged, "overlay", 0, opts) == -1) {
		if (errno != ENODEV && errno != EINVAL && errno != EPERM)
			err(1, "mount overlay");
		if (required)
			err(1, "%s: required overlayfs mount", t->name);
		warn("%s: mount overlay, skipping", t->name);
		test_fs_close(&ov->fs);
		return (-1);
	}

	return (0);
}

static void
test_overlay_sentinel(struct quark_queue *qq, struct test_overlay *ov)
{
	if (unlink(ov->plain) == -1)
		err(1, "unlink %s", ov->plain);
	drain_file_event(qq, ov->plain_ino, QUARK_FILE_OP_REMOVE, 0, ov->plain);
}

static void
test_overlay_close(struct test_overlay *ov)
{
	if (umount(ov->merged) == -1)
		err(1, "umount overlay");
	test_fs_close(&ov->fs);
}

/*
 * A link on overlayfs of a file of the lower layer copies the file up and
 * links in the upper layer, a vfs_link inside the first one. It gives one LINK
 * with both paths in the overlay mount.
 */
static int
t_file_link_overlay(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_file		*qf;
	struct test_overlay		 ov;
	char				 linked[sizeof(ov.merged) + 8];

	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	qa->file_events = QQ_FE_DEFAULT | QQ_FE_LINK;

	if (test_overlay_open(&ov, t) == -1)
		return (0);
	if (snprintf(linked, sizeof(linked), "%s/linked", ov.merged) >=
	    (int)sizeof(linked))
		errx(1, "snprintf");
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if (link(ov.file, linked) == -1)
		err(1, "link %s", ov.file);
	assert_no_bpf_state(&qq, "overlay link");
	qev = drain_for_pid(&qq, getpid());
	if (qev->events != QUARK_EV_FILE || (qf = qev->file) == NULL ||
	    qf->op_mask != QUARK_FILE_OP_LINK)
		errx(1, "overlay link: not a LINK event");
	assert_file_path(qf, linked);
	if (qf->old_path == NULL || strcmp(qf->old_path, ov.file) != 0)
		errx(1, "overlay link old_path is %s, want %s",
		    qf->old_path ? qf->old_path : "NULL", ov.file);
	test_overlay_sentinel(&qq, &ov);

	quark_queue_close(&qq);
	test_overlay_close(&ov);

	return (0);
}

#define FE_SAW_WRITE1	(1 << 0)	/* write(2), size 1 */
#define FE_SAW_TRUNCATE0 (1 << 1)	/* ftruncate(2), size 0 */
#define FE_SAW_CHMOD	(1 << 2)
#define FE_SAW_CHOWN	(1 << 3)
#define FE_SAW_CREATE	(1 << 4)
#define FE_SAW_OPEN_WRITE (1 << 5)
#define FE_SAW_WRITE2	(1 << 6)	/* writev(2), size 2 */
#define FE_SAW_LINK	(1 << 7)
#define FE_SAW_TRUNCATE3 (1 << 8)	/* truncate(2), size 3 */
#define FE_SAW_WRITE	(FE_SAW_WRITE1|FE_SAW_WRITE2)
#define FE_SAW_TRUNCATE	(FE_SAW_TRUNCATE0|FE_SAW_TRUNCATE3)

/*
 * Create a file, run one write, writev, ftruncate, truncate by path, chmod,
 * chown, open for write and hard link on it, then remove it. Return which
 * operations gave an event, as a mask of FE_SAW_*. With QQ_MIN_AGG every probe
 * event is a quark event of its own, and the size tells the write (one byte),
 * the writev (two bytes), the ftruncate (zero bytes) and the truncate (three
 * bytes) apart, so that each probe must send its own event.
 */
static int
file_events_mask_run(struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_file		*qf;
	struct stat			 st;
	struct iovec			 iov;
	char				 path[] = "/tmp/quark-test.XXXXXX";
	char				 lpath[PATH_MAX];
	int				 fd, fd2, saw, want;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	/* Every kernel we test has a link hook, so no class is cleared */
	want = qa->file_events != 0 ? qa->file_events : QQ_FE_DEFAULT;
	if (qq.file_events != want)
		errx(1, "queue file_events 0x%x, want 0x%x", qq.file_events,
		    want);

	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	assert(write(fd, "1", 1) == 1);
	iov.iov_base = "2";
	iov.iov_len = 1;
	assert(writev(fd, &iov, 1) == 1);
	if (ftruncate(fd, 0) == -1)
		err(1, "ftruncate");
	if (truncate(path, 3) == -1)
		err(1, "truncate");
	if (fchmod(fd, 0640) == -1)
		err(1, "fchmod");
	if (fchown(fd, getuid(), getgid()) == -1)
		err(1, "fchown");
	if ((fd2 = open(path, O_WRONLY)) == -1)
		err(1, "open");
	close(fd2);
	/* The remove of the link is the first REMOVE, after all the others */
	snprintf(lpath, sizeof(lpath), "%s.link", path);
	if (link(path, lpath) == -1)
		err(1, "link");
	if (unlink(lpath) == -1)
		err(1, "unlink");
	close(fd);
	if (unlink(path) == -1)
		err(1, "unlink");

	saw = 0;
	for (;;) {
		qev = drain_for_pid(&qq, getpid());
		if (qev->events != QUARK_EV_FILE)
			continue;
		qf = qev->file;
		assert(qf != NULL);
		if (qf->inode != st.st_ino)
			continue;
		if (qf->op_mask == QUARK_FILE_OP_REMOVE)
			break;
		if (qf->op_mask == QUARK_FILE_OP_CREATE) {
			saw |= FE_SAW_CREATE;
			continue;
		}
		if (qf->op_mask == QUARK_FILE_OP_LINK) {
			saw |= FE_SAW_LINK;
			continue;
		}
		if (qf->op_mask != QUARK_FILE_OP_MODIFY)
			errx(1, "unexpected file op_mask 0x%x", qf->op_mask);
		switch (qf->change_mask) {
		case QUARK_FILE_CH_CONTENT:
			switch (qf->size) {
			case 0:
				saw |= FE_SAW_TRUNCATE0;
				break;
			case 1:
				saw |= FE_SAW_WRITE1;
				break;
			case 2:
				saw |= FE_SAW_WRITE2;
				break;
			case 3:
				saw |= FE_SAW_TRUNCATE3;
				break;
			default:
				errx(1, "unexpected file size %llu", qf->size);
			}
			break;
		case QUARK_FILE_CH_PERMS:
			saw |= FE_SAW_CHMOD;
			break;
		case QUARK_FILE_CH_OWNER:
			saw |= FE_SAW_CHOWN;
			break;
		case QUARK_FILE_CH_OPEN_WRITE:
			saw |= FE_SAW_OPEN_WRITE;
			break;
		default:
			errx(1, "unexpected file change_mask 0x%x",
			    qf->change_mask);
		}
	}

	quark_queue_close(&qq);

	return (saw);
}

/*
 * Each file event class alone collects only its own modify events, and
 * file_events is rejected when it can't be honoured.
 */
static int
t_file_events_mask(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue_attr	 bad;
	struct quark_queue	 qq;
	struct quark_ruleset	 ruleset;
	int			 i, kprobe, saw;
	struct {
		int	fe;
		int	want;
	} cases[] = {
		{ 0,			FE_SAW_WRITE | FE_SAW_TRUNCATE |
					FE_SAW_CHMOD | FE_SAW_CHOWN },
		{ QQ_FE_DEFAULT,	FE_SAW_WRITE | FE_SAW_TRUNCATE |
					FE_SAW_CHMOD | FE_SAW_CHOWN },
		{ QQ_FE_WRITE,		FE_SAW_WRITE },
		{ QQ_FE_TRUNCATE,	FE_SAW_TRUNCATE },
		{ QQ_FE_CHMOD,		FE_SAW_CHMOD },
		{ QQ_FE_CHOWN,		FE_SAW_CHOWN },
		{ QQ_FE_OPEN_WRITE,	FE_SAW_OPEN_WRITE },
		{ QQ_FE_LINK,		FE_SAW_LINK },
		{ QQ_FE_TRUNCATE | QQ_FE_CHMOD | QQ_FE_CHOWN,
					FE_SAW_TRUNCATE | FE_SAW_CHMOD |
					FE_SAW_CHOWN },
		{ QQ_FE_DRIFT,		FE_SAW_TRUNCATE | FE_SAW_CHMOD |
					FE_SAW_CHOWN | FE_SAW_OPEN_WRITE |
					FE_SAW_LINK },
		{ QQ_FE_ALL,		FE_SAW_WRITE | FE_SAW_TRUNCATE |
					FE_SAW_CHMOD | FE_SAW_CHOWN |
					FE_SAW_OPEN_WRITE | FE_SAW_LINK },
	};

	qa->flags |= QQ_FILE;

	/* Unknown class */
	bad = *qa;
	bad.file_events = ~QQ_FE_ALL;
	if (quark_queue_open(&qq, &bad) != -1 || errno != EINVAL)
		errx(1, "unknown file_events class not rejected");
	/* Classes without file events */
	bad = *qa;
	bad.flags &= ~QQ_FILE;
	bad.file_events = QQ_FE_WRITE;
	if (quark_queue_open(&qq, &bad) != -1 || errno != EINVAL)
		errx(1, "file_events without QQ_FILE not rejected");
	/* No file events, no class */
	bad.file_events = 0;
	if (quark_queue_open(&qq, &bad) != 0)
		err(1, "quark_queue_open without QQ_FILE");
	if (qq.file_events != 0)
		errx(1, "queue without QQ_FILE has file_events 0x%x",
		    qq.file_events);
	quark_queue_close(&qq);
	/* Classes on a backend without file events */
	bad = *qa;
	bad.flags &= ~QQ_EBPF;
	bad.flags |= QQ_KPROBE;
	bad.file_events = QQ_FE_WRITE;
	if (quark_queue_open(&qq, &bad) != -1 || errno != EINVAL)
		errx(1, "file_events with QQ_KPROBE not rejected");
	/*
	 * A file.exec_change rule, in any rule of the ruleset, matches a chmod:
	 * it needs QQ_FE_CHMOD, and opens with it.
	 */
	bad = *qa;
	bad.file_events = QQ_FE_WRITE | QQ_FE_TRUNCATE | QQ_FE_CHOWN;
	ruleset_from_string(&ruleset,
	    "pass on process.pid 1\n"
	    "drop on file.path /tmp/* file.exec_change\n");
	bad.ruleset = &ruleset;
	if (quark_queue_open(&qq, &bad) != -1 || errno != EINVAL)
		errx(1, "file.exec_change rule without QQ_FE_CHMOD not "
		    "rejected");
	bad.file_events |= QQ_FE_CHMOD;
	if (quark_queue_open(&qq, &bad) != 0)
		err(1, "file.exec_change rule with QQ_FE_CHMOD");
	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	/*
	 * Run the cases with fentry, then with the kprobe fallback, unless
	 * QUARK_BPF_KPROBE already selects it. Create and remove are always
	 * collected.
	 */
	qa->flags |= QQ_MIN_AGG;
	for (kprobe = 0; kprobe < 2; kprobe++) {
		if (kprobe) {
			if (getenv("QUARK_BPF_KPROBE") != NULL)
				break;
			if (setenv("QUARK_BPF_KPROBE", "1", 1) == -1)
				err(1, "setenv");
		}
		for (i = 0; i < (int)nitems(cases); i++) {
			qa->file_events = cases[i].fe;
			saw = file_events_mask_run(qa);
			if (saw != (cases[i].want | FE_SAW_CREATE))
				errx(1, "file_events 0x%x%s: saw 0x%x, want 0x%x",
				    cases[i].fe, kprobe ? " (kprobe)" : "", saw,
				    cases[i].want | FE_SAW_CREATE);
		}
		if (kprobe && unsetenv("QUARK_BPF_KPROBE") == -1)
			err(1, "unsetenv");
	}

	return (0);
}

static void
file_open_write_run(struct quark_queue_attr *qa, int fe)
{
	struct quark_queue	 qq;
	struct stat		 st, new_st, memfd_st;
	char			 dir[] = "/tmp/quark-test.XXXXXX";
	char			 path[PATH_MAX], fifo[PATH_MAX], sub[PATH_MAX];
	char			 new_path[PATH_MAX], sub2[PATH_MAX], link_path[PATH_MAX];
	char			 link2_path[PATH_MAX], memfd_path[PATH_MAX];
	int			 fd, i, nopen;
#ifndef NO_MEMFD
	char			 proc_path[64];
	int			 mfd;
#endif
	int			 wflags[] = {
		O_WRONLY,
		O_RDWR,
		O_WRONLY | O_APPEND,
		O_WRONLY | O_CREAT,	/* the file exists, nothing is created */
	};

	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	if (snprintf(path, sizeof(path), "%s/file", dir) >= (int)sizeof(path) ||
	    snprintf(fifo, sizeof(fifo), "%s/fifo", dir) >= (int)sizeof(fifo) ||
	    snprintf(sub, sizeof(sub), "%s/dir", dir) >= (int)sizeof(sub) ||
	    snprintf(new_path, sizeof(new_path), "%s/new", dir) >=
	    (int)sizeof(new_path) ||
	    snprintf(sub2, sizeof(sub2), "%s/dir2", dir) >= (int)sizeof(sub2) ||
	    snprintf(link_path, sizeof(link_path), "%s/link", dir) >=
	    (int)sizeof(link_path) ||
	    snprintf(link2_path, sizeof(link2_path), "%s/link2", dir) >=
	    (int)sizeof(link2_path) ||
	    snprintf(memfd_path, sizeof(memfd_path), "%s/memfd:file", dir) >=
	    (int)sizeof(memfd_path))
		errx(1, "path too long");

	/* Make what exists before the queue is opened */
	if ((fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644)) == -1)
		err(1, "open %s", path);
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	close(fd);
	/* A regular file named like a memfd */
	if ((fd = open(memfd_path, O_CREAT | O_EXCL | O_WRONLY, 0644)) == -1)
		err(1, "open %s", memfd_path);
	if (fstat(fd, &memfd_st) == -1)
		err(1, "fstat");
	close(fd);
	if (mkfifo(fifo, 0644) == -1)
		err(1, "mkfifo");
	if (mkdir(sub, 0755) == -1)
		err(1, "mkdir");

	qa->file_events = fe;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	for (i = 0; i < (int)nitems(wflags); i++) {
		if ((fd = open(path, wflags[i], 0644)) == -1)
			err(1, "open %s 0x%x", path, wflags[i]);
		close(fd);
	}
	nopen = i;
	/*
	 * A create of something else in this thread, then an open of the
	 * existing file: not a create. On 4.18 both raise fsnotify(FS_CREATE)
	 * before the open, link(2) with the inode of the file itself.
	 */
	if (mkdir(sub2, 0755) == -1)
		err(1, "mkdir");
	if ((fd = open(path, O_WRONLY)) == -1)
		err(1, "open %s", path);
	close(fd);
	nopen++;
	if (link(path, link_path) == -1)
		err(1, "link");
	if ((fd = open(path, O_WRONLY)) == -1)
		err(1, "open %s", path);
	close(fd);
	nopen++;
	/*
	 * The open of the new name right after link(2): on 4.18 the inode
	 * matches the FS_CREATE of the link, which the open must not see.
	 */
	if (link(path, link2_path) == -1)
		err(1, "link");
	if ((fd = open(link2_path, O_WRONLY)) == -1)
		err(1, "open %s", link2_path);
	close(fd);
	/* A regular file named memfd:file is not a memfd */
	if ((fd = open(memfd_path, O_WRONLY)) == -1)
		err(1, "open %s", memfd_path);
	close(fd);
#ifndef NO_MEMFD
	/* A memfd reopened for write is not a regular file open */
	if ((mfd = memfd_create("quark-test-open-write", 0)) == -1)
		err(1, "memfd_create");
	(void)snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", mfd);
	if ((fd = open(proc_path, O_RDWR)) == -1)
		err(1, "open %s", proc_path);
	close(fd);
	close(mfd);
#endif
	/* Read only */
	if ((fd = open(path, O_RDONLY)) == -1)
		err(1, "open %s", path);
	close(fd);
	/* A directory, which can't be opened for write */
	if ((fd = open(sub, O_RDONLY | O_DIRECTORY)) == -1)
		err(1, "open %s", sub);
	close(fd);
	if (open(sub, O_WRONLY) != -1 || errno != EISDIR)
		errx(1, "open of a directory for write did not fail");
	/* A FIFO, O_RDWR does not block */
	if ((fd = open(fifo, O_RDWR)) == -1)
		err(1, "open %s", fifo);
	close(fd);
	/* O_TMPFILE makes a new file without a name: no open for write */
	if ((fd = open(dir, O_TMPFILE | O_RDWR, 0600)) != -1)
		close(fd);
	else if (errno == EOPNOTSUPP || errno == EISDIR || errno == EINVAL)
		warn("open O_TMPFILE, skipping it");
	else
		err(1, "open %s O_TMPFILE", dir);
	/*
	 * Created by the open, gives the create only. Its remove, which is
	 * always reported, ends the sequence.
	 */
	if ((fd = open(new_path, O_CREAT | O_EXCL | O_RDWR, 0644)) == -1)
		err(1, "open %s", new_path);
	if (fstat(fd, &new_st) == -1)
		err(1, "fstat");
	close(fd);
	if (unlink(new_path) == -1)
		err(1, "unlink");

	if (fe & QQ_FE_OPEN_WRITE) {
		for (i = 0; i < nopen; i++)
			drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
			    QUARK_FILE_CH_OPEN_WRITE, path);
		drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
		    QUARK_FILE_CH_OPEN_WRITE, link2_path);
		drain_file_event(&qq, memfd_st.st_ino, QUARK_FILE_OP_MODIFY,
		    QUARK_FILE_CH_OPEN_WRITE, memfd_path);
	}
	drain_file_event(&qq, new_st.st_ino, QUARK_FILE_OP_CREATE, 0, new_path);
	drain_file_event(&qq, new_st.st_ino, QUARK_FILE_OP_REMOVE, 0, new_path);

	quark_queue_close(&qq);

	if (unlink(path) == -1 || unlink(link_path) == -1 ||
	    unlink(link2_path) == -1 || unlink(memfd_path) == -1 ||
	    unlink(fifo) == -1 || rmdir(sub) == -1 || rmdir(sub2) == -1 ||
	    rmdir(dir) == -1)
		err(1, "cleanup");
}

/*
 * An open of an existing regular file for write gives MODIFY with
 * QUARK_FILE_CH_OPEN_WRITE, and only with QQ_FE_OPEN_WRITE, also after a
 * mkdir(2) or link(2) in the same thread, of the new name of a link, and of a
 * file named memfd:file. A read only open, an open that creates the file, an
 * O_TMPFILE open, a memfd, a directory and a FIFO give none.
 */
static int
t_file_open_write(const struct test *t, struct quark_queue_attr *qa)
{
	qa->flags |= QQ_FILE | QQ_MIN_AGG;

	file_open_write_run(qa, QQ_FE_OPEN_WRITE);
	file_open_write_run(qa, QQ_FE_DEFAULT);

	return (0);
}

/*
 * open_by_handle_at(2) opens through do_file_open_root(), not through
 * do_filp_open(), and has a probe of its own. It needs CAP_DAC_READ_SEARCH
 * and a filesystem that exports file handles.
 */
static int
t_file_open_by_handle(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct stat		 st, sst;
	struct {
		struct file_handle	fh;
		unsigned char		f_handle[MAX_HANDLE_SZ];
	} h;
	char			 path[] = "/tmp/quark-test.XXXXXX";
	char			 sentinel[sizeof(path)];
	int			 fd, mount_fd, mount_id, i;
	int			 fes[] = { QQ_FE_OPEN_WRITE, QQ_FE_DEFAULT };

	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	close(fd);

	memset(&h, 0, sizeof(h));
	h.fh.handle_bytes = MAX_HANDLE_SZ;
	if (name_to_handle_at(AT_FDCWD, path, &h.fh, &mount_id, 0) == -1) {
		if (errno != EOPNOTSUPP && errno != ENOSYS)
			err(1, "name_to_handle_at");
		warn("%s: no file handles on this filesystem, skipping",
		    __func__);
		(void)unlink(path);
		return (0);
	}
	if ((mount_fd = open("/tmp", O_RDONLY | O_DIRECTORY)) == -1)
		err(1, "open /tmp");
	/* Without CAP_DAC_READ_SEARCH, as in some containers */
	if ((fd = open_by_handle_at(mount_fd, &h.fh, O_RDONLY)) == -1) {
		if (errno != EPERM)
			err(1, "open_by_handle_at");
		warn("%s: skipping", __func__);
		close(mount_fd);
		(void)unlink(path);
		return (0);
	}
	close(fd);

	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	for (i = 0; i < (int)nitems(fes); i++) {
		qa->file_events = fes[i];
		if (quark_queue_open(&qq, qa) != 0)
			err(1, "quark_queue_open");

		if ((fd = open_by_handle_at(mount_fd, &h.fh, O_WRONLY)) == -1)
			err(1, "open_by_handle_at O_WRONLY");
		close(fd);
		if ((fd = open_by_handle_at(mount_fd, &h.fh, O_RDONLY)) == -1)
			err(1, "open_by_handle_at O_RDONLY");
		close(fd);
		/* A file made and removed, always reported, ends the sequence */
		strlcpy(sentinel, "/tmp/quark-test.XXXXXX", sizeof(sentinel));
		if ((fd = mkstemp(sentinel)) == -1)
			err(1, "mkstemp");
		if (fstat(fd, &sst) == -1)
			err(1, "fstat");
		close(fd);
		if (unlink(sentinel) == -1)
			err(1, "unlink");

		if (fes[i] & QQ_FE_OPEN_WRITE)
			drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
			    QUARK_FILE_CH_OPEN_WRITE, path);
		drain_file_event(&qq, sst.st_ino, QUARK_FILE_OP_CREATE, 0,
		    sentinel);
		drain_file_event(&qq, sst.st_ino, QUARK_FILE_OP_REMOVE, 0,
		    sentinel);

		quark_queue_close(&qq);
	}

	close(mount_fd);
	if (unlink(path) == -1)
		err(1, "unlink");

	return (0);
}

/*
 * Each way to truncate an existing file gives exactly one MODIFY + CONTENT
 * event with the size after the truncate. truncate(2) reaches do_truncate()
 * without a file, the vfs_truncate() probe reports it. The other three pass
 * a file to do_truncate() and must not pass vfs_truncate().
 */
static int
t_file_truncate(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_file		*qf;
	struct stat			 st;
	struct rlimit			 rl, orig_rl;
	void				(*old_xfsz)(int);
	char				 path[] = "/tmp/quark-test.XXXXXX";
	int				 fd, fd2;

	/* No write events, the refills below must not count */
	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	qa->file_events = QQ_FE_TRUNCATE;

	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	assert(write(fd, "0123456789", 10) == 10);

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* truncate(2) by path */
	if (truncate(path, 7) == -1)
		err(1, "truncate");
	qf = drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	if (qf->size != 7)
		errx(1, "truncate: size is %llu, want 7",
		    (unsigned long long)qf->size);

	/* ftruncate(2) */
	if (ftruncate(fd, 5) == -1)
		err(1, "ftruncate");
	qf = drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	if (qf->size != 5)
		errx(1, "ftruncate: size is %llu, want 5",
		    (unsigned long long)qf->size);

	/* open(2) with O_WRONLY|O_TRUNC */
	if ((fd2 = open(path, O_WRONLY | O_TRUNC)) == -1)
		err(1, "open O_WRONLY|O_TRUNC");
	close(fd2);
	qf = drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	if (qf->size != 0)
		errx(1, "O_WRONLY|O_TRUNC: size is %llu, want 0",
		    (unsigned long long)qf->size);

	/* open(2) with O_RDONLY|O_TRUNC, Linux truncates too */
	assert(pwrite(fd, "012", 3, 0) == 3);
	if ((fd2 = open(path, O_RDONLY | O_TRUNC)) == -1)
		err(1, "open O_RDONLY|O_TRUNC");
	close(fd2);
	qf = drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	if (qf->size != 0)
		errx(1, "O_RDONLY|O_TRUNC: size is %llu, want 0",
		    (unsigned long long)qf->size);

	/*
	 * A failed truncate(2) gives nothing. Growing the file past
	 * RLIMIT_FSIZE fails with EFBIG inside do_truncate().
	 */
	if (getrlimit(RLIMIT_FSIZE, &orig_rl) == -1)
		err(1, "getrlimit");
	rl = orig_rl;
	rl.rlim_cur = 1;
	if (setrlimit(RLIMIT_FSIZE, &rl) == -1)
		err(1, "setrlimit");
	old_xfsz = signal(SIGXFSZ, SIG_IGN);
	if (truncate(path, 4096) != -1 || errno != EFBIG)
		err(1, "truncate past RLIMIT_FSIZE");
	signal(SIGXFSZ, old_xfsz);
	if (setrlimit(RLIMIT_FSIZE, &orig_rl) == -1)
		err(1, "setrlimit");

	/* Nothing else may come before the remove */
	close(fd);
	if (unlink(path) == -1)
		err(1, "unlink");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, path);

	quark_queue_close(&qq);

	return (0);
}

/*
 * truncate(2) of a file of the lower layer of an overlayfs copies it up and
 * changes the size in the upper layer through notify_change(), inside the
 * vfs_truncate() of the overlay. It gives one MODIFY + CONTENT with the path
 * in the overlay mount.
 */
static int
t_file_truncate_overlay(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_file		*qf;
	struct test_overlay		 ov;

	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	qa->file_events = QQ_FE_TRUNCATE;

	if (test_overlay_open(&ov, t) == -1)
		return (0);
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if (truncate(ov.file, 3) == -1)
		err(1, "truncate %s", ov.file);
	assert_no_bpf_state(&qq, "overlay truncate");
	qev = drain_for_pid(&qq, getpid());
	if (qev->events != QUARK_EV_FILE || (qf = qev->file) == NULL ||
	    qf->op_mask != QUARK_FILE_OP_MODIFY ||
	    qf->change_mask != QUARK_FILE_CH_CONTENT)
		errx(1, "overlay truncate: not a MODIFY + CONTENT event");
	assert_file_path(qf, ov.file);
	if (qf->size != 3)
		errx(1, "overlay truncate size %llu, want 3", qf->size);
	test_overlay_sentinel(&qq, &ov);

	quark_queue_close(&qq);
	test_overlay_close(&ov);

	return (0);
}

static int
t_bypass(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct timespec			 start, now;
	u64				 wanted;
	const struct ebpf_event_header	*eh;

	qa->flags &= ~QQ_ENTRY_LEADER;
	qa->flags |= QQ_BYPASS;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	(void)fork_exec_nop();
	wanted =
	    EBPF_EVENT_PROCESS_FORK |
	    EBPF_EVENT_PROCESS_EXEC |
	    EBPF_EVENT_PROCESS_EXIT;

	if (clock_gettime(CLOCK_MONOTONIC, &start) == -1)
		err(1, "clock_gettime");
	for (now = start; wanted != 0; (void)clock_gettime(CLOCK_MONOTONIC, &now)) {
		if ((now.tv_sec - start.tv_sec) >= 5) {
			errno = ETIME;
			err(1, "bypass");
		}
		qev = drain_for_pid(&qq, -1);
		assert(qev->events == QUARK_EV_BYPASS);
		assert(qev->bypass != NULL);
		eh = qev->bypass;
		wanted &= ~eh->type;
	}

	quark_queue_close(&qq);

	return (0);
}

/* Only FILE_ACCESS may use this queue's shared open hook. */
static const struct quark_event *
drain_file_access_pid(struct quark_queue *qq, pid_t pid)
{
	const struct quark_event *qev;

	for (;;) {
		qev = drain_for_pid(qq, pid);
		assert(!(qev->events & QUARK_EV_FILE));
		if (qev->events & QUARK_EV_FILE_ACCESS)
			return (qev);
	}
}

static const struct quark_event *
drain_file_access(struct quark_queue *qq)
{
	return (drain_file_access_pid(qq, getpid()));
}

static void
assert_next_access_path(struct quark_queue *qq, const char *path)
{
	const struct quark_event *qev = drain_file_access(qq);

	assert(qev->file_access != NULL);
	if (strcmp(qev->file_access->path, path))
		errx(1, "expected access %s, got %s", path, qev->file_access->path);
}

/* Keep a single trigger process for tests that later exercise dedup. */
static int
file_access_in_child(struct quark_queue *qq)
{
	pid_t child;
	int status;

	assert((child = fork()) != -1);
	if (child == 0)
		return (0);
	assert(waitpid(child, &status, 0) == child);
	quark_queue_close(qq);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return (1);
}

static void
file_access_child_done(struct quark_queue *qq, int before_nfd)
{
	quark_queue_close(qq);
	if (num_open_fd() != before_nfd) {
		dump_open_fd(stderr);
		errx(1, "file access child leaked descriptors");
	}
	_exit(0);
}

static void
file_access_open(const char *path, int flags)
{
	int fd = open(path, flags, 0600);

	if (fd == -1)
		err(1, "open %s", path);
	assert(close(fd) == 0);
}

static int
t_file_access(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	const struct quark_file_access *access;
	struct stat st;
	char leaf[PATH_MAX], parent[PATH_MAX], path[PATH_MAX], sentinel[PATH_MAX];
	char plain[PATH_MAX], target[PATH_MAX];
	int before_nfd, i;
	const char *dirs[] = { "anchor", "roles", "roles/secret", "both",
	    "visible", "anchor/a", "anchor/a/b", "anchor/a/b/c" };

	test_fs_tmpfs(&fs);
	for (i = 0; i < (int)nitems(dirs); i++) {
		snprintf(path, sizeof(path), "%s/%s", fs.dir, dirs[i]);
		assert(mkdir(path, 0700) == 0);
	}
	snprintf(leaf, sizeof(leaf), "%s/secret", fs.dir);
	snprintf(parent, sizeof(parent), "%s/anchor/plain", fs.dir);
	snprintf(plain, sizeof(plain), "%s/plain", fs.dir);
	snprintf(target, sizeof(target), "%s/visible/secret", fs.dir);
	file_access_open(target, O_CREAT | O_WRONLY);
	before_nfd = num_open_fd();
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(!quark_queue_file_access_name_add(&qq, "secret",
	    QUARK_FILE_ACCESS_NAME_LEAF));
	assert(!quark_queue_file_access_name_add(&qq, "anchor",
	    QUARK_FILE_ACCESS_NAME_PARENT));
	assert(!quark_queue_file_access_name_add(&qq, "both",
	    QUARK_FILE_ACCESS_NAME_PARENT));
	if (file_access_in_child(&qq)) {
		test_fs_close(&fs);
		return (0);
	}

	file_access_open(leaf, O_CREAT | O_WRONLY | O_TRUNC);
	assert(stat(leaf, &st) == 0);
	access = drain_file_access(&qq)->file_access;
	assert(!strcmp(access->path, leaf));
	assert(access->inode == st.st_ino && access->mode == st.st_mode);
	assert(access->uid == st.st_uid && access->gid == st.st_gid);
	assert((access->open_flags & O_ACCMODE) == O_WRONLY);
	assert((access->open_flags & (O_CREAT | O_TRUNC)) == (O_CREAT | O_TRUNC));
	file_access_open(plain, O_CREAT | O_WRONLY); /* No anchor. */
	file_access_open(parent, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, parent);

	snprintf(path, sizeof(path), "%s/anchor/link", fs.dir);
	assert(symlink("target", path) == 0);
	file_access_open(path, O_PATH | O_NOFOLLOW);
	access = drain_file_access(&qq)->file_access;
	assert(!strcmp(access->path, path) && S_ISLNK(access->mode));
	assert(access->sym_target && !strcmp(access->sym_target, "target"));
	snprintf(path, sizeof(path), "%s/anchor/chardev", fs.dir);
	assert(mknod(path, S_IFCHR | 0600, makedev(1, 3)) == 0);
	file_access_open(path, O_PATH);
	access = drain_file_access(&qq)->file_access;
	assert(!strcmp(access->path, path) && S_ISCHR(access->mode));
	assert(access->sym_target == NULL);

	/* Three source ancestors match; a fourth does not. */
	snprintf(path, sizeof(path), "%s/anchor/a/b/deep", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, path);
	snprintf(path, sizeof(path), "%s/anchor/a/b/c/too-deep", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	snprintf(sentinel, sizeof(sentinel), "%s/anchor/depth-check", fs.dir);
	file_access_open(sentinel, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, sentinel);

	/* LEAF does not match a directory; PARENT does not match a leaf. */
	snprintf(path, sizeof(path), "%s/roles/secret/hidden", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	snprintf(path, sizeof(path), "%s/roles/anchor", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	snprintf(sentinel, sizeof(sentinel), "%s/anchor/role-check", fs.dir);
	file_access_open(sentinel, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, sentinel);

	snprintf(path, sizeof(path), "%s/both/first", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, path);
	assert(!quark_queue_file_access_name_add(&qq, "both",
	    QUARK_FILE_ACCESS_NAME_LEAF));
	snprintf(path, sizeof(path), "%s/roles/both", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, path);
	snprintf(path, sizeof(path), "%s/both/second", fs.dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, path); /* Original PARENT role remains. */

	/* The visible bind name is secret; its source name is plain. */
	assert(mount(plain, target, NULL, MS_BIND, NULL) == 0);
	file_access_open(target, O_RDONLY);
	snprintf(sentinel, sizeof(sentinel), "%s/anchor/mount-check", fs.dir);
	file_access_open(sentinel, O_CREAT | O_WRONLY);
	assert_next_access_path(&qq, sentinel);
	assert(umount(target) == 0);
	file_access_child_done(&qq, before_nfd);
	return (0);
}

/* The shared open hook must preserve both records and their metadata. */
static int
t_file_access_with_file(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue qq;
	const struct quark_event *qev;
	struct stat st;
	struct timespec start, now;
	char dir[] = "/tmp/quark-test-fa-both.XXXXXX", leaf[PATH_MAX];
	pid_t child;
	int status, got_access = 0, got_file = 0;

	assert(mkdtemp(dir) != NULL);
	snprintf(leaf, sizeof(leaf), "%s/secret", dir);
	qa->flags |= QQ_FILE | QQ_FILE_ACCESS;
	qa->hold_time = 10;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(!quark_queue_file_access_name_add(&qq, "secret",
	    QUARK_FILE_ACCESS_NAME_LEAF));
	assert((child = fork()) != -1);
	if (child == 0) {
		file_access_open(leaf, O_WRONLY | O_CREAT | O_TRUNC);
		_exit(0);
	}
	assert(waitpid(child, &status, 0) == child);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(stat(leaf, &st) == 0);

	/* Drain for a full second, well beyond the aggregation hold time.
	 * Do not stop on the first pair: a later duplicate must fail too. */
	assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	for (;;) {
		qev = quark_queue_get_event(&qq);
		if (qev != NULL && qev->process != NULL &&
		    qev->process->pid == (u32)child) {
			if (qev->events & QUARK_EV_FILE_ACCESS) {
				const struct quark_file_access *a = qev->file_access;

				assert(++got_access == 1 && a != NULL);
				assert(!strcmp(a->path, leaf));
				assert(a->inode == st.st_ino && a->size == (u64)st.st_size);
				assert(a->mode == st.st_mode);
				assert(a->uid == st.st_uid && a->gid == st.st_gid);
				assert((a->open_flags & (O_CREAT | O_TRUNC)) ==
				    (O_CREAT | O_TRUNC));
			}
			if (qev->events & QUARK_EV_FILE) {
				const struct quark_file *f = qev->file;

				assert(++got_file == 1 && f != NULL);
				assert(!strcmp(f->path, leaf));
				assert(f->inode == st.st_ino && f->size == (u64)st.st_size);
				assert(f->mode == st.st_mode);
				assert(f->uid == st.st_uid && f->gid == st.st_gid);
				assert(f->op_mask == QUARK_FILE_OP_CREATE);
			}
		}
		assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
		if ((now.tv_sec - start.tv_sec) * 1000 +
		    (now.tv_nsec - start.tv_nsec) / 1000000 >= 1000)
			break;
		if (qev == NULL)
			msleep(1);
	}
	assert(got_access == 1 && got_file == 1);
	quark_queue_close(&qq);
	assert(unlink(leaf) == 0 && rmdir(dir) == 0);
	return (0);
}

static int
t_file_access_smoke(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	const struct quark_event *qev;
	char path[PATH_MAX];
	pid_t child;
	int status;

	test_fs_tmpfs(&fs);
	snprintf(path, sizeof(path), "%s/secret", fs.dir);
	qa->flags |= QQ_FILE_ACCESS | QQ_GETPID;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "secret",
	    QUARK_FILE_ACCESS_NAME_LEAF) == 0);
	assert((child = fork()) != -1);
	if (child == 0) {
		file_access_open(path, O_CREAT | O_RDWR | O_TRUNC);
		file_access_open(path, O_WRONLY); /* Same write class. */
		file_access_open(path, O_RDONLY); /* First read class. */
		file_access_open(path, O_RDONLY); /* Same read class. */
		(void)syscall(SYS_getpid);
		_exit(0);
	}
	qev = drain_file_access_pid(&qq, child);
	assert(!strcmp(qev->file_access->path, path));
	assert((qev->file_access->open_flags & O_ACCMODE) == O_RDWR);
	assert((qev->file_access->open_flags & (O_CREAT | O_TRUNC)) ==
	    (O_CREAT | O_TRUNC));
	qev = drain_file_access_pid(&qq, child);
	assert(!strcmp(qev->file_access->path, path));
	assert((qev->file_access->open_flags & O_ACCMODE) == O_RDONLY);
	do {
		qev = drain_for_pid(&qq, child);
	} while (!(qev->events & (QUARK_EV_FILE_ACCESS | QUARK_EV_GETPID)));
	assert(qev->events & QUARK_EV_GETPID);
	assert(!(qev->events & QUARK_EV_FILE_ACCESS));
	assert(waitpid(child, &status, 0) == child);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	quark_queue_close(&qq);
	assert(unlink(path) == 0);
	test_fs_close(&fs);
	return (0);
}

static int
t_file_access_owner(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	const struct quark_event	*qev;
	char			 dir[] = "/tmp/quark-fa-owner.XXXXXX";
	char			 path[PATH_MAX];
	pid_t			 owner, holder, replacement, expected;
	int			 ready[2], resume[2], fd, status, before_nfd;
	int			 was_subreaper = 0, reuse_pid;

	before_nfd = num_open_fd();
	reuse_pid = getenv("QUARK_INITRAMFS") != NULL;
	assert(prctl(PR_GET_CHILD_SUBREAPER, &was_subreaper) == 0);
	assert(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
	assert(mkdtemp(dir) != NULL);
	snprintf(path, sizeof(path), "%s/secret", dir);
	file_access_open(path, O_CREAT | O_WRONLY);
	assert(pipe(ready) == 0 && pipe(resume) == 0);
	alarm(30);
	assert((owner = fork()) != -1);
	if (owner == 0) {
		close(ready[0]);
		close(resume[1]);
		qa->flags |= QQ_FILE_ACCESS;
		assert(quark_queue_open(&qq, qa) == 0);
		assert(quark_queue_file_access_name_add(&qq, "secret",
		    QUARK_FILE_ACCESS_NAME_LEAF) == 0);
		/* This open must not precede the holder's first reported open. */
		file_access_open(path, O_RDONLY);
		assert((holder = fork()) != -1);
		if (holder == 0) {
			holder = getpid();
			file_access_open(path, O_RDONLY);
			qev = drain_file_access_pid(&qq, -1);
			assert(qev->process != NULL);
			assert(qev->process->pid == (u32)holder);
			assert(!strcmp(qev->file_access->path, path));
			assert(write(ready[1], &holder, sizeof(holder)) ==
			    (ssize_t)sizeof(holder));
			close(ready[1]);
			assert(read(resume[0], &expected, sizeof(expected)) ==
			    (ssize_t)sizeof(expected));
			close(resume[0]);
			if (expected != 0) {
				qev = drain_file_access_pid(&qq, expected);
				assert(!strcmp(qev->file_access->path, path));
			}
			file_access_child_done(&qq, before_nfd);
		}
		close(ready[1]);
		close(resume[0]);
		file_access_child_done(&qq, before_nfd);
	}
	close(ready[1]);
	close(resume[0]);
	assert(read(ready[0], &holder, sizeof(holder)) == (ssize_t)sizeof(holder));
	close(ready[0]);
	assert(waitpid(owner, &status, 0) == owner);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	expected = 0;
	if (reuse_pid) {
		/* Only the disposable guest may alter PID allocation. */
		assert((fd = open("/proc/sys/kernel/ns_last_pid", O_WRONLY)) != -1);
		assert(dprintf(fd, "%d\n", owner - 1) > 0);
		close(fd);
		assert((replacement = fork()) != -1);
		if (replacement == 0) {
			close(resume[1]);
			file_access_open(path, O_RDONLY);
			assert(num_open_fd() == before_nfd);
			_exit(0);
		}
		assert(replacement == owner);
		assert(waitpid(replacement, &status, 0) == replacement);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		expected = replacement;
	} else
		warnx("PID reuse requires QUARK_INITRAMFS; owner/child checks ran");
	assert(write(resume[1], &expected, sizeof(expected)) == (ssize_t)sizeof(expected));
	close(resume[1]);
	assert(waitpid(holder, &status, 0) == holder);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	alarm(0);
	assert(prctl(PR_SET_CHILD_SUBREAPER, was_subreaper) == 0);
	assert(unlink(path) == 0 && rmdir(dir) == 0);

	return (0);
}

static int
t_file_access_names(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue qq;

	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "secret",
	    QUARK_FILE_ACCESS_NAME_LEAF) == 0);
	assert(quark_queue_file_access_name_add(&qq, "private",
	    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
	quark_queue_close(&qq);
	return (0);
}

static int
t_file_access_name_limits(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue qq;
	const int leaf = QUARK_FILE_ACCESS_NAME_LEAF;
	const int parent = QUARK_FILE_ACCESS_NAME_PARENT;
	char name[QUARK_FILE_ACCESS_NAME_MAX + 1];
	struct { const char *name; int roles; } bad[] = {
		{ NULL, leaf }, { "", leaf }, { "valid", 0 },
		{ "valid", leaf | 0x80 }, { "a/b", leaf }, { "/", parent }
	};
	size_t i;

	/* A valid name cannot be added to an ordinary eBPF queue. */
	assert(quark_queue_open(&qq, qa) == 0);
	errno = 0;
	assert(quark_queue_file_access_name_add(&qq, "valid", leaf) == -1);
	assert(errno == EINVAL);
	quark_queue_close(&qq);
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	for (i = 0; i < nitems(bad); i++) {
		errno = 0;
		assert(quark_queue_file_access_name_add(&qq,
		    bad[i].name, bad[i].roles) == -1);
		assert(errno == EINVAL);
	}
	memset(name, 'n', sizeof(name));
	name[QUARK_FILE_ACCESS_NAME_MAX] = 0;
	errno = 0;
	assert(quark_queue_file_access_name_add(&qq, name, leaf) == -1);
	assert(errno == EINVAL);
	name[QUARK_FILE_ACCESS_NAME_MAX - 1] = 0;
	assert(quark_queue_file_access_name_add(&qq, name, parent) == 0);
	for (i = 1; i < QUARK_FILE_ACCESS_NAMES_MAX; i++) {
		snprintf(name, sizeof(name), "name-%zu", i);
		assert(quark_queue_file_access_name_add(&qq, name, parent) == 0);
	}
	errno = 0;
	assert(quark_queue_file_access_name_add(&qq, "one-too-many", leaf) == -1);
	assert(errno == E2BIG);
	/* Updating roles does not allocate another entry, even at capacity. */
	assert(quark_queue_file_access_name_add(&qq, "name-1", leaf) == 0);
	assert(quark_queue_file_access_name_add(&qq, "name-1", parent) == 0);
	quark_queue_close(&qq);
	return (0);
}

/*
 * Bypass delivers the raw events of the file event classes: a hard link is an
 * EBPF_EVENT_FILE_LINK.
 */
static int
t_file_bypass(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue			 qq;
	const struct quark_event		*qev;
	const struct ebpf_event_header		*eh;
	const struct ebpf_file_rename_event	*fl;
	struct timespec				 start, now;
	struct stat				 st;
	char					 path[] = "/tmp/quark-test.XXXXXX";
	char					 link_path[sizeof(path) + 5];
	int					 fd, found;

	qa->flags &= ~QQ_ENTRY_LEADER;
	qa->flags |= QQ_BYPASS | QQ_FILE;
	qa->file_events = QQ_FE_LINK;

	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	close(fd);
	if (snprintf(link_path, sizeof(link_path), "%s.link", path) >=
	    (int)sizeof(link_path))
		errx(1, "snprintf");

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if (link(path, link_path) == -1)
		err(1, "link");

	if (clock_gettime(CLOCK_MONOTONIC, &start) == -1)
		err(1, "clock_gettime");
	for (found = 0, now = start; !found;
	    (void)clock_gettime(CLOCK_MONOTONIC, &now)) {
		if ((now.tv_sec - start.tv_sec) >= 5)
			errx(1, "no link event in bypass");
		qev = drain_for_pid(&qq, -1);
		assert(qev->events == QUARK_EV_BYPASS);
		assert(qev->bypass != NULL);
		eh = qev->bypass;
		if (eh->type != EBPF_EVENT_FILE_LINK)
			continue;
		fl = (const struct ebpf_file_rename_event *)eh;
		if (fl->pids.tgid != (u32)getpid() ||
		    fl->finfo.inode != st.st_ino)
			continue;
		found = 1;
	}

	quark_queue_close(&qq);
	if (unlink(link_path) == -1 || unlink(path) == -1)
		err(1, "unlink");

	return (0);
}

/* Classes share a process life, so a misclassified exec cannot look fresh. */
static int
t_file_access_classes(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	const struct quark_file_access *access;
	const int flags[] = { O_RDONLY, O_WRONLY, O_PATH };
	char dir[128], path[160], marker[160], executable[160];
	char *binary;
	size_t size, i;
	pid_t child;
	int fd, before_nfd, status;

	test_fs_tmpfs(&fs);
	snprintf(dir, sizeof(dir), "%s/quark-test-anchor", fs.dir);
	snprintf(path, sizeof(path), "%s/invalid-executable", dir);
	snprintf(executable, sizeof(executable), "%s/exec-helper", dir);
	assert(mkdir(dir, 0700) == 0);
	fd = test_fs_create(path);
	assert(fchmod(fd, 0700) == 0 && close(fd) == 0);
	binary = load_file_path_nostat("/proc/self/exe", &size);
	assert(binary != NULL);
	fd = open(executable, O_WRONLY | O_CREAT | O_EXCL, 0700);
	assert(fd != -1 && qwrite(fd, binary, size) == 0);
	assert(close(fd) == 0);
	free(binary);
	before_nfd = num_open_fd();
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "quark-test-anchor",
	    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
	if (file_access_in_child(&qq)) {
		test_fs_close(&fs);
		return (0);
	}

	for (i = 0; i < nitems(flags); i++) {
		file_access_open(path, flags[i]);
		access = drain_file_access(&qq)->file_access;
		assert(!strcmp(access->path, path));
		assert((access->open_flags & (O_ACCMODE | O_PATH)) == (u32)flags[i]);
		file_access_open(path, flags[i]);
		if (flags[i] == O_WRONLY)
			file_access_open(path, O_RDWR); /* Same WRITE class. */
		snprintf(marker, sizeof(marker), "%s/class-%zu", dir, i);
		file_access_open(marker, O_WRONLY | O_CREAT | O_EXCL);
		assert_next_access_path(&qq, marker);
		assert(unlink(marker) == 0);
	}

	/* Valgrind may reject an invalid image before the kernel's exec open. */
	if (!in_valgrind) {
		snprintf(marker, sizeof(marker), "%s/exec-sentinel", dir);
		execl(path, "invalid", (char *)NULL);
		assert(errno == ENOEXEC);
		file_access_open(marker, O_WRONLY | O_CREAT | O_EXCL);
		access = drain_file_access(&qq)->file_access;
		assert(!strcmp(access->path, path));
		assert(access->open_flags & 0x20); /* __FMODE_EXEC */
		assert_next_access_path(&qq, marker);
		execl(path, "invalid", (char *)NULL);
		assert(errno == ENOEXEC);
		file_access_open(marker, O_RDONLY);
		assert_next_access_path(&qq, marker);
		assert(unlink(marker) == 0);
	} else
		warnx("%s: invalid-image exec check skipped under valgrind", t->name);

	/* A child claims READ, execs, then reports READ again with the same PID. */
	assert((child = fork()) != -1);
	if (child == 0) {
		file_access_open(path, O_RDONLY);
		file_access_open(executable, O_RDONLY);
		execl(executable, "quark-test", "--file-access-read", path, (char *)NULL);
		err(1, "execl");
	}
	assert(waitpid(child, &status, 0) == child);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	access = drain_file_access_pid(&qq, child)->file_access;
	assert(!strcmp(access->path, path));
	access = drain_file_access_pid(&qq, child)->file_access;
	assert(!strcmp(access->path, executable));
	assert(!(access->open_flags & 0x20));
	access = drain_file_access_pid(&qq, child)->file_access;
	assert(!strcmp(access->path, executable));
	assert(access->open_flags & 0x20);
	access = drain_file_access_pid(&qq, child)->file_access;
	assert(!strcmp(access->path, path));
	assert(!(access->open_flags & (O_ACCMODE | O_PATH | 0x20)));
	assert(unlink(path) == 0 && unlink(executable) == 0 && rmdir(dir) == 0);
	file_access_child_done(&qq, before_nfd);
	return (0);
}

static int
t_file_access_paths(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	char dir[128], path[160], alias[160], bound[160], renamed[160];
	char marker[160], longpath[257], ramdir[160], rampath[192];
	size_t len, prefix;
	int before_nfd;

	test_fs_tmpfs(&fs);
	snprintf(dir, sizeof(dir), "%s/quark-test-anchor", fs.dir);
	snprintf(path, sizeof(path), "%s/object", dir);
	snprintf(alias, sizeof(alias), "%s/hardlink", dir);
	snprintf(bound, sizeof(bound), "%s/bind", dir);
	snprintf(renamed, sizeof(renamed), "%s/renamed", dir);
	snprintf(marker, sizeof(marker), "%s/sentinel", dir);
	assert(mkdir(dir, 0700) == 0);
	assert(close(test_fs_create(path)) == 0);
	assert(link(path, alias) == 0);
	assert(close(test_fs_create(bound)) == 0);
	before_nfd = num_open_fd();
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "quark-test-anchor",
	    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
	assert(quark_queue_file_access_name_add(&qq, "no-generation",
	    QUARK_FILE_ACCESS_NAME_LEAF) == 0);
	if (file_access_in_child(&qq)) {
		test_fs_close(&fs);
		return (0);
	}

	file_access_open(path, O_RDONLY);
	assert_next_access_path(&qq, path);
	file_access_open(alias, O_RDONLY);
	assert_next_access_path(&qq, alias);
	assert(mount(path, bound, NULL, MS_BIND, NULL) == 0);
	file_access_open(bound, O_RDONLY);
	assert_next_access_path(&qq, bound);
	assert(rename(alias, renamed) == 0);
	file_access_open(renamed, O_RDONLY);
	assert_next_access_path(&qq, renamed);
	file_access_open(path, O_RDONLY);
	file_access_open(bound, O_RDONLY);
	file_access_open(renamed, O_RDONLY);
	file_access_open(marker, O_WRONLY | O_CREAT | O_EXCL);
	assert_next_access_path(&qq, marker); /* All three repeats were suppressed. */
	assert(unlink(marker) == 0 && umount(bound) == 0);

	/* A 256-byte key holds 255 path bytes plus NUL; longer paths bypass it. */
	prefix = strlen(dir);
	for (len = 255; len <= 256; len++) {
		snprintf(marker, sizeof(marker), "%s/length-%zu", dir, len);
		memcpy(longpath, dir, prefix);
		longpath[prefix] = '/';
		memset(longpath + prefix + 1, 'x', len - prefix - 1);
		longpath[len] = 0;
		file_access_open(longpath, O_WRONLY | O_CREAT | O_EXCL);
		assert_next_access_path(&qq, longpath);
		file_access_open(longpath, O_RDONLY);
		assert_next_access_path(&qq, longpath);
		file_access_open(longpath, O_RDONLY);
		file_access_open(marker, O_WRONLY | O_CREAT | O_EXCL);
		if (len == 256)
			assert_next_access_path(&qq, longpath);
		assert_next_access_path(&qq, marker);
		assert(unlink(longpath) == 0 && unlink(marker) == 0);
	}

	/* Ramfs has no inode generation; the path still identifies repeats. */
	snprintf(ramdir, sizeof(ramdir), "%s/ramfs", dir);
	snprintf(rampath, sizeof(rampath), "%s/no-generation", ramdir);
	snprintf(marker, sizeof(marker), "%s/ramfs-sentinel", dir);
	assert(mkdir(ramdir, 0700) == 0);
	assert(mount("ramfs", ramdir, "ramfs", MS_NODEV | MS_NOSUID, NULL) == 0);
	file_access_open(rampath, O_WRONLY | O_CREAT | O_EXCL);
	assert_next_access_path(&qq, rampath);
	file_access_open(rampath, O_RDONLY);
	assert_next_access_path(&qq, rampath);
	file_access_open(rampath, O_RDONLY);
	file_access_open(marker, O_WRONLY | O_CREAT | O_EXCL);
	assert_next_access_path(&qq, marker); /* The repeat was suppressed. */
	assert(unlink(rampath) == 0 && unlink(marker) == 0);
	assert(umount(ramdir) == 0 && rmdir(ramdir) == 0);

	/* Overlay is optional on kernels which ship its driver as a module. */
	{
		const char *names[] = { "lower", "upper", "work", "overlay" };
		char dirs[4][160], lower[192], merged[192], work[192], options[1024];
		size_t i;

		for (i = 0; i < nitems(names); i++) {
			snprintf(dirs[i], sizeof(dirs[i]), "%s/%s", dir, names[i]);
			assert(mkdir(dirs[i], 0700) == 0);
		}
		snprintf(lower, sizeof(lower), "%s/no-generation", dirs[0]);
		snprintf(merged, sizeof(merged), "%s/no-generation", dirs[3]);
		snprintf(marker, sizeof(marker), "%s/overlay-sentinel", dir);
		file_access_open(lower, O_WRONLY | O_CREAT | O_EXCL);
		assert_next_access_path(&qq, lower);
		snprintf(options, sizeof(options), "lowerdir=%s,upperdir=%s,workdir=%s,index=off",
		    dirs[0], dirs[1], dirs[2]);
		if (mount("overlay", dirs[3], "overlay", 0, options) == -1) {
			if (errno != ENODEV)
				err(1, "overlay test filesystem");
			warnx("%s: overlay driver unavailable; only ramfs was checked", t->name);
		} else {
			file_access_open(merged, O_RDONLY);
			assert_next_access_path(&qq, merged);
			file_access_open(merged, O_RDONLY);
			file_access_open(marker, O_WRONLY | O_CREAT | O_EXCL);
			assert_next_access_path(&qq, marker); /* The repeat was suppressed. */
			assert(unlink(marker) == 0 && umount(dirs[3]) == 0);
		}
		assert(unlink(lower) == 0);
		snprintf(work, sizeof(work), "%s/work", dirs[2]);
		assert(rmdir(work) == 0 || errno == ENOENT);
		for (i = 0; i < nitems(names); i++)
			assert(rmdir(dirs[i]) == 0);
	}
	assert(unlink(path) == 0 && unlink(renamed) == 0 && unlink(bound) == 0);
	assert(rmdir(dir) == 0);
	file_access_child_done(&qq, before_nfd);
	return (0);
}

/* Recreate the same path: a new path alone would hide a missing generation. */
static int
t_file_access_inode_reuse(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	struct stat old, st;
	const struct quark_file_access *access;
	char dir[128], path[160], sentinel[160];
	int fd, old_generation, generation, i, before_nfd;

	if (test_fs_open(&fs) == -1)
		return (0);
	snprintf(dir, sizeof(dir), "%s/quark-test-anchor", fs.dir);
	snprintf(path, sizeof(path), "%s/reused", dir);
	snprintf(sentinel, sizeof(sentinel), "%s/sentinel", dir);
	assert(mkdir(dir, 0700) == 0);
	assert(close(test_fs_create(sentinel)) == 0);
	before_nfd = num_open_fd();
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "quark-test-anchor",
	    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
	if (file_access_in_child(&qq)) {
		test_fs_close(&fs);
		return (0);
	}

	fd = test_fs_create(path);
	assert(fstat(fd, &old) == 0);
	assert(ioctl(fd, FS_IOC_GETVERSION, &old_generation) == 0);
	assert(old_generation != 0 && close(fd) == 0);
	access = drain_file_access(&qq)->file_access;
	assert(!strcmp(access->path, path) && access->inode == old.st_ino);
	assert((access->open_flags & O_ACCMODE) == O_RDWR);
	file_access_open(path, O_WRONLY);
	file_access_open(sentinel, O_RDONLY);
	assert_next_access_path(&qq, sentinel); /* WRITE was claimed. */
	assert(unlink(path) == 0);

	/* Stay below the 16K seen-map capacity so the old key is not evicted. */
	for (i = 0; i < 4096; i++) {
		fd = test_fs_create(path);
		assert(fstat(fd, &st) == 0);
		assert(ioctl(fd, FS_IOC_GETVERSION, &generation) == 0);
		assert(close(fd) == 0);
		if (st.st_ino == old.st_ino && st.st_dev == old.st_dev)
			break;
		assert_next_access_path(&qq, path);
		assert(unlink(path) == 0);
	}
	if (i == 4096)
		errx(1, "ext4 fixture did not reuse the file-access inode number");
	assert(generation != 0 && generation != old_generation);
	file_access_open(sentinel, O_PATH);
	access = drain_file_access(&qq)->file_access;
	assert(!strcmp(access->path, path) && access->inode == old.st_ino);
	assert((access->open_flags & O_ACCMODE) == O_RDWR);
	assert_next_access_path(&qq, sentinel); /* The new WRITE was not lost. */
	file_access_open(path, O_WRONLY);
	file_access_open(sentinel, O_WRONLY);
	assert_next_access_path(&qq, sentinel); /* New-file repeat is suppressed. */
	fprintf(stderr, "%s: reused inode %llu, generation %u -> %u, attempt %d\n",
	    t->name, (unsigned long long)old.st_ino,
	    (unsigned)old_generation, (unsigned)generation, i + 1);
	assert(unlink(path) == 0 && unlink(sentinel) == 0 && rmdir(dir) == 0);
	file_access_child_done(&qq, before_nfd);
	return (0);
}

/* A lost report must leave its class unclaimed, independently of name reset. */
static int
t_file_access_retry(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	struct quark_queue_stats stats;
	const struct quark_event *qev;
	const struct quark_file_access *access;
	struct timespec start, now;
	char dir[128], filler[160], target[192], sentinel[160];
	u64 lost;
	int before_nfd, nflood, idle;

	if (in_valgrind) {
		warnx("%s: ring saturation skipped under valgrind", t->name);
		return (0);
	}
	test_fs_tmpfs(&fs);
	snprintf(dir, sizeof(dir), "%s/quark-test-anchor", fs.dir);
	snprintf(target, sizeof(target), "%s/target-longer-than-every-filler", dir);
	snprintf(sentinel, sizeof(sentinel), "%s/sentinel", dir);
	assert(mkdir(dir, 0700) == 0);
	assert(close(test_fs_create(target)) == 0);
	assert(close(test_fs_create(sentinel)) == 0);
	before_nfd = num_open_fd();
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "quark-test-anchor",
	    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
	if (file_access_in_child(&qq)) {
		test_fs_close(&fs);
		return (0);
	}

	/* Every filler is shorter than target and has a fresh inode/path key. */
	quark_queue_get_stats(&qq, &stats);
	lost = stats.lost;
	for (nflood = 0; stats.lost == lost; nflood++) {
		if (nflood == 200000)
			errx(1, "could not fill the file-access ring buffer");
		snprintf(filler, sizeof(filler), "%s/filler-%d", dir, nflood);
		file_access_open(filler, O_WRONLY | O_CREAT | O_EXCL);
		file_access_open(filler, O_PATH);
		if ((nflood & 255) == 255)
			quark_queue_get_stats(&qq, &stats);
	}
	lost = stats.lost;
	file_access_open(target, O_RDONLY);
	quark_queue_get_stats(&qq, &stats);
	assert(stats.lost > lost);

	/* Check that the target really was lost while draining the filler records. */
	assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	for (idle = 0; idle < 20;) {
		assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
		if (now.tv_sec - start.tv_sec > 30)
			errx(1, "file-access flood did not drain");
		if ((qev = quark_queue_get_event(&qq)) != NULL) {
			if (qev->events & QUARK_EV_FILE_ACCESS) {
				access = qev->file_access;
				if (!strcmp(access->path, target))
					errx(1, "target access was delivered, not lost");
			}
			idle = 0;
			continue;
		}
		assert(quark_queue_block(&qq) == 0);
		idle++;
	}
	file_access_open(target, O_RDONLY);
	access = drain_file_access(&qq)->file_access;
	assert(!strcmp(access->path, target));
	assert((access->open_flags & O_ACCMODE) == O_RDONLY);
	assert(!(access->open_flags & O_PATH));
	file_access_open(target, O_RDONLY);
	file_access_open(sentinel, O_RDONLY);
	assert_next_access_path(&qq, sentinel); /* Successful retry claims READ. */

	while (nflood-- > 0) {
		snprintf(filler, sizeof(filler), "%s/filler-%d", dir, nflood);
		assert(unlink(filler) == 0);
	}
	assert(unlink(target) == 0 && unlink(sentinel) == 0 && rmdir(dir) == 0);
	file_access_child_done(&qq, before_nfd);
	return (0);
}

/* A fresh queue keeps reset coverage independent of ring saturation or eviction. */
static int
t_file_access_reset(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs fs;
	struct quark_queue qq;
	const struct quark_file_access *access;
	char dir[128], path[160], before[160], after[160], name[64];
	int before_nfd, i;

	test_fs_tmpfs(&fs);
	snprintf(dir, sizeof(dir), "%s/quark-test-anchor", fs.dir);
	snprintf(path, sizeof(path), "%s/target", dir);
	snprintf(before, sizeof(before), "%s/before", dir);
	snprintf(after, sizeof(after), "%s/after", dir);
	assert(mkdir(dir, 0700) == 0);
	assert(close(test_fs_create(path)) == 0);
	assert(close(test_fs_create(before)) == 0);
	assert(close(test_fs_create(after)) == 0);
	before_nfd = num_open_fd();
	qa->flags |= QQ_FILE_ACCESS;
	assert(quark_queue_open(&qq, qa) == 0);
	assert(quark_queue_file_access_name_add(&qq, "quark-test-anchor",
	    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
	/* A full table also requires reset to delete the old anchor keys. */
	for (i = 1; i < QUARK_FILE_ACCESS_NAMES_MAX; i++) {
		snprintf(name, sizeof(name), "unused-%d", i);
		assert(quark_queue_file_access_name_add(&qq, name,
		    QUARK_FILE_ACCESS_NAME_LEAF) == 0);
	}
	if (file_access_in_child(&qq)) {
		test_fs_close(&fs);
		return (0);
	}

	file_access_open(path, O_RDONLY);
	assert_next_access_path(&qq, path);
	file_access_open(path, O_RDONLY);
	file_access_open(before, O_RDONLY);
	assert_next_access_path(&qq, before); /* Prove READ is still suppressed. */

	/* libbpf's NULL get-next-key has the same Valgrind issue as trusted_pid. */
	if (!in_valgrind) {
		assert(quark_queue_file_access_name_reset(&qq) == 0);
		file_access_open(path, O_PATH); /* No registered names: no event. */
		assert(quark_queue_file_access_name_add(&qq, "quark-test-anchor",
		    QUARK_FILE_ACCESS_NAME_PARENT) == 0);
		file_access_open(path, O_RDONLY);
		file_access_open(after, O_RDONLY);
		access = drain_file_access(&qq)->file_access;
		assert(!strcmp(access->path, path));
		assert(!(access->open_flags & (O_ACCMODE | O_PATH | 0x20)));
		assert_next_access_path(&qq, after);
		file_access_open(path, O_RDONLY);
		file_access_open(after, O_PATH);
		assert_next_access_path(&qq, after); /* New-generation repeat suppresses. */
		assert(quark_queue_file_access_name_reset(&qq) == 0);
		assert(quark_queue_file_access_name_reset(&qq) == 0); /* Empty set. */
	} else
		warnx("%s: reset skipped for libbpf get-next-key Valgrind false positive",
		    t->name);

	assert(unlink(path) == 0 && unlink(before) == 0 && unlink(after) == 0);
	assert(rmdir(dir) == 0);
	file_access_child_done(&qq, before_nfd);
	return (0);
}

static int
t_memfd(const struct test *t, struct quark_queue_attr *qa)
{
#ifdef NO_MEMFD
	warnx("%s: compiled with NO_MEMFD, skipping", __func__);
#else
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_shm		*qshm;
	int				 fd;
#if 0
	int				 fd2;
	char				 buf[1024];
#endif
	/*
	 * MEMFD_OPEN still requires QQ_FILE for now
	 */
	qa->flags |= QQ_SHM | QQ_FILE;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/*
	 * Test MEMFD_CREATE
	 */
	if ((fd = memfd_create("t_memfd-glorious-test", MFD_CLOEXEC)) == -1) {
		if (errno == ENOTSUP) {
			warn("old kernel, skipping memfd_create");
			quark_queue_close(&qq);

			return (0);
		}
		err(1, "memfd_create");
	}
	qev = drain_for_pid(&qq, getpid());

	assert(qev->events & QUARK_EV_SHM);
	qshm = qev->shm;
	assert(qshm->kind == QUARK_SHM_MEMFD_CREATE);
	assert(qshm->memfd_create_flags == MFD_CLOEXEC);
	assert(!strcmp(qshm->path, "memfd:t_memfd-glorious-test"));

#if 0
	/*
	 * XXX MEMFD_OPEN is broken, hence the test is disabled, see
	 * https://github.com/elastic/quark/issues/255
	 */
	snprintf(buf, sizeof(buf), "/proc/self/fd/%d", fd);
	if ((fd2 = open(buf, O_RDWR)) == -1)
		err(1, "open");

	qev = drain_for_pid(&qq, getpid());
	qshm = qev->shm;
	assert(qshm->kind == QUARK_SHM_MEMFD_OPEN);
	assert(!strcmp(qshm->path, "t_memfd-glorious-test"));
	close(fd2);
#endif

	close(fd);
	quark_queue_close(&qq);
#endif	/* NO_MEMFD */

	return (0);
}

static int
t_memfd_exec(const struct test *t, struct quark_queue_attr *qa)
{
#ifdef NO_MEMFD
	warnx("%s: compiled with NO_MEMFD, skipping", __func__);
#else
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	child = fork_memfd_exec();
	qev = drain_for_pid(&qq, child);

	assert(qev->events & QUARK_EV_FORK);
	assert(qev->events & QUARK_EV_EXEC);
	assert(qev->events & QUARK_EV_EXIT);

	qp = qev->process;
	assert(qp != NULL);
	assert(qp->exe != NULL);
	/*
	 * Make sure the path looks valid, this test was written since we were
	 * getting garbage for memfd execs.
	 */
	assert(qp->exe[0] == '/' || !strncmp(qp->exe, "memfd:", 6));

	quark_queue_close(&qq);

#endif	/* NO_MEMFD */

	return (0);
}

static int
t_detached_mount_exec(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	char				 path[] = "/tmp/quark-test-mount.XXXXXX";
	char				 dir[] = "/tmp/quark-test-dir.XXXXXX";
	char				 src[] = "/tmp/quark-test-src.XXXXXX";
	char				 sub[64];
	pid_t				 child;
	int				 fd, status;

	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	close(fd);
	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp dir");
	if (mkdtemp(src) == NULL)
		err(1, "mkdtemp src");
	snprintf(sub, sizeof(sub), "%s/sub", src);
	if (mkdir(sub, 0755) == -1)
		err(1, "mkdir sub");
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		const char	*true_path;
		char		 fd_path[64];
		cpu_set_t	 cpus;
		pid_t		 grandchild;
		int		 cpu;

		true_path = access("/usr/bin/true", X_OK) == 0 ?
		    "/usr/bin/true" : "/bin/true";

		/*
		 * The exec probe fills a per-cpu event buffer that is reused
		 * without being zeroed, so a missing NUL after '.' is only
		 * observable if a previous event left bytes behind at that
		 * offset. Pin to the cpu we're already on and exec true by its
		 * real path first, so the filename slot is dirty when the
		 * detached exec below reuses it.
		 */
		if ((cpu = sched_getcpu()) == -1)
			err(1, "sched_getcpu");
		CPU_ZERO(&cpus);
		CPU_SET(cpu, &cpus);
		if (sched_setaffinity(0, sizeof(cpus), &cpus) == -1)
			err(1, "sched_setaffinity");
		if ((grandchild = fork()) == -1)
			err(1, "fork");
		if (grandchild == 0) {
			execl(true_path, "true", "detached-mount-exec",
			    (char *)NULL);
			err(1, "execl true");
		}
		if (waitpid(grandchild, NULL, 0) == -1)
			err(1, "waitpid");

		/* Keep the bind mount and its propagation private to this child. */
		if (unshare(CLONE_NEWNS) == -1)
			err(1, "unshare");
		if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1)
			err(1, "mount private");

		/*
		 * Directory case: make cwd a subdirectory of a bind mount and
		 * then detach it. "sub" is collected before the walk reaches
		 * the disconnected root, so cwd must come out as "/sub".
		 */
		if (mount(src, dir, NULL, MS_BIND, NULL) == -1)
			err(1, "bind mount dir");
		snprintf(sub, sizeof(sub), "%s/sub", dir);
		if (chdir(sub) == -1)
			err(1, "chdir sub");
		if (umount2(dir, MNT_DETACH) == -1)
			err(1, "detach dir");

		if (mount(true_path, path, NULL, MS_BIND, NULL) == -1)
			err(1, "bind mount true");
		if (mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) == -1)
			err(1, "remount read-only");
		if ((fd = open(path, O_RDONLY)) == -1)
			err(1, "open mounted true");
		if (umount2(path, MNT_DETACH) == -1)
			err(1, "detach mount");

		/* The fd retains a mount root unreachable from the task's root. */
		snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
		execl(fd_path, "true", "detached-mount-exec", (char *)NULL);
		err(1, "execl detached mount");
	}
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (unlink(path) == -1)
		err(1, "unlink mountpoint");
	if (rmdir(sub) == -1 || rmdir(src) == -1 || rmdir(dir) == -1)
		err(1, "rmdir");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "detached mount child didn't exit cleanly");

	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_EXEC);
	qp = qev->process;
	assert(qp != NULL);
	assert(qp->exe != NULL);
	/*
	 * The mount is disconnected, so the walk stops at its root and the
	 * file, being that root, is "/", which is what d_path() reports too.
	 */
	assert(!strcmp(qp->exe, "/"));
	assert(qp->cwd != NULL);
	assert(!strcmp(qp->cwd, "/sub"));

	quark_queue_close(&qq);

	return (0);
}

/*
 * A path outside the task's root walks up to the mount namespace root,
 * which has no parent either, so it must come back absolute, as d_path()
 * reports it, and not as a "./" relative path.
 */
static int
t_chroot_escape_exec(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	const char			*true_path;
	char				 dir[] = "/tmp/quark-test-chroot.XXXXXX";
	char				 real[PATH_MAX];
	pid_t				 child;
	int				 status;

	true_path = access("/usr/bin/true", X_OK) == 0 ?
	    "/usr/bin/true" : "/bin/true";
	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	/* What the probe reports, /tmp can be a link */
	if (realpath(dir, real) == NULL)
		err(1, "realpath %s", dir);
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		char	*argv[] = { "true", "chroot-escape-exec", NULL };
		int	 fd;

		/* Opened before the chroot, this fd is what escapes it. */
		if ((fd = open(true_path, O_RDONLY | O_CLOEXEC)) == -1)
			err(1, "open true");

		if (unshare(CLONE_NEWNS) == -1)
			err(1, "unshare");
		if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1)
			err(1, "mount private");
		/*
		 * Chroot into a bind mount of / so the dynamic loader still
		 * resolves. The fd points into the original mount, which is
		 * outside the new root.
		 */
		if (mount("/", dir, NULL, MS_BIND | MS_REC, NULL) == -1)
			err(1, "bind mount root");
		if (chroot(dir) == -1)
			err(1, "chroot");
		if (chdir("/") == -1)
			err(1, "chdir");
		fexecve(fd, argv, environ);
		err(1, "fexecve");
	}
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (rmdir(dir) == -1)
		err(1, "rmdir");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "chroot child didn't exit cleanly");

	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_EXEC);
	qp = qev->process;
	assert(qp != NULL);
	assert(qp->exe != NULL);
	assert(!strcmp(qp->exe, true_path));
	/* The cwd is the chroot, from the mount namespace with -R */
	assert(qp->cwd != NULL);
	if (qa->flags & QQ_MNTNS_PATHS)
		assert(!strcmp(qp->cwd, real));
	else
		assert(!strcmp(qp->cwd, "/"));

	quark_queue_close(&qq);

	return (0);
}

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC	0x63677270
#endif

/* Is word one of the space separated words of the one-line file path? */
static int
cgroup_has_word(const char *path, const char *word)
{
	char	 buf[1024], *p, *w;

	if (readlineat(AT_FDCWD, path, buf, sizeof(buf)) == -1)
		err(1, "readlineat %s", path);
	for (p = buf; (w = strsep(&p, " ")) != NULL;)
		if (!strcmp(w, word))
			return (1);

	return (0);
}

/*
 * Give root the top level directories a program needs to run, as the image
 * of a container would: bind mounts of the host directories, read-only, and
 * the same symlinks for a merged /usr. The initramfs only has /bin and /etc.
 */
static void
ctr_mirror(const char *root)
{
	const char	*dirs[] = { "bin", "etc", "lib", "lib64", "usr" };
	struct stat	 st;
	char		 src[PATH_MAX], dst[PATH_MAX], target[PATH_MAX];
	ssize_t		 n;
	size_t		 i;

	for (i = 0; i < nitems(dirs); i++) {
		snprintf(src, sizeof(src), "/%s", dirs[i]);
		snprintf(dst, sizeof(dst), "%s/%s", root, dirs[i]);
		if (lstat(src, &st) == -1) {
			if (errno == ENOENT)
				continue;
			err(1, "lstat %s", src);
		}
		if (S_ISLNK(st.st_mode)) {
			if ((n = readlink(src, target, sizeof(target))) == -1)
				err(1, "readlink %s", src);
			if (n == sizeof(target))
				errx(1, "readlink %s: truncated", src);
			target[n] = 0;
			if (symlink(target, dst) == -1)
				err(1, "symlink %s", dst);
			continue;
		}
		if (!S_ISDIR(st.st_mode))
			continue;
		if (mkdir(dst, 0755) == -1)
			err(1, "mkdir %s", dst);
		if (mount(src, dst, "", MS_BIND | MS_REC, NULL) == -1)
			err(1, "bind mount %s", src);
		if (mount(NULL, dst, "", MS_BIND | MS_REMOUNT | MS_RDONLY,
		    NULL) == -1)
			err(1, "remount %s read-only", dst);
	}
}

/*
 * Make the calling process a container: move it into cgroup_procs, unless
 * NULL, and give it a mount namespace with a tmpfs root at root, holding a
 * copy of itself at /sub for a chroot.
 */
static void
ctr_enter(const char *root, const char *cgroup_procs)
{
	char	pid[32], old[PATH_MAX], sub[PATH_MAX];

	if (cgroup_procs != NULL) {
		snprintf(pid, sizeof(pid), "%d", getpid());
		if (sysfs_write(cgroup_procs, pid) == -1)
			err(1, "write %s", cgroup_procs);
	}
	if (unshare(CLONE_NEWNS) == -1)
		err(1, "unshare");
	if (mount(NULL, "/", "", MS_REC | MS_PRIVATE, NULL) == -1)
		err(1, "mount private");
	if (mount("tmpfs", root, "tmpfs", 0, "mode=0755") == -1)
		err(1, "mount tmpfs %s", root);
	ctr_mirror(root);
	snprintf(sub, sizeof(sub), "%s/sub", root);
	if (mkdir(sub, 0755) == -1)
		err(1, "mkdir %s", sub);
	ctr_mirror(sub);

	/*
	 * Runtimes pivot_root(2) into the container's root. The initramfs
	 * root has no parent mount, which pivot_root(2) needs, so there do
	 * what switch_root(8) and runc --no-pivot do: move the new root over
	 * / and chroot into it. Both leave the tmpfs mounted on the root of
	 * the namespace, so paths come out the same.
	 */
	snprintf(old, sizeof(old), "%s/.old", root);
	if (mkdir(old, 0700) == -1)
		err(1, "mkdir %s", old);
	if (syscall(SYS_pivot_root, root, old) == 0) {
		if (chdir("/") == -1)
			err(1, "chdir /");
		if (umount2("/.old", MNT_DETACH) == -1)
			err(1, "umount /.old");
		if (rmdir("/.old") == -1)
			err(1, "rmdir /.old");
	} else if (errno == EINVAL) {
		if (rmdir(old) == -1)
			err(1, "rmdir %s", old);
		if (chdir(root) == -1)
			err(1, "chdir %s", root);
		if (mount(".", "/", "", MS_MOVE, NULL) == -1)
			err(1, "move %s to /", root);
		if (chroot(".") == -1)
			err(1, "chroot");
	} else
		err(1, "pivot_root %s", root);
	if (chdir("/") == -1)
		err(1, "chdir /");
}

/*
 * Fork a process that chroots into dir, unless NULL, creates file and execs
 * true. Return its pid once it exited.
 */
static pid_t
ctr_spawn(const char *dir, const char *file, const char *true_path,
    const char *marker)
{
	pid_t	child;
	int	fd, status;

	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		if (dir != NULL && (chroot(dir) == -1 || chdir("/") == -1))
			err(1, "chroot %s", dir);
		fd = open(file, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
		if (fd == -1)
			err(1, "create %s", file);
		close(fd);
		execl(true_path, "true", marker, (char *)NULL);
		err(1, "execl %s", true_path);
	}
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "%s child didn't exit cleanly", marker);

	return (child);
}

static void
assert_str(const char *what, const char *got, const char *want)
{
	if (got == NULL)
		errx(1, "%s is NULL, want %s", what, want);
	if (strcmp(got, want) != 0)
		errx(1, "%s is %s, want %s", what, got, want);
}

/* What a process that creates a file and execs must look like */
struct path_want {
	pid_t		 pid;
	const char	*exe;
	const char	*cwd;
	const char	*file;
	const char	*cgroup;	/* not checked if NULL */
	const char	*cid;
	int		 seen_exec;
	int		 seen_file;
};

/* Drain qq until each process in w had its exec and file create checked. */
static void
drain_path_wants(struct quark_queue *qq, struct path_want *w, int n)
{
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	struct timespec			 start, now;
	char				 what[64], cid[NAME_MAX];
	int				 i, done;

	if (clock_gettime(CLOCK_MONOTONIC, &start) == -1)
		err(1, "clock_gettime");
	for (;;) {
		for (done = 1, i = 0; i < n; i++)
			done = done && w[i].seen_exec && w[i].seen_file;
		if (done)
			break;
		if (clock_gettime(CLOCK_MONOTONIC, &now) == -1)
			err(1, "clock_gettime");
		if (now.tv_sec - start.tv_sec >= 5) {
			for (i = 0; i < n; i++)
				warnx("process %d: exec %s, file %s", i,
				    w[i].seen_exec ? "seen" : "missing",
				    w[i].seen_file ? "seen" : "missing");
			errx(1, "missing events");
		}
		if ((qev = quark_queue_get_event(qq)) == NULL) {
			if (quark_queue_block(qq) == -1)
				err(1, "quark_queue_block");
			continue;
		}
		if ((qp = qev->process) == NULL)
			continue;
		for (i = 0; i < n; i++)
			if (qp->pid == (u32)w[i].pid)
				break;
		if (i == n)
			continue;

		if (qev->events & QUARK_EV_EXEC) {
			snprintf(what, sizeof(what), "exe of process %d", i);
			assert_str(what, qp->exe, w[i].exe);
			snprintf(what, sizeof(what), "cwd of process %d", i);
			assert_str(what, qp->cwd, w[i].cwd);
			if (w[i].cgroup != NULL) {
				snprintf(what, sizeof(what),
				    "cgroup of process %d", i);
				assert_str(what, qp->cgroup, w[i].cgroup);
				if (parse_container_cgroup(qp->cgroup, cid,
				    sizeof(cid)) == -1)
					errx(1, "%s: not a container cgroup",
					    qp->cgroup);
				assert_str("container id", cid, w[i].cid);
			}
			w[i].seen_exec = 1;
		}
		if ((qev->events & QUARK_EV_FILE) &&
		    (qev->file->op_mask & QUARK_FILE_OP_CREATE)) {
			assert_file_path(qev->file, w[i].file);
			if (w[i].cgroup != NULL) {
				snprintf(what, sizeof(what),
				    "cgroup of file process %d", i);
				assert_str(what, qp->cgroup, w[i].cgroup);
			}
			w[i].seen_file = 1;
		}
	}
}

/*
 * Can the test make a container cgroup? EBPF reports the cgroup of the pids
 * controller, so it must be on down to the container. The test only changes
 * the cgroups it makes: the root has it on systemd hosts, and the initramfs
 * init turns it on. Kernels before 4.5 have no cgroup v2. Without it, the
 * test still checks the paths, except in the initramfs if the kernel has the
 * controller: then init failed to turn it on.
 */
static int
ctr_cgroup_usable(const struct test *t)
{
	struct statfs	sfs;

	if (statfs("/sys/fs/cgroup", &sfs) == -1 ||
	    sfs.f_type != CGROUP2_SUPER_MAGIC) {
		warnx("%s: no cgroup v2, skipping cgroup checks", t->name);
		return (0);
	}
	if (cgroup_has_word("/sys/fs/cgroup/cgroup.subtree_control", "pids"))
		return (1);
	if (getenv("QUARK_INITRAMFS") != NULL &&
	    cgroup_has_word("/sys/fs/cgroup/cgroup.controllers", "pids"))
		errx(1, "%s: the pids controller is not on at the cgroup root",
		    t->name);
	warnx("%s: no pids controller at the cgroup root, skipping cgroup "
	    "checks", t->name);

	return (0);
}

/* Remove what a container test made, each argument may be NULL */
static void
ctr_cleanup(const char *root, const char *scope, const char *slice)
{
	if (root != NULL && rmdir(root) == -1)
		warn("rmdir %s", root);
	if (scope != NULL && rmdir(scope) == -1)
		warn("rmdir %s", scope);
	if (slice != NULL && rmdir(slice) == -1)
		warn("rmdir %s", slice);
}

/*
 * A process in a container, as docker or containerd set one up: a container
 * cgroup, a mount namespace and a root filesystem of its own. Then a chroot
 * inside the container, which runtimes allow by default (CAP_SYS_CHROOT).
 * The container's root is a tmpfs on a host directory, which must not show
 * in any path.
 *
 * Paths come from the task's root: the container path, and after the chroot,
 * the path inside the chroot. With QQ_MNTNS_PATHS they come from the root of
 * the container's mount namespace: the chroot shows.
 */
static void
container_mntns(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct path_want		 w[2];
	const char			*true_path;
	const char			*scope_dir, *slice_dir;
	char				 root[] = "/tmp/quark-test-ctr.XXXXXX";
	char				 id[65], slice[64], cgroup[160];
	char				 slice_path[PATH_MAX], scope[PATH_MAX];
	char				 control[PATH_MAX];
	char				 procs_path[PATH_MAX];
	char				 cid[NAME_MAX], true_exe[PATH_MAX];
	char				 sub_exe[PATH_MAX + 8];
	pid_t				 child, pids[2];
	int				 p[2], status, with_cgroup, mntns;
	u64				 nonce;

	mntns = (qa->flags & QQ_MNTNS_PATHS) != 0;
	true_path = access("/usr/bin/true", X_OK) == 0 ?
	    "/usr/bin/true" : "/bin/true";
	/* EBPF reports the file that runs: true can be a link to a multicall */
	if (realpath(true_path, true_exe) == NULL)
		err(1, "realpath %s", true_path);
	snprintf(sub_exe, sizeof(sub_exe), "/sub%s", true_exe);

	/*
	 * A slice of this run and a container ID as docker makes it, 64 hex
	 * digits. Only the last component of the cgroup names the container.
	 */
	nonce = ns_clock();
	snprintf(id, sizeof(id), "%08x%056llx", (u32)getpid(),
	    (unsigned long long)nonce);
	snprintf(slice, sizeof(slice), "/quark-test-%d-%llx.slice", getpid(),
	    (unsigned long long)nonce);
	snprintf(cgroup, sizeof(cgroup), "%s/docker-%s.scope", slice, id);
	snprintf(slice_path, sizeof(slice_path), "/sys/fs/cgroup%s", slice);
	snprintf(scope, sizeof(scope), "/sys/fs/cgroup%s", cgroup);
	snprintf(control, sizeof(control),
	    "/sys/fs/cgroup%s/cgroup.subtree_control", slice);
	snprintf(procs_path, sizeof(procs_path),
	    "/sys/fs/cgroup%s/cgroup.procs", cgroup);
	snprintf(cid, sizeof(cid), "docker://%s", id);

	qa->flags |= QQ_FILE;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	/* Probe first, so that an error leaves nothing behind */
	with_cgroup = ctr_cgroup_usable(t);
	if (mkdtemp(root) == NULL)
		err(1, "mkdtemp");
	slice_dir = scope_dir = NULL;
	if (with_cgroup) {
		if (mkdir(slice_path, 0755) == -1) {
			warn("mkdir %s", slice_path);
			ctr_cleanup(root, NULL, NULL);
			exit(1);
		}
		slice_dir = slice_path;
		if (sysfs_write(control, "+pids") == -1) {
			warn("enable pids in %s", slice_path);
			ctr_cleanup(root, NULL, slice_dir);
			exit(1);
		}
		if (mkdir(scope, 0755) == -1) {
			warn("mkdir %s", scope);
			ctr_cleanup(root, NULL, slice_dir);
			exit(1);
		}
		scope_dir = scope;
	}
	if (pipe(p) == -1 || (child = fork()) == -1) {
		warn("pipe or fork");
		ctr_cleanup(root, scope_dir, slice_dir);
		exit(1);
	}
	if (child == 0) {
		close(p[0]);
		ctr_enter(root, with_cgroup ? procs_path : NULL);
		/*
		 * Exec through a link on the container's tmpfs: EBPF must
		 * report the file that runs, also where true is no link.
		 */
		if (symlink(true_path, "/true-link") == -1)
			err(1, "symlink /true-link");
		pids[0] = ctr_spawn(NULL, "/ctr-file", "/true-link",
		    "container-exec");
		pids[1] = ctr_spawn("/sub", "/sub-file", true_path,
		    "container-chroot-exec");
		if (qwrite(p[1], pids, sizeof(pids)) == -1)
			err(1, "write pids");
		exit(0);
	}
	close(p[1]);
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	/* Clean up before any check, the events are queued already */
	ctr_cleanup(root, scope_dir, slice_dir);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "container child didn't exit cleanly");
	if (qread(p[0], pids, sizeof(pids)) != sizeof(pids))
		errx(1, "can't read pids of the container processes");
	close(p[0]);

	bzero(w, sizeof(w));
	w[0].pid = pids[0];
	w[0].exe = true_exe;
	w[0].cwd = "/";
	w[0].file = "/ctr-file";
	w[1].pid = pids[1];
	w[1].exe = mntns ? sub_exe : true_exe;
	w[1].cwd = mntns ? "/sub" : "/";
	w[1].file = mntns ? "/sub/sub-file" : "/sub-file";
	if (with_cgroup) {
		w[0].cgroup = w[1].cgroup = cgroup;
		w[0].cid = w[1].cid = cid;
	}
	drain_path_wants(&qq, w, nitems(w));

	quark_queue_close(&qq);
}

/* Both path modes, whatever quark-test -R says */
static int
t_container_mntns(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue_attr	a;

	a = *qa;
	a.flags &= ~QQ_MNTNS_PATHS;
	container_mntns(t, &a);
	a = *qa;
	a.flags |= QQ_MNTNS_PATHS;
	container_mntns(t, &a);

	return (0);
}

/*
 * A chroot on the host, by a process that is already there when the queue
 * opens. The processes scraped from /proc get paths from quark's root, the
 * full host path, and with QQ_MNTNS_PATHS so do the events.
 */
static void
chroot_paths(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_process	*qp;
	struct path_want		 w;
	const char			*true_path;
	char				 dir[] = "/tmp/quark-test-chr.XXXXXX";
	char				 real[PATH_MAX], snap_cwd[PATH_MAX];
	char				 true_exe[PATH_MAX];
	char				 exe[2 * PATH_MAX];
	char				 file[PATH_MAX + 16];
	char				 c;
	pid_t				 child;
	int				 ready[2], go[2], status, fd, mntns;
	int				 opened;

	mntns = (qa->flags & QQ_MNTNS_PATHS) != 0;
	true_path = access("/usr/bin/true", X_OK) == 0 ?
	    "/usr/bin/true" : "/bin/true";
	/* EBPF reports the file that runs: true can be a link to a multicall */
	if (realpath(true_path, true_exe) == NULL)
		err(1, "realpath %s", true_path);
	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	if (realpath(dir, real) == NULL)
		err(1, "realpath %s", dir);
	snprintf(exe, sizeof(exe), "%s%s", real, true_exe);
	snprintf(file, sizeof(file), "%s/chroot-file", real);
	if (pipe(ready) == -1 || pipe(go) == -1 || (child = fork()) == -1) {
		warn("pipe or fork");
		ctr_cleanup(dir, NULL, NULL);
		exit(1);
	}
	if (child == 0) {
		close(ready[0]);
		close(go[1]);
		/* What goes into dir goes away with the namespace */
		if (unshare(CLONE_NEWNS) == -1)
			err(1, "unshare");
		if (mount(NULL, "/", "", MS_REC | MS_PRIVATE, NULL) == -1)
			err(1, "mount private");
		if (mount("tmpfs", dir, "tmpfs", 0, "mode=0755") == -1)
			err(1, "mount tmpfs %s", dir);
		ctr_mirror(dir);
		if (chroot(dir) == -1 || chdir("/") == -1)
			err(1, "chroot %s", dir);
		if (qwrite(ready[1], "r", 1) == -1)
			err(1, "write ready");
		if (qread(go[0], &c, 1) != 1)
			errx(1, "read go");
		fd = open("/chroot-file",
		    O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
		if (fd == -1)
			err(1, "create /chroot-file");
		close(fd);
		execl(true_path, "true", "chroot-paths", (char *)NULL);
		err(1, "execl %s", true_path);
	}
	close(ready[1]);
	close(go[0]);

	/*
	 * Let the child go, or stop it on an error, then clean up before any
	 * check: closing go makes it exit.
	 */
	snap_cwd[0] = 0;
	opened = 0;
	if (qread(ready[0], &c, 1) == 1) {
		qa->flags |= QQ_FILE;
		if (quark_queue_open(&qq, qa) != 0)
			warn("quark_queue_open");
		else {
			opened = 1;
			qp = quark_process_lookup(&qq, child);
			if (qp != NULL && qp->cwd != NULL)
				strlcpy(snap_cwd, qp->cwd, sizeof(snap_cwd));
			if (qwrite(go[1], "g", 1) == -1)
				warn("write go");
		}
	}
	close(go[1]);
	close(ready[0]);
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	ctr_cleanup(dir, NULL, NULL);
	if (!opened)
		errx(1, "chroot child isn't ready or the queue didn't open");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "chroot child didn't exit cleanly");
	assert_str("snapshot cwd", snap_cwd, real);

	bzero(&w, sizeof(w));
	w.pid = child;
	w.exe = mntns ? exe : true_exe;
	/* With the flag, live paths match the snapshot */
	w.cwd = mntns ? snap_cwd : "/";
	w.file = mntns ? file : "/chroot-file";
	drain_path_wants(&qq, &w, 1);

	quark_queue_close(&qq);
}

/* Both path modes, whatever quark-test -R says */
static int
t_chroot_paths(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue_attr	a;

	a = *qa;
	a.flags &= ~QQ_MNTNS_PATHS;
	chroot_paths(t, &a);
	a = *qa;
	a.flags |= QQ_MNTNS_PATHS;
	chroot_paths(t, &a);

	return (0);
}

static int
t_shmget(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_shm		*qshm;
	int				 id;

	qa->flags |= QQ_SHM;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600)) == -1)
		err(1, "shmget");
	qev = drain_for_pid(&qq, getpid());

	assert(qev->events & QUARK_EV_SHM);
	qshm = qev->shm;
	assert(qshm->kind == QUARK_SHM_SHMGET);
	assert(qshm->shmget_key == IPC_PRIVATE);
	assert(qshm->shmget_shmflg == (IPC_CREAT | 0600));
	assert(qshm->shmget_size == 4096);

	if (shmctl(id, IPC_RMID, NULL) == -1)
		err(1, "shmctl");

	quark_queue_close(&qq);

	return (0);
}

#ifndef NO_MEMFD
#define HUGETLB_SHMFLG	(IPC_CREAT | SHM_HUGETLB | SHM_NORESERVE | 0600)

/*
 * The kernel registers hugetlbfs only when it supports at least one huge
 * page size, failing to read the list is an error, not a lack of support.
 */
static int
hugetlbfs_registered(void)
{
	FILE	*f;
	char	*line, *fs;
	size_t	 linecap;
	int	 found;

	if ((f = fopen("/proc/filesystems", "r")) == NULL)
		err(1, "fopen /proc/filesystems");
	line = NULL;
	linecap = 0;
	found = 0;
	while (getline(&line, &linecap, f) != -1) {
		line[strcspn(line, "\n")] = 0;
		fs = strrchr(line, '\t');
		fs = fs != NULL ? fs + 1 : line;
		if (!strcmp(fs, "hugetlbfs")) {
			found = 1;
			break;
		}
	}
	if (ferror(f))
		err(1, "getline /proc/filesystems");
	free(line);
	fclose(f);

	return (found);
}

/*
 * Create and remove a SHM_HUGETLB segment, SHM_NORESERVE lets it succeed
 * without reserved huge pages. Only success proves hugetlb_file_setup() was
 * called, shmget(2) can fail before it (shmall, LSM) while SHMGET is still
 * emitted at syscall entry.
 */
static int
shmget_hugetlb(void)
{
	int	id;

	if ((id = shmget(IPC_PRIVATE, 2 * 1024 * 1024, HUGETLB_SHMFLG)) == -1)
		return (-1);
	if (shmctl(id, IPC_RMID, NULL) == -1)
		err(1, "shmctl");

	return (0);
}

/* The next event of this process must be the SHMGET of shmget_hugetlb() */
static void
expect_shmget_hugetlb(struct quark_queue *qq)
{
	const struct quark_event	*qev;
	const struct quark_shm		*qshm;

	if (shmget_hugetlb() == -1)
		err(1, "shmget(SHM_HUGETLB)");
	qev = drain_for_pid(qq, getpid());
	assert(qev->events & QUARK_EV_SHM);
	qshm = qev->shm;
	assert(qshm->kind == QUARK_SHM_SHMGET);
	assert(qshm->shmget_key == IPC_PRIVATE);
	assert(qshm->shmget_shmflg == HUGETLB_SHMFLG);
}

/* The default huge page size, the one MAP_HUGETLB uses without MAP_HUGE_* */
static size_t
default_hugepagesize(void)
{
	FILE	*f;
	char	*line;
	size_t	 linecap, kb;

	if ((f = fopen("/proc/meminfo", "r")) == NULL)
		err(1, "fopen /proc/meminfo");
	line = NULL;
	linecap = 0;
	kb = 0;
	while (getline(&line, &linecap, f) != -1) {
		if (sscanf(line, "Hugepagesize: %zu kB", &kb) == 1)
			break;
	}
	if (ferror(f))
		err(1, "getline /proc/meminfo");
	free(line);
	fclose(f);
	if (kb == 0)
		errx(1, "no Hugepagesize in /proc/meminfo");

	return (kb * 1024);
}

/*
 * Map and unmap anonymous huge pages. The kernel sets up their file with
 * hugetlb_file_setup(), named anon_hugepage, before it maps anything, and
 * MAP_NORESERVE lets it succeed without reserved huge pages. Unlike
 * shmget_hugetlb() it needs no privileges. It yields no event.
 */
static void
mmap_hugetlb(void)
{
	void	*p;
	size_t	 len;

	len = default_hugepagesize();
	p = mmap(NULL, len, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_NORESERVE, -1, 0);
	if (p == MAP_FAILED)
		err(1, "mmap(MAP_HUGETLB)");
	if (munmap(p, len) == -1)
		err(1, "munmap");
}

/*
 * The next event of this process must be the MEMFD_CREATE of a memfd_create(2)
 * of name without flags. With stale state a bogus MEMFD_CREATE for the
 * preceding file setup, like SYSV00000000 of shmget(2) or anon_hugepage of
 * mmap(2), comes first.
 */
static void
expect_memfd_sentinel(struct quark_queue *qq, const char *name)
{
	const struct quark_event	*qev;
	const struct quark_shm		*qshm;
	char				 path[64];
	int				 fd;

	if ((fd = memfd_create(name, 0)) == -1)
		err(1, "memfd_create");
	close(fd);
	snprintf(path, sizeof(path), "memfd:%s", name);
	qev = drain_for_pid(qq, getpid());
	assert(qev->events & QUARK_EV_SHM);
	qshm = qev->shm;
	assert(qshm->kind == QUARK_SHM_MEMFD_CREATE);
	assert(!strcmp(qshm->path, path));
	assert(qshm->memfd_create_flags == 0);
}
#endif	/* NO_MEMFD */

/*
 * memfd_create(2) events are emitted from {shmem,hugetlb}_file_setup() using
 * state saved at syscall entry. A SHM_HUGETLB shmget(2) and a MAP_HUGETLB
 * mmap(2) also go through hugetlb_file_setup(), so after a memfd_create(2),
 * successful or not, they must not yield a bogus MEMFD_CREATE. A MFD_HUGETLB
 * memfd_create(2) must still yield its MEMFD_CREATE.
 */
static int
t_memfd_stale_state(const struct test *t, struct quark_queue_attr *qa)
{
#ifdef NO_MEMFD
	warnx("%s: compiled with NO_MEMFD, skipping", __func__);
	return (0);
#else
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_shm		*qshm;
	int				 fd, hugetlb;

	/* Without hugetlb QQ_SHM may not load, its probes hook hugetlb */
	if (!hugetlbfs_registered()) {
		warnx("%s: no hugetlb support, skipping", __func__);
		return (0);
	}

	/*
	 * The shmget(2) check needs SHM_HUGETLB segments: valgrind drops the
	 * flag, and creating one needs CAP_IPC_LOCK or vm.hugetlb_shm_group
	 * membership, a runner that can load BPF may have neither. Without
	 * them, still run the other checks. Any other failure is an error, see
	 * shmget_hugetlb().
	 */
	hugetlb = 1;
	if (in_valgrind) {
		warnx("%s: valgrind ignores SHM_HUGETLB, skipping shmget checks",
		    __func__);
		hugetlb = 0;
	} else if (shmget_hugetlb() == -1) {
		if (errno != EPERM)
			err(1, "shmget(SHM_HUGETLB)");
		warnx("%s: can't create SHM_HUGETLB segments, skipping shmget "
		    "checks", __func__);
		hugetlb = 0;
	}

	qa->flags |= QQ_SHM;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* A memfd_create(2) that sets up its file */
	if ((fd = memfd_create("t_memfd_stale_state-first", MFD_CLOEXEC)) == -1) {
		if (errno == ENOTSUP || errno == ENOSYS) {
			warn("old kernel, skipping memfd_create");
			quark_queue_close(&qq);

			return (0);
		}
		err(1, "memfd_create");
	}
	close(fd);
	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_SHM);
	qshm = qev->shm;
	assert(qshm->kind == QUARK_SHM_MEMFD_CREATE);
	assert(qshm->memfd_create_flags == MFD_CLOEXEC);
	assert(!strcmp(qshm->path, "memfd:t_memfd_stale_state-first"));

	/*
	 * A MFD_HUGETLB memfd_create(2) sets up its file with
	 * hugetlb_file_setup(), this is the only check that the hugetlb hook
	 * emits, the ones below only check that it doesn't. It needs neither
	 * privileges nor reserved huge pages, the kernel checks those for
	 * SHM_HUGETLB only and passes VM_NORESERVE with size 0.
	 */
	if ((fd = memfd_create("t_memfd_stale_state-huge",
	    MFD_HUGETLB | MFD_CLOEXEC)) == -1) {
		if (errno != ENODEV && errno != ENOENT)
			err(1, "memfd_create(MFD_HUGETLB)");
		warn("%s: no default huge page size, skipping MFD_HUGETLB",
		    __func__);
	} else {
		close(fd);
		qev = drain_for_pid(&qq, getpid());
		assert(qev->events & QUARK_EV_SHM);
		qshm = qev->shm;
		assert(qshm->kind == QUARK_SHM_MEMFD_CREATE);
		assert(qshm->memfd_create_flags == (MFD_HUGETLB | MFD_CLOEXEC));
		assert(!strcmp(qshm->path, "memfd:t_memfd_stale_state-huge"));
	}

	if (hugetlb) {
		expect_shmget_hugetlb(&qq);
		expect_memfd_sentinel(&qq, "t_memfd_stale_state-sentinel1");
	}

	/*
	 * A memfd_create(2) that fails before setting up a file, no flag uses
	 * the top bit without MFD_HUGETLB, so it yields no event but its state
	 * is saved at syscall entry all the same and outlives the syscall. The
	 * next file setup of this thread finds it, only the name tells it
	 * apart from a memfd. Without privileges, as the mmap(2) needs none.
	 */
	if ((fd = memfd_create("t_memfd_stale_state-einval", 1U << 31)) != -1)
		errx(1, "memfd_create with an invalid flag succeeded");
	if (errno != EINVAL)
		err(1, "memfd_create with an invalid flag");
	mmap_hugetlb();
	expect_memfd_sentinel(&qq, "t_memfd_stale_state-sentinel2");

	quark_queue_close(&qq);

	return (0);
#endif	/* NO_MEMFD */
}

/* Ordinary dedup tests do not need an ext4 image or inode-number reuse. */
static void
test_fs_tmpfs(struct test_fs *fs)
{
	bzero(fs, sizeof(*fs));
	fs->loop_fd = -1;
	strlcpy(fs->dir, "/tmp/quark-test-fs.XXXXXX", sizeof(fs->dir));
	if (unshare(CLONE_NEWNS) == -1 ||
	    mount(NULL, "/", "", MS_REC | MS_PRIVATE, NULL) == -1 ||
	    mkdtemp(fs->dir) == NULL ||
	    mount("tmpfs", fs->dir, "tmpfs", MS_NODEV | MS_NOSUID, NULL) == -1)
		err(1, "tmpfs test filesystem");
}

static int
test_fs_create(const char *path)
{
	int fd;

	if ((fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600)) == -1 ||
	    ftruncate(fd, 4096) == -1)
		err(1, "create test file");
	return (fd);
}

static int
t_mprotect(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct test_fs			 fs;
	char				 path[128], path2[128];
	const struct quark_event	*qev;
	const struct quark_mprotect	*qmprotect;
	void				*addr[4];
	void				*file_addr;
	void				*file2_addr;
	void				*suppressed_addr;
	const size_t			 len = 4096;
	struct stat			 st, st2;
	int				 fd2;
	const int			 expected[] = {
		PROT_EXEC,
		PROT_READ | PROT_EXEC,
		PROT_WRITE | PROT_EXEC,
		PROT_READ | PROT_WRITE | PROT_EXEC,
	};
	const int			 suppressed[] = {
		PROT_NONE,
		PROT_READ,
		PROT_WRITE,
		PROT_READ | PROT_WRITE,
	};
	int				 fd;
	int				 saw[nitems(expected)] = { 0 };
	size_t				 i, j;
	int				 seen = 0;

	test_fs_tmpfs(&fs);
	qa->flags |= QQ_MPROTECT;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	suppressed_addr = mmap(NULL, len, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (suppressed_addr == MAP_FAILED)
		err(1, "mmap");

	/* Non-executable effective protections must not enter the ring buffer. */
	for (i = 0; i < nitems(suppressed); i++) {
		if (mprotect(suppressed_addr, len, suppressed[i]) == -1)
			err(1, "mprotect");
	}

	/* Requests rejected before the LSM hook must not enter the ring buffer. */
	if (mprotect((void *)(uintptr_t)1, len, PROT_EXEC) != -1)
		errx(1, "unaligned mprotect unexpectedly succeeded");

	for (i = 0; i < nitems(expected); i++) {
		addr[i] = mmap(NULL, len, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (addr[i] == MAP_FAILED)
			err(1, "mmap");
		if (mprotect(addr[i], len, expected[i]) == -1)
			err(1, "mprotect");
	}

	while (seen < (int)nitems(expected)) {
		qev = drain_for_pid(&qq, getpid());
		if (!(qev->events & QUARK_EV_MPROTECT))
			continue;
		qmprotect = &qev->mprotect;
		for (i = 0; i < nitems(expected); i++) {
			if (qmprotect->req_prot == (u64)expected[i] &&
			    qmprotect->vma_start <= (u64)(uintptr_t)addr[i] &&
			    qmprotect->vma_end >=
			    (u64)(uintptr_t)addr[i] + len)
				break;
		}
		if (i == nitems(expected)) {
			errx(1, "unexpected mprotect attempt req_prot 0x%llx",
			    (unsigned long long)qmprotect->req_prot);
		}
		assert(qmprotect->prev_prot == (PROT_READ | PROT_WRITE));
		assert(qmprotect->effective_prot == (u64)expected[i]);
		assert(!qmprotect->file_backed);
		assert(qmprotect->inode == 0);
		assert(!saw[i]);
		saw[i] = 1;
		seen++;
	}

	for (i = 0; i < nitems(saw); i++)
		assert(saw[i]);

	/*
	 * A repeated transition must not produce a second event for the same
	 * process life: flip addr[0] back and redo the identical RW->X change.
	 * The file-backed event drained below doubles as the sentinel; if the
	 * duplicate were wrongly emitted it would be drained first and the
	 * file_backed asserts would trip.
	 */
	if (mprotect(addr[0], len, PROT_READ | PROT_WRITE) == -1)
		err(1, "mprotect");
	if (mprotect(addr[0], len, expected[0]) == -1)
		err(1, "mprotect");

	/* File-backed attempts carry identity and a mount-ns relative path. */
	snprintf(path, sizeof(path), "%s/first", fs.dir);
	fd = test_fs_create(path);
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	file_addr = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file_addr == MAP_FAILED)
		err(1, "mmap");
	if (mprotect(file_addr, len, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect");
	do {
		qev = drain_for_pid(&qq, getpid());
	} while (!(qev->events & QUARK_EV_MPROTECT));
	qmprotect = &qev->mprotect;
	assert(qmprotect->vma_start <= (u64)(uintptr_t)file_addr);
	assert(qmprotect->vma_end >= (u64)(uintptr_t)file_addr + len);
	assert(qmprotect->prev_prot == PROT_READ);
	assert(qmprotect->req_prot == (PROT_READ | PROT_EXEC));
	assert(qmprotect->effective_prot == (PROT_READ | PROT_EXEC));
	assert(qmprotect->file_backed);
	assert(qmprotect->inode == (u64)st.st_ino);
	assert(qmprotect->dev_major == (u32)major(st.st_dev));
	assert(qmprotect->dev_minor == (u32)minor(st.st_dev));
	assert(qmprotect->path != NULL);
	assert(strcmp(qmprotect->path, path) == 0);

	/*
	 * File-backed transitions are deduplicated per file. Redo the same
	 * R->RX on the first file, which must not be reported, then do it on
	 * a second file, which must. The second file's event doubles as the
	 * sentinel: if the repeat were wrongly emitted it would be drained
	 * first and the identity asserts would trip.
	 */
	if (mprotect(file_addr, len, PROT_READ) == -1)
		err(1, "mprotect");
	if (mprotect(file_addr, len, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect");
	snprintf(path2, sizeof(path2), "%s/second", fs.dir);
	fd2 = test_fs_create(path2);
	if (fstat(fd2, &st2) == -1)
		err(1, "fstat");
	assert(st2.st_ino != st.st_ino || st2.st_dev != st.st_dev);
	file2_addr = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd2, 0);
	if (file2_addr == MAP_FAILED)
		err(1, "mmap");
	if (mprotect(file2_addr, len, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect");
	do {
		qev = drain_for_pid(&qq, getpid());
	} while (!(qev->events & QUARK_EV_MPROTECT));
	qmprotect = &qev->mprotect;
	assert(qmprotect->vma_start <= (u64)(uintptr_t)file2_addr);
	assert(qmprotect->vma_end >= (u64)(uintptr_t)file2_addr + len);
	assert(qmprotect->prev_prot == PROT_READ);
	assert(qmprotect->effective_prot == (PROT_READ | PROT_EXEC));
	assert(qmprotect->file_backed);
	assert(qmprotect->inode == (u64)st2.st_ino);
	assert(qmprotect->dev_major == (u32)major(st2.st_dev));
	assert(qmprotect->dev_minor == (u32)minor(st2.st_dev));
	assert(qmprotect->path != NULL);
	assert(strcmp(qmprotect->path, path2) == 0);

#ifdef SYS_pkey_mprotect
	/* The common LSM hook also observes pkey_mprotect without another probe. */
	{
		void *pkey_addr;

		/*
		 * Map read-only so this is an R->X transition: the RW->X id
		 * was consumed by expected[0] above and would be deduplicated.
		 */
		pkey_addr = mmap(NULL, len, PROT_READ,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (pkey_addr == MAP_FAILED)
			err(1, "mmap");
		if (syscall(SYS_pkey_mprotect, pkey_addr, len, PROT_EXEC, -1) == -1) {
			if (errno != ENOSYS && errno != EINVAL)
				err(1, "pkey_mprotect");
		} else {
			do {
				qev = drain_for_pid(&qq, getpid());
			} while (!(qev->events & QUARK_EV_MPROTECT));
			qmprotect = &qev->mprotect;
			assert(qmprotect->vma_start <= (u64)(uintptr_t)pkey_addr);
			assert(qmprotect->vma_end >=
			    (u64)(uintptr_t)pkey_addr + len);
			assert(qmprotect->prev_prot == PROT_READ);
			assert(qmprotect->req_prot == PROT_EXEC);
			assert(qmprotect->effective_prot == PROT_EXEC);
			assert(!qmprotect->file_backed);
		}
		if (munmap(pkey_addr, len) == -1)
			err(1, "munmap");
	}
#endif

	if (munmap(suppressed_addr, len) == -1)
		err(1, "munmap");
	for (j = 0; j < nitems(addr); j++) {
		if (munmap(addr[j], len) == -1)
			err(1, "munmap");
	}
	if (munmap(file_addr, len) == -1)
		err(1, "munmap");
	if (close(fd) == -1)
		err(1, "close");
	if (munmap(file2_addr, len) == -1)
		err(1, "munmap");
	if (close(fd2) == -1)
		err(1, "close");

	quark_queue_close(&qq);
	if (unlink(path) == -1 || unlink(path2) == -1)
		err(1, "unlink");
	test_fs_close(&fs);

	return (0);
}

static int
t_mprotect_retry(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct test_fs			 fs;
	char				 path[128];
	struct quark_queue_stats		 stats;
	const struct quark_event	*qev;
	struct timespec			 start, now;
	void				*addr, *file_addr;
	struct stat			 st;
	const size_t			 len = 4096;
	const int			 prev[] = {
		PROT_NONE, PROT_READ, PROT_WRITE, PROT_READ | PROT_WRITE,
	};
	const pid_t			 pid = getpid();
	u64				 lost, sentinel_time;
	int				 fd, i, nflood;
	size_t				 which;

	if (in_valgrind) {
		warnx("%s: skipping the ring buffer flood under valgrind",
		    __func__);
		return (0);
	}

	test_fs_tmpfs(&fs);
	qa->flags |= QQ_MPROTECT | QQ_GETPID;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	addr = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
	    -1, 0);
	if (addr == MAP_FAILED)
		err(1, "mmap");
	snprintf(path, sizeof(path), "%s/retry", fs.dir);
	fd = test_fs_create(path);
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	file_addr = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file_addr == MAP_FAILED)
		err(1, "mmap");

	/* GETPID emits on every call without consuming mprotect categories. */
	quark_queue_get_stats(&qq, &stats);
	lost = stats.lost;
	for (nflood = 0; stats.lost == lost; nflood++) {
		if (nflood == 1000000)
			errx(1, "could not fill the ring buffer");
		(void)syscall(SYS_getpid);
		if ((nflood & 255) == 255)
			quark_queue_get_stats(&qq, &stats);
	}

	/*
	 * A smaller anonymous event may still fit after GETPID first fails.
	 * Try fresh transitions until one is confirmed lost, then retry that
	 * exact transition after draining. A file-backed event is larger.
	 */
	for (which = 0; which < nitems(prev); which++) {
		if (mprotect(addr, len, prev[which]) == -1)
			err(1, "mprotect");
		lost = stats.lost;
		if (mprotect(addr, len, PROT_EXEC) == -1)
			err(1, "mprotect");
		quark_queue_get_stats(&qq, &stats);
		if (stats.lost > lost)
			break;
	}
	if (which == nitems(prev))
		errx(1, "no anonymous mprotect drop observed; "
		    "unrelated events may have advanced the loss counter");
	lost = stats.lost;
	if (mprotect(file_addr, len, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect");
	quark_queue_get_stats(&qq, &stats);
	assert(stats.lost > lost);

	/*
	 * Loss counters are host-wide: verify that neither supposedly lost
	 * transition was actually delivered. Drain through a new GETPID event
	 * instead of waiting for unrelated host activity to stop. Its timestamp
	 * distinguishes it from the GETPID events used to fill the ring buffer.
	 */
	if (clock_gettime(CLOCK_BOOTTIME, &now) == -1)
		err(1, "clock_gettime");
	sentinel_time = (u64)now.tv_sec * 1000000000ULL + now.tv_nsec;
	if (clock_gettime(CLOCK_MONOTONIC, &start) == -1)
		err(1, "clock_gettime");
	for (i = 0, now = start; ;
	    (void)clock_gettime(CLOCK_MONOTONIC, &now)) {
		if (now.tv_sec - start.tv_sec >= 30)
			errx(1, "timed out waiting for the GETPID drain sentinel");
		qev = quark_queue_get_event(&qq);
		if (qev != NULL) {
			if ((qev->events & QUARK_EV_MPROTECT) &&
			    qev->process != NULL && qev->process->pid == (u32)pid) {
				if (!qev->mprotect.file_backed &&
				    qev->mprotect.prev_prot == (u64)prev[which] &&
				    qev->mprotect.effective_prot == PROT_EXEC &&
				    qev->mprotect.vma_start <= (u64)(uintptr_t)addr &&
				    qev->mprotect.vma_end >= (u64)(uintptr_t)addr + len)
					errx(1, "anonymous mprotect was delivered; "
					    "the loss counter advanced for another event");
				if (qev->mprotect.file_backed &&
				    qev->mprotect.inode == (u64)st.st_ino &&
				    qev->mprotect.prev_prot == PROT_READ &&
				    qev->mprotect.effective_prot == (PROT_READ | PROT_EXEC) &&
				    qev->mprotect.vma_start <= (u64)(uintptr_t)file_addr &&
				    qev->mprotect.vma_end >= (u64)(uintptr_t)file_addr + len)
					errx(1, "file-backed mprotect was delivered; "
					    "the loss counter advanced for another event");
			}
			if ((qev->events & QUARK_EV_GETPID) &&
			    qev->process != NULL && qev->process->pid == (u32)pid &&
			    qev->time >= sentinel_time)
				break;
		} else if (quark_queue_block(&qq) == -1) {
			err(1, "quark_queue_block");
		}
		/* Retry the sentinel if it was lost while the buffer was full. */
		if ((i++ & 255) == 0 || qev == NULL)
			(void)syscall(SYS_getpid);
	}

	if (mprotect(addr, len, prev[which]) == -1 ||
	    mprotect(addr, len, PROT_EXEC) == -1)
		err(1, "mprotect");
	if (mprotect(file_addr, len, PROT_READ) == -1 ||
	    mprotect(file_addr, len, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect");
	do {
		qev = drain_for_pid(&qq, pid);
	} while (!(qev->events & QUARK_EV_MPROTECT));
	assert(!qev->mprotect.file_backed);
	assert(qev->mprotect.prev_prot == (u64)prev[which]);
	assert(qev->mprotect.effective_prot == PROT_EXEC);
	assert(qev->mprotect.vma_start <= (u64)(uintptr_t)addr);
	assert(qev->mprotect.vma_end >= (u64)(uintptr_t)addr + len);
	do {
		qev = drain_for_pid(&qq, pid);
	} while (!(qev->events & QUARK_EV_MPROTECT));
	assert(qev->mprotect.file_backed);
	assert(qev->mprotect.inode == (u64)st.st_ino);
	assert(qev->mprotect.prev_prot == PROT_READ);
	assert(qev->mprotect.effective_prot == (PROT_READ | PROT_EXEC));

	/* Both delivered transitions must now be suppressed; GETPID is the sentinel. */
	if (mprotect(addr, len, prev[which]) == -1 ||
	    mprotect(addr, len, PROT_EXEC) == -1)
		err(1, "mprotect");
	if (mprotect(file_addr, len, PROT_READ) == -1 ||
	    mprotect(file_addr, len, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect");
	(void)syscall(SYS_getpid);
	do {
		qev = drain_for_pid(&qq, pid);
	} while (!(qev->events & (QUARK_EV_MPROTECT | QUARK_EV_GETPID)));
	assert(qev->events & QUARK_EV_GETPID);
	assert(!(qev->events & QUARK_EV_MPROTECT));

	if (munmap(addr, len) == -1 || munmap(file_addr, len) == -1)
		err(1, "munmap");
	if (close(fd) == -1)
		err(1, "close");
	quark_queue_close(&qq);
	if (unlink(path) == -1)
		err(1, "unlink");
	test_fs_close(&fs);
	return (0);
}

/* GETPID is an ordered sentinel for both the positive and negative case. */
static void
mprotect_file_transition(struct quark_queue *qq, pid_t pid, int fd,
    const char *path, int report)
{
	const struct quark_event	*qev;
	struct stat		 st;
	void			*addr;
	u64			 sentinel_time;
	int			 seen = 0;

	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	if ((addr = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED ||
	    mprotect(addr, 4096, PROT_READ | PROT_EXEC) == -1)
		err(1, "mprotect test file");
	/* Valgrind diagnostics can leave earlier GETPID events in the queue. */
	sentinel_time = ns_clock();
	(void)syscall(SYS_getpid);
	for (;;) {
		qev = drain_for_pid(qq, pid);
		if (qev->events & QUARK_EV_MPROTECT) {
			assert(++seen <= report);
			assert(qev->mprotect.file_backed);
			assert(qev->mprotect.inode == (u64)st.st_ino);
			assert(qev->mprotect.path != NULL);
			assert(!strcmp(qev->mprotect.path, path));
		}
		if ((qev->events & QUARK_EV_GETPID) &&
		    qev->time >= sentinel_time)
			break;
	}
	assert(seen == report);
	if (munmap(addr, 4096) == -1)
		err(1, "munmap");
}

static int
t_mprotect_file_identity(const struct test *t, struct quark_queue_attr *qa)
{
	struct test_fs		fs;
	struct quark_queue	qq;
	struct stat		old, st;
	char			path[128], ramdir[128], rampath[160];
	const pid_t		pid = getpid();
	int			fd, generation, old_generation, i;

	if (test_fs_open(&fs) == -1)
		return (0);
	qa->flags |= QQ_MPROTECT | QQ_GETPID;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	snprintf(path, sizeof(path), "%s/reused", fs.dir);
	fd = test_fs_create(path);
	if (fstat(fd, &old) == -1 ||
	    ioctl(fd, FS_IOC_GETVERSION, &old_generation) == -1)
		err(1, "old inode identity");
	mprotect_file_transition(&qq, pid, fd, path, 1);
	mprotect_file_transition(&qq, pid, fd, path, 0);
	if (close(fd) == -1 || unlink(path) == -1)
		err(1, "remove old file");

	/* Same path and same number: only the generation can distinguish it. */
	for (i = 0; i < 4096; i++) {
		fd = test_fs_create(path);
		if (fstat(fd, &st) == -1 ||
		    ioctl(fd, FS_IOC_GETVERSION, &generation) == -1)
			err(1, "new inode identity");
		if (st.st_ino == old.st_ino && st.st_dev == old.st_dev)
			break;
		if (close(fd) == -1 || unlink(path) == -1)
			err(1, "remove candidate");
	}
	if (i == 4096)
		errx(1, "ext4 fixture did not reuse the inode number");
	assert(generation != old_generation);
	mprotect_file_transition(&qq, pid, fd, path, 1);
	mprotect_file_transition(&qq, pid, fd, path, 0);
	if (close(fd) == -1 || unlink(path) == -1)
		err(1, "remove replacement");

	/* A zero generation on a supported filesystem uses the legacy key. */
	snprintf(path, sizeof(path), "%s/zero-generation", fs.dir);
	fd = test_fs_create(path);
	generation = 0;
	if (ioctl(fd, FS_IOC_SETVERSION, &generation) == -1 ||
	    ioctl(fd, FS_IOC_GETVERSION, &generation) == -1)
		err(1, "zero inode generation");
	assert(generation == 0);
	mprotect_file_transition(&qq, pid, fd, path, 1);
	mprotect_file_transition(&qq, pid, fd, path, 0);
	if (close(fd) == -1 || unlink(path) == -1)
		err(1, "remove zero-generation file");

	/* ramfs has no lifetime generation: retain legacy repeat suppression. */
	snprintf(ramdir, sizeof(ramdir), "%s/ramfs", fs.dir);
	if (mkdir(ramdir, 0700) == -1 ||
	    mount("ramfs", ramdir, "ramfs", MS_NODEV | MS_NOSUID, NULL) == -1)
		err(1, "ramfs");
	snprintf(rampath, sizeof(rampath), "%s/file", ramdir);
	fd = test_fs_create(rampath);
	mprotect_file_transition(&qq, pid, fd, rampath, 1);
	mprotect_file_transition(&qq, pid, fd, rampath, 0);
	if (close(fd) == -1 || unlink(rampath) == -1 ||
	    umount(ramdir) == -1 || rmdir(ramdir) == -1)
		err(1, "remove ramfs");
	quark_queue_close(&qq);
	test_fs_close(&fs);
	return (0);
}

static int
t_shm_open(const struct test *t, struct quark_queue_attr *qa)
{
#ifdef NO_SHM_OPEN
	warnx("%s: compiled without SHM_OPEN", __func__);
#else
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_shm		*qshm;
	int				 fd, fd2;
	char				 path[512];

	qa->flags |= QQ_SHM | QQ_FILE;

	snprintf(path, sizeof(path), "/quark_test-%s-%d", __func__, getpid());
	(void)shm_unlink(path);
	/*
	 * Probes are bugged, a O_CREAT that actually creates a file, shows up
	 * as a FILE events, not a SHM_OPEN.
	 * See https://github.com/elastic/quark/issues/256
	 */
	if ((fd = shm_open(path, O_CREAT | O_RDWR, 0600)) == -1)
		err(1, "shm_open");

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((fd2 = shm_open(path, O_RDWR, 0600)) == -1)
		err(1, "shm_open");

	qev = drain_for_pid(&qq, getpid());
	qshm = qev->shm;

	assert(qev->events & QUARK_EV_SHM);
	assert(qshm->kind == QUARK_SHM_SHM_OPEN);
	assert(strlen(qshm->path) > strlen("/dev/shm"));
	assert(!strcmp(qshm->path + strlen("/dev/shm"), path));

	close(fd2);
	close(fd);
	if (shm_unlink(path) == -1)
		err(1, "shm_unlink");

	quark_queue_close(&qq);
#endif	/* NO_SHM_OPEN */

	return (0);
}

static int
t_tty_load(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;

	qa->flags |= QQ_TTY;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	quark_queue_close(&qq);

	return (0);
}

static int
t_tty(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_tty		*qtty;
	pid_t				 pid;
	struct winsize			 winsize;
	const char			*data	  = "oh hai from the tty test ";
	size_t				 data_len = strlen(data);
	int				 status;

	if (!isatty(STDOUT_FILENO)) {
		warnx("stdout is not a tty, skipping");
		return (0);
	}

	if (getenv("QUARK_INITRAMFS") != NULL) {
		warnx("no tty events in initramfs, skipping");
		return (0);
	}

	if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &winsize) == -1)
		err(1, "ioctl TIOCGWINSZ");

	qa->flags |= QQ_TTY;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	if ((pid = fork()) == -1)
		err(1, "fork");

	/* child */
	if (pid == 0) {
		fputs(data, stdout);
		fflush(stdout);
		fputs(data, stdout);
		fflush(stdout);
		fputs(data, stdout);
		fflush(stdout);
		exit(0);
	}

	/* parent */
	if (waitpid(pid, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "tty child didn't exit cleanly");

	qev = drain_for_pid(&qq, pid); /* FORK */
	qev = drain_for_pid(&qq, pid); /* TTY */

	assert(qev->events == QUARK_EV_TTY);
	qtty = qev->tty;
	assert(qtty->cols == winsize.ws_col);
	assert(qtty->rows == winsize.ws_row);
	assert(qtty->total_len == 3 * data_len);
	assert(qtty->data_len == data_len);
	assert(!memcmp(qtty->data, data, data_len));
	assert(!memcmp(qtty->next->data, data, data_len));
	assert(!memcmp(qtty->next->next->data, data, data_len));
	assert(qtty->next->next->next == NULL);
	assert(qtty->truncated == 0);

	quark_queue_close(&qq);

	return (0);
}

static int
t_sock_conn(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	pid_t				 child;
	u16				 bound_port;

	qa->flags |= QQ_SOCK_CONN;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	child = fork_sock_write(18888, SOCK_STREAM, &bound_port);

	/* QUARK_EV_FORK */
	qev = drain_for_pid(&qq, child);
	assert(qev->events == QUARK_EV_FORK);

	/* SOCK_CONN_ESTABLISHED */
	qev = drain_for_pid(&qq, child);
	assert(qev->events == QUARK_EV_SOCK_CONN_ESTABLISHED);
	assert(qev->process != NULL);
	assert((pid_t)qev->process->pid == child);
	assert(qev->socket != NULL);
	assert(qev->socket->established_time > 0);
	assert(qev->socket->conn_origin == SOCK_CONN_CONNECT);
	assert((pid_t)qev->socket->pid_origin == child);
	assert((pid_t)qev->socket->pid_last_use == child);
	assert(qev->socket->local.af == AF_INET);
	assert(qev->socket->local.u.addr4 == htonl(INADDR_LOOPBACK));
	assert(qev->socket->local.port == bound_port);
	assert(qev->socket->remote.af == AF_INET);
	assert(qev->socket->remote.u.addr4 == htonl(INADDR_LOOPBACK));
	assert(qev->socket->remote.port == htons(18888));
	assert(qev->socket->close_time == 0);
	assert(qev->socket->bytes_received == 0);
	assert(qev->socket->bytes_sent == 0);

	/* SOCK_CONN_CLOSED */
	qev = drain_for_pid(&qq, child);
	assert(qev->events == QUARK_EV_SOCK_CONN_CLOSED);
	assert(qev->process != NULL);
	assert((pid_t)qev->process->pid == child);
	assert(qev->socket != NULL);
	assert(qev->socket->established_time > 0);
	assert(qev->socket->conn_origin == SOCK_CONN_CONNECT);
	assert((pid_t)qev->socket->pid_origin == child);
	assert((pid_t)qev->socket->pid_last_use == child);
	assert(qev->socket->local.af == AF_INET);
	assert(qev->socket->local.u.addr4 == htonl(INADDR_LOOPBACK));
	assert(qev->socket->local.port == bound_port);
	assert(qev->socket->remote.af == AF_INET);
	assert(qev->socket->remote.u.addr4 == htonl(INADDR_LOOPBACK));
	assert(qev->socket->remote.port == htons(18888));
	assert(qev->socket->close_time > 0);
	assert(qev->socket->bytes_received == 0);
	assert(qev->socket->bytes_sent == strlen(PATTERN));

	/* QUARK_EV_EXIT */
	qev = drain_for_pid(&qq, child);
	assert(qev->events == QUARK_EV_EXIT);

	quark_queue_close(&qq);

	return (0);
}

static void
sock_conn_disconnect(struct quark_queue *qq, int af, enum disconnect_how how)
{
	const struct quark_event	*qev;
	struct quark_sockaddr		 local;
	pid_t				 child;
	u64				 sent;
	u16				 port;

	child = fork_sock_disconnect(af, how, &port);
	if (how == DISCONNECT_ABORT || how == DISCONNECT_UNSPEC)
		sent = strlen(PATTERN);
	else
		sent = 0;

	/* QUARK_EV_FORK */
	qev = drain_for_pid(qq, child);
	assert(qev->events == QUARK_EV_FORK);

	/* SOCK_CONN_ESTABLISHED */
	qev = drain_for_pid(qq, child);
	assert(qev->events == QUARK_EV_SOCK_CONN_ESTABLISHED);
	assert(qev->socket != NULL);
	assert(qev->socket->conn_origin == SOCK_CONN_CONNECT);
	assert(qev->socket->local.af == af);
	assert(qev->socket->remote.af == af);
	assert(qev->socket->remote.port == port);
	local = qev->socket->local;

	/*
	 * SOCK_CONN_CLOSED must carry the tuple of the connect, otherwise quark
	 * makes up a socket for it and the one above is never closed.
	 */
	qev = drain_for_pid(qq, child);
	assert(qev->events == QUARK_EV_SOCK_CONN_CLOSED);
	assert(qev->socket != NULL);
	assert(qev->socket->conn_origin == SOCK_CONN_CONNECT);
	assert(qev->socket->close_time > 0);
	assert(qev->socket->local.port == local.port);
	assert(!memcmp(&qev->socket->local.u, &local.u, sizeof(local.u)));
	assert(qev->socket->remote.port == port);
	assert(qev->socket->bytes_received == 0);
	assert(qev->socket->bytes_sent == sent);

	/* QUARK_EV_EXIT, the close must not be reported twice */
	qev = drain_for_pid(qq, child);
	assert(qev->events == QUARK_EV_EXIT);
}

static int
t_sock_conn_disconnect(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		qq;
	const int			afs[] = { AF_INET, AF_INET6 };
	const enum disconnect_how	hows[] = {
		DISCONNECT_REFUSED, DISCONNECT_REFUSED_NONBLOCK,
		DISCONNECT_ABORT, DISCONNECT_UNSPEC
	};
	size_t				i, j;

	qa->flags |= QQ_SOCK_CONN;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	for (i = 0; i < nitems(afs); i++) {
		if (afs[i] == AF_INET6 && !have_ipv6()) {
			warnx("%s: no IPv6 support, skipping AF_INET6", t->name);
			continue;
		}
		for (j = 0; j < nitems(hows); j++)
			sock_conn_disconnect(&qq, afs[i], hows[j]);
	}

	quark_queue_close(&qq);

	return (0);
}

static void
state_map_tcp_connect(struct quark_queue *qq, int af, const char *step)
{
	struct sockaddr_storage		 ss;
	const struct quark_event	*qev;
	socklen_t			 sslen;
	int				 lfd, cfd;

	lfd = local_listen(af, 0, SOCK_STREAM, 0);
	sslen = sizeof(ss);
	if (getsockname(lfd, (struct sockaddr *)&ss, &sslen) == -1)
		err(1, "getsockname");
	if ((cfd = socket(af, SOCK_STREAM, 0)) == -1)
		err(1, "socket");
	if (connect(cfd, (struct sockaddr *)&ss, sslen) == -1)
		err(1, "connect");
	assert_no_bpf_state(qq, step);
	close(cfd);
	close(lfd);

	qev = drain_for_pid(qq, getpid());
	assert(qev->events == QUARK_EV_SOCK_CONN_ESTABLISHED);
	assert(qev->socket != NULL);
	assert(qev->socket->conn_origin == SOCK_CONN_CONNECT);
	assert(qev->socket->remote.af == af);
	assert(qev->socket->remote.port == sockaddr_port(&ss));

	qev = drain_for_pid(qq, getpid());
	assert(qev->events == QUARK_EV_SOCK_CONN_CLOSED);
	assert(qev->socket != NULL);
	assert(qev->socket->remote.af == af);
	assert(qev->socket->remote.port == sockaddr_port(&ss));
}

/*
 * Exercise every operation that stores per-thread state in the shared BPF
 * state map and verify that no entry for the calling thread remains in the
 * map, regardless of op.
 */
static void
run_bpf_state_map(struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_file		*qf;
	struct stat			 st;
	struct iovec			 iov;
	char				 path[] = "/tmp/quark-test.XXXXXX";
	char				 newpath[sizeof(path) + 6];
	char				 gone[sizeof(path) + 5];
	char				 buf[] = "x";
	int				 fd, pfd[2];

	if (pipe(pfd) == -1)
		err(1, "pipe");

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* FS_CREATE */
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");
	assert_no_bpf_state(&qq, "create");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_CREATE, 0, path);

	/* CHMOD */
	if (chmod(path, 0640) == -1)
		err(1, "chmod");
	assert_no_bpf_state(&qq, "chmod");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_PERMS, path);

	/* WRITE: regular file and non-regular file (early return) */
	if (write(fd, buf, 1) != 1)
		err(1, "write");
	assert_no_bpf_state(&qq, "write");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	if (write(pfd[1], buf, 1) != 1)
		err(1, "write pipe");
	assert_no_bpf_state(&qq, "write pipe");

	/* WRITEV: regular file and non-regular file (early return) */
	iov.iov_base = buf;
	iov.iov_len = 1;
	if (writev(fd, &iov, 1) != 1)
		err(1, "writev");
	assert_no_bpf_state(&qq, "writev");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);
	if (writev(pfd[1], &iov, 1) != 1)
		err(1, "writev pipe");
	assert_no_bpf_state(&qq, "writev pipe");

	/* TRUNCATE */
	if (ftruncate(fd, 0) == -1)
		err(1, "ftruncate");
	assert_no_bpf_state(&qq, "ftruncate");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);

	/* VFS_TRUNCATE: failed (EISDIR) and succeeded */
	if (truncate("/tmp", 0) != -1 || errno != EISDIR)
		err(1, "truncate /tmp");
	assert_no_bpf_state(&qq, "failed truncate");
	if (truncate(path, 0) == -1)
		err(1, "truncate");
	assert_no_bpf_state(&qq, "truncate");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_CONTENT, path);

	/* CHOWN */
	if (chown(path, getuid(), getgid()) == -1)
		err(1, "chown");
	assert_no_bpf_state(&qq, "chown");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_MODIFY,
	    QUARK_FILE_CH_OWNER, path);

	/* RENAME: failed (ENOENT) and succeeded */
	if (snprintf(newpath, sizeof(newpath), "%s.moved", path) >=
	    (int)sizeof(newpath))
		errx(1, "newpath too long");
	if (snprintf(gone, sizeof(gone), "%s.gone", path) >= (int)sizeof(gone))
		errx(1, "gone too long");
	if (rename(gone, newpath) != -1 || errno != ENOENT)
		err(1, "rename %s", gone);
	assert_no_bpf_state(&qq, "failed rename");
	if (rename(path, newpath) == -1)
		err(1, "rename");
	assert_no_bpf_state(&qq, "rename");
	qev = drain_for_pid(&qq, getpid());
	assert(qev->events == QUARK_EV_FILE);
	qf = qev->file;
	assert(qf != NULL);
	assert(qf->inode == st.st_ino);
	assert(qf->op_mask == QUARK_FILE_OP_MOVE);
	assert_file_path(qf, newpath);
	assert(qf->old_path != NULL && strcmp(qf->old_path, path) == 0);

	/* UNLINK: failed (ENOENT) and succeeded */
	if (unlink(gone) != -1 || errno != ENOENT)
		err(1, "unlink %s", gone);
	assert_no_bpf_state(&qq, "failed unlink");
	if (unlink(newpath) == -1)
		err(1, "unlink");
	assert_no_bpf_state(&qq, "unlink");
	drain_file_event(&qq, st.st_ino, QUARK_FILE_OP_REMOVE, 0, newpath);

	/* TCP_V4_CONNECT */
	state_map_tcp_connect(&qq, AF_INET, "tcp_v4_connect");

	/* TCP_V6_CONNECT */
	if (have_ipv6())
		state_map_tcp_connect(&qq, AF_INET6, "tcp_v6_connect");
	else
		warnx("%s: no IPv6 support, skipping TCP_V6_CONNECT", __func__);

#ifndef NO_MEMFD
	/* MEMFD_CREATE */
	if (qa->flags & QQ_SHM) {
		const struct quark_shm	*qshm;
		int			 mfd;

		if ((mfd = memfd_create("t_bpf_state_map", MFD_CLOEXEC)) == -1) {
			if (errno != ENOTSUP && errno != ENOSYS)
				err(1, "memfd_create");
			warn("old kernel, skipping memfd_create");
		} else {
			close(mfd);
			assert_no_bpf_state(&qq, "memfd_create");
			qev = drain_for_pid(&qq, getpid());
			assert(qev->events & QUARK_EV_SHM);
			qshm = qev->shm;
			assert(qshm != NULL);
			assert(qshm->kind == QUARK_SHM_MEMFD_CREATE);
			assert(qshm->memfd_create_flags == MFD_CLOEXEC);
			assert(!strcmp(qshm->path, "memfd:t_bpf_state_map"));
		}
	}
#endif

	quark_queue_close(&qq);
	close(pfd[0]);
	close(pfd[1]);
	close(fd);
}

static int
t_bpf_state_map(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue_attr	 kqa;

	qa->flags |= QQ_FILE | QQ_SOCK_CONN;
#ifndef NO_MEMFD
	if (hugetlbfs_registered())
		qa->flags |= QQ_SHM;
	else
		warnx("%s: no hugetlb support, skipping MEMFD_CREATE", __func__);
#endif
	run_bpf_state_map(qa);

	/*
	 * Also test the kprobe fallback when QUARK_BPF_KPROBE is not already
	 * set, so default runs exercise the eight kprobe-only states too.
	 */
	if (getenv("QUARK_BPF_KPROBE") == NULL) {
		kqa = *qa;
		if (setenv("QUARK_BPF_KPROBE", "1", 1) == -1)
			err(1, "setenv");
		run_bpf_state_map(&kqa);
		if (unsetenv("QUARK_BPF_KPROBE") == -1)
			err(1, "unsetenv");
	}

	return (0);
}

static int
t_namespace(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	pid_t				 child;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	child = fork_exec_nop();
	qev = drain_for_pid(&qq, child);

	assert(qev->process != NULL);
	assert(qev->process->proc_uts_inonum == sproc_self_namespace("ns/uts"));
	assert(qev->process->proc_ipc_inonum == sproc_self_namespace("ns/ipc"));
	assert(qev->process->proc_mnt_inonum == sproc_self_namespace("ns/mnt"));
	assert(qev->process->proc_net_inonum == sproc_self_namespace("ns/net"));

	quark_queue_close(&qq);

	return (0);
}

static int
t_cache_grace(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_process	*qp;
	pid_t				 child;

	/*
	 * Default grace time would slow down this test too much
	 */
	qa->cache_grace_time = 100;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/*
	 * Check that we ourselves exist before getting events, meaning we came
	 * from /proc scraping
	 */
	qp = quark_process_lookup(&qq, getpid());
	assert(qp != NULL);
	assert((pid_t)qp->pid == getpid());

	/*
	 * Fork a child, drain until we see it.
	 */
	child = fork_exec_nop();
	(void)drain_for_pid(&qq, child);
	/* Must be in cache now */
	qp = quark_process_lookup(&qq, child);
	assert(qp != NULL);
	assert((pid_t)qp->pid == child);
	/*
	 * Wait the configured cache_grace_time, run a dummy get_event to
	 * trigger the removal, ensure child is gone.
	 */
	msleep(qa->cache_grace_time);
	(void)quark_queue_get_event(&qq);

	assert(quark_process_lookup(&qq, child) == NULL);

	quark_queue_close(&qq);

	return (0);
}

/*
 * A child that outlives its parent by more than the grace time still points to
 * it as its parent, group leader and session leader. The kernel makes us the
 * parent of the orphans, a child only takes that parent when it execs.
 */
static int
t_relations_orphan(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 a, kids[2];
	int				 fds[2], i, seen;
	u64				 start;

	qa->flags |= QQ_RELATIONS;
	qa->cache_grace_time = 100;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	/* Become the parent of orphaned descendants */
	if (prctl(PR_SET_CHILD_SUBREAPER, 1) == -1)
		err(1, "prctl");
	if (pipe(fds) == -1)
		err(1, "pipe");
	if ((a = fork()) == -1)
		err(1, "fork");
	if (a == 0) {
		if (setsid() == -1)
			err(1, "setsid");
		/* Both outlive a past its grace time, the second execs */
		for (i = 0; i < 2; i++) {
			if ((kids[i] = fork()) == -1)
				err(1, "fork");
			if (kids[i] != 0)
				continue;
			msleep(qa->hold_time + qa->cache_grace_time * 3);
			if (i == 1)
				execlp("true", "true", NULL);
			_exit(0);
		}
		if (write(fds[1], kids, sizeof(kids)) != sizeof(kids))
			err(1, "write");
		_exit(0);
	}
	if (read(fds[0], kids, sizeof(kids)) != sizeof(kids))
		err(1, "read");
	if (waitpid(a, NULL, 0) == -1)
		err(1, "waitpid");
	close(fds[0]);
	close(fds[1]);

	start = ns_clock();
	for (seen = 0; seen != 3;) {
		assert(ns_clock() - start < 10ULL * NS_PER_S);
		qev = drain_any(&qq);
		qp = qev->process;
		if (qp == NULL)
			continue;
		if ((pid_t)qp->pid == kids[0] && (qev->events & QUARK_EV_EXIT)) {
			assert(qp->parent != NULL);
			assert((pid_t)qp->parent->pid == a);
			assert(qp->parent->flags & QUARK_F_EXIT);
			assert((pid_t)qp->proc_ppid == a);
			assert(qp->group_leader == qp->parent);
			assert(qp->session_leader == qp->parent);
			seen |= 1;
		} else if ((pid_t)qp->pid == kids[1] &&
		    (qev->events & QUARK_EV_EXEC)) {
			assert(qp->parent != NULL);
			assert((pid_t)qp->parent->pid == getpid());
			assert(qp->session_leader != NULL);
			assert((pid_t)qp->session_leader->pid == a);
			seen |= 2;
		}
	}
	for (i = 0; i < 2; i++) {
		if (waitpid(kids[i], NULL, 0) == -1)
			err(1, "waitpid");
	}
	if (prctl(PR_SET_CHILD_SUBREAPER, 0) == -1)
		err(1, "prctl");

	quark_queue_close(&qq);

	return (0);
}

/*
 * With no grace time, a parent that exits right after it forks is still the
 * parent in the events of its child, which come after the exit of the parent.
 */
static int
t_relations_grace0(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	pid_t				 p, c;
	int				 fds[2];
	char				*buf, needle[64];
	size_t				 len;

	qa->flags |= QQ_RELATIONS;
	qa->cache_grace_time = 0;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	if (pipe(fds) == -1)
		err(1, "pipe");
	if ((p = fork()) == -1)
		err(1, "fork");
	if (p == 0) {
		if ((c = fork()) == -1)
			err(1, "fork");
		if (c == 0)
			_exit(0);
		if (write(fds[1], &c, sizeof(c)) != sizeof(c))
			err(1, "write");
		_exit(0);
	}
	if (read(fds[0], &c, sizeof(c)) != sizeof(c))
		err(1, "read");
	if (waitpid(p, NULL, 0) == -1)
		err(1, "waitpid");
	close(fds[0]);
	close(fds[1]);

	qev = drain_for_pid(&qq, c);
	assert(qev->process->parent != NULL);
	assert((pid_t)qev->process->parent->pid == p);
	assert(quark_event_to_ecs(&qq, qev, &buf, &len) == 0);
	snprintf(needle, sizeof(needle), "\"parent\":{\"pid\":%d,", p);
	assert(strstr(buf, needle) != NULL);
	free(buf);

	quark_queue_close(&qq);

	return (0);
}

static int
t_min_agg1(const struct test *t, struct quark_queue *qq)
{
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	pid_t				 child;

	/*
	 * Fork a child, since there is no aggregation, we should see 3 events
	 * for the same pid: FORK + EXEC + EXIT.
	 */
	child = fork_exec_nop();

	/* Fork */
	qev = drain_for_pid(qq, child);
	assert(qev->events & QUARK_EV_FORK);
	assert(!(qev->events & (QUARK_EV_EXEC|QUARK_EV_EXIT)));
	qp = qev->process;
	assert(qp != NULL);
	assert((pid_t)qp->pid == child);
	assert(qp->flags & QUARK_F_PROC);
	/* Exec */
	qev = drain_for_pid(qq, child);
	assert(qev->events & QUARK_EV_EXEC);
	assert(!(qev->events & (QUARK_EV_FORK|QUARK_EV_EXIT)));
	assert((pid_t)qp->pid == child);
	/* Exit */
	qev = drain_for_pid(qq, child);
	assert(qev->events & QUARK_EV_EXIT);
	assert(!(qev->events & (QUARK_EV_FORK|QUARK_EV_EXEC)));
	qp = qev->process;
	assert(qp != NULL);
	assert((pid_t)qp->pid == child);
	assert(qp->flags & QUARK_F_EXIT);
	assert(qp->exit_code == 0);
	assert(qp->exit_time_event > 0);

	return (0);
}

static int
t_min_agg(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;

	qa->flags |= QQ_MIN_AGG;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	assert(!t_min_agg1(t, &qq));

	quark_queue_close(&qq);

	return (0);
}

static int
t_set_agg_matrix(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	int				 i, j;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Clear all aggregation, so it should behave like QQ_MIN */
	for (i = 0; i < RAW_NUM_TYPES; i++) {
		for (j = 0; j < RAW_NUM_TYPES; j++) {
			assert(!quark_queue_set_agg_matrix(&qq, i, j, NULL));
		}
	}

	assert(!t_min_agg1(t, &qq));

	quark_queue_close(&qq);

	return (0);
}

static int
t_stats(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	pid_t				 child;
	struct quark_queue_stats	 old_stats, stats;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	quark_queue_get_stats(&qq, &old_stats);
	assert(old_stats.backend == backend_of_attr(qa));
	assert(old_stats.insertions == 0);
	assert(old_stats.removals == 0);
	assert(old_stats.aggregations == 0);
	assert(old_stats.non_aggregations == 0);
	assert(old_stats.lost == 0);
	/*
	 * Fork a child, drain until we see it.
	 */
	child = fork_exec_nop();
	(void)drain_for_pid(&qq, child);
	/*
	 * Stats must have bumped now
	 */
	quark_queue_get_stats(&qq, &stats);
	assert(stats.backend == old_stats.backend);
	assert(stats.insertions > old_stats.insertions);
	assert(stats.removals > old_stats.removals);
	assert(stats.aggregations > old_stats.aggregations);
	/* Can't state anything about non_aggregations */
	/* If we're losing here, all hope is lost */
	assert(old_stats.lost == 0);
	/* XXX We should trigger lost events and ensure here XXX */

	quark_queue_close(&qq);

	return (0);
}

/*
 * Check one captured DNS datagram: loopback to loopback, to or from port 53
 * with PATTERN as the payload. The IP family is the one on the wire, which
 * for a dual-stack socket differs from the socket family. With exthdrs the
 * IPv6 header is followed by the Hop-by-Hop and Destination Options headers
 * built from dns_exthdr.
 */
static void
assert_dns_packet(const struct quark_packet *packet, int af, u16 bound_port,
    enum quark_packet_direction dir, int exthdrs)
{
	struct udphdr	 udp;
	size_t		 hlen;

	assert(packet != NULL);
	assert(packet->direction == dir);

	/* check the length before reading any header out of data */
	if (af == AF_INET) {
		assert(!exthdrs);
		hlen = sizeof(struct iphdr);
	} else
		hlen = sizeof(struct ip6_hdr) +
		    (exthdrs ? 2 * sizeof(dns_exthdr) : 0);
	assert(packet->cap_len == hlen + sizeof(udp) + strlen(PATTERN));
	assert(packet->orig_len == packet->cap_len);
	/* ip */
	if (af == AF_INET) {
		struct iphdr	ip;

		memcpy(&ip, packet->data, sizeof(ip));
		assert(ip.version == 4);
		assert(ip.protocol == IPPROTO_UDP);
		assert(ip.saddr == htonl(INADDR_LOOPBACK));
		assert(ip.daddr == htonl(INADDR_LOOPBACK));
	} else {
		struct ip6_hdr	ip6;
		struct ip6_ext	ext;
		size_t		off;

		memcpy(&ip6, packet->data, sizeof(ip6));
		assert((ip6.ip6_vfc >> 4) == 6);
		assert(!memcmp(&ip6.ip6_src, &in6addr_loopback, 16));
		assert(!memcmp(&ip6.ip6_dst, &in6addr_loopback, 16));
		off = sizeof(ip6);
		if (exthdrs) {
			/* hop-by-hop, destination options, then udp */
			assert(ip6.ip6_nxt == IPPROTO_HOPOPTS);
			memcpy(&ext, packet->data + off, sizeof(ext));
			assert(ext.ip6e_nxt == IPPROTO_DSTOPTS);
			assert(ext.ip6e_len == dns_exthdr[1]);
			assert(!memcmp(packet->data + off + 2, dns_exthdr + 2,
			    sizeof(dns_exthdr) - 2));
			off += (ext.ip6e_len + 1) * 8;
			memcpy(&ext, packet->data + off, sizeof(ext));
			assert(ext.ip6e_nxt == IPPROTO_UDP);
			assert(ext.ip6e_len == dns_exthdr[1]);
			assert(!memcmp(packet->data + off + 2, dns_exthdr + 2,
			    sizeof(dns_exthdr) - 2));
			off += (ext.ip6e_len + 1) * 8;
		} else
			assert(ip6.ip6_nxt == IPPROTO_UDP);
		assert(off == hlen);
	}
	/* udp */
	memcpy(&udp, packet->data + hlen, sizeof(udp));
	assert(udp.dest == htons(53));
	assert(udp.source == bound_port);
	/* dns */
	assert(!memcmp(packet->data + hlen + sizeof(udp), PATTERN,
	    strlen(PATTERN)));
}

/*
 * Send a datagram to port 53 over loopback with a listen_af listener and a
 * connect_af sender, expect quark to capture it leaving and arriving. When the
 * families differ the datagram is IPv4, see fork_sock_write_af(). With
 * exthdrs the datagram carries IPv6 extension headers.
 */
static int
t_dns_af(const struct test *t, struct quark_queue_attr *qa, int listen_af,
    int connect_af, int exthdrs)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	pid_t				 child;
	u16				 bound_port;
	int				 wire_af;

	assert_localhost();

	wire_af = listen_af == connect_af ? connect_af : AF_INET;

	if ((listen_af == AF_INET6 || connect_af == AF_INET6) && !have_ipv6()) {
		warnx("%s: no IPv6, skipping", t->name);
		return (0);
	}

	qa->flags |= QQ_DNS;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	child = fork_sock_write_af(listen_af, connect_af, 53, SOCK_DGRAM,
	    exthdrs, &bound_port);

	/* first is the fork, no agg */
	qev = drain_for_pid(&qq, child);
	assert(qev->packet == NULL);

	/* egress, seen on the sender socket */
	qev = drain_for_pid(&qq, child);
	assert_dns_packet(qev->packet, wire_af, bound_port,
	    QUARK_PACKET_DIR_EGRESS, exthdrs);

	/* ingress, seen on the listener socket, same wire family */
	qev = drain_for_pid(&qq, child);
	assert_dns_packet(qev->packet, wire_af, bound_port,
	    QUARK_PACKET_DIR_INGRESS, exthdrs);

	quark_queue_close(&qq);

	return (0);
}

static int
t_dns(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_af(t, qa, AF_INET, AF_INET, 0));
}

static int
t_dns6(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_af(t, qa, AF_INET6, AF_INET6, 0));
}

/*
 * IPv6 datagram with a Hop-by-Hop and a Destination Options header between
 * the IPv6 header and UDP, the probe has to walk the extension header chain
 * to find the ports.
 */
static int
t_dns6_exthdrs(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_af(t, qa, AF_INET6, AF_INET6, 1));
}

/*
 * IPv4 datagram received on a dual-stack AF_INET6 socket, the wire family
 * and the socket family disagree.
 */
static int
t_dns_v4_on_v6(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_af(t, qa, AF_INET6, AF_INET, 0));
}

/*
 * The mirror: IPv4 datagram sent from a dual-stack AF_INET6 socket to an
 * AF_INET listener, the wire and socket families disagree on egress.
 */
static int
t_dns_v4_from_v6(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_af(t, qa, AF_INET, AF_INET6, 0));
}

/*
 * Child side of t_dns_existing_af(): a sender and a listener on port 53 of
 * af. Both are created before the parent opens the queue: the child reports
 * them over ready_fd and the parent answers over go_fd once the probes are
 * attached. Then two datagrams to the listener, each received, the sender's
 * port reported over port_fd after the first. With connected set the sender
 * is connected after the probes attach and uses send() instead of sendto().
 */
static void
dns_existing_child(int af, int connected, int ready_fd, int go_fd,
    int port_fd)
{
	struct sockaddr_storage	dst, ss;
	socklen_t		dstlen, sslen;
	int			listen_fd, send_fd, i;
	char			buf[sizeof(PATTERN)], c;
	u16			bound_port;
	ssize_t			n;

	listen_fd = local_listen(af, 53, SOCK_DGRAM, 0);
	if ((send_fd = socket(af, SOCK_DGRAM, 0)) == -1)
		err(1, "socket");
	dstlen = sockaddr_local(af, htons(53), 0, &dst);

	/* sockets exist, let the parent attach the probes */
	if (qwrite(ready_fd, "", 1) == -1)
		err(1, "qwrite ready");
	if (qread(go_fd, &c, sizeof(c)) != sizeof(c))
		err(1, "qread go");

	/*
	 * The connect hook is the only one that can learn a connected
	 * sender: the kernel runs the sendmsg hook on unconnected sends only,
	 * send() on a connected socket never reaches it.
	 */
	if (connected &&
	    connect(send_fd, (struct sockaddr *)&dst, dstlen) == -1)
		err(1, "connect");

	for (i = 0; i < 2; i++) {
		if (connected)
			n = send(send_fd, PATTERN, strlen(PATTERN), 0);
		else
			n = sendto(send_fd, PATTERN, strlen(PATTERN), 0,
			    (struct sockaddr *)&dst, dstlen);
		if (n != (ssize_t)strlen(PATTERN))
			err(1, "send");
		if (i == 0) {
			/* the first send, or the connect, bound the socket */
			sslen = sizeof(ss);
			if (getsockname(send_fd, (struct sockaddr *)&ss,
			    &sslen) == -1)
				err(1, "getsockname");
			bound_port = sockaddr_port(&ss);
			if (qwrite(port_fd, &bound_port, sizeof(bound_port)) ==
			    -1)
				err(1, "qwrite port");
		}
		/*
		 * The recvmsg hook sits in the kernel's peer address copy-out,
		 * it only runs when the caller asks for the address, so it has
		 * to be recvfrom() here, a listener using recv() or read() is
		 * never learned.
		 */
		sslen = sizeof(ss);
		n = recvfrom(listen_fd, buf, sizeof(buf), 0,
		    (struct sockaddr *)&ss, &sslen);
		if (n != (ssize_t)strlen(PATTERN))
			err(1, "recvfrom");
	}

	close(listen_fd);
	close(send_fd);
}

/*
 * Sockets that exist before quark starts are unknown to the probe, the
 * sendmsg/recvmsg/connect hooks learn them on first use. The child creates a
 * sender and a listener before the queue is opened, then:
 * 1. sends: sendmsg learns the sender, egress is captured. The listener is
 *    still unknown, so this datagram's ingress is lost.
 * 2. receives with recvfrom: recvmsg learns the listener, see
 *    dns_existing_child() for why it must be recvfrom.
 * 3. sends again: egress and ingress are both captured.
 * With connected set the child connects the sender before step 1 and sends
 * with send(), so it is connect that learns the sender, see
 * dns_existing_child().
 */
static int
t_dns_existing_af(const struct test *t, struct quark_queue_attr *qa, int af,
    int connected)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	pid_t				 child;
	int				 status, ready[2], go[2], port[2];
	u16				 bound_port;
	ssize_t				 n;
	char				 c;

	assert_localhost();

	if (af == AF_INET6 && !have_ipv6()) {
		warnx("%s: no IPv6, skipping", t->name);
		return (0);
	}

	if (pipe(ready) == -1 || pipe(go) == -1 || pipe(port) == -1)
		err(1, "pipe");

	if ((child = fork()) == -1) {
		err(1, "fork");
	} else if (child == 0) { /* child */
		close(ready[0]);
		close(go[1]);
		close(port[0]);
		dns_existing_child(af, connected, ready[1], go[0], port[1]);
		exit(0);
	}

	/* parent */
	close(ready[1]);
	close(go[0]);
	close(port[1]);

	/* the sockets must exist before the probes attach */
	if (qread(ready[0], &c, sizeof(c)) != sizeof(c))
		err(1, "qread ready");
	close(ready[0]);

	qa->flags |= QQ_DNS;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* the probes are attached, release the child */
	if (qwrite(go[1], "", 1) == -1)
		err(1, "qwrite");
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child didn't exit cleanly");
	n = qread(port[0], &bound_port, sizeof(bound_port));
	if (n == -1)
		err(1, "qread");
	else if (n != sizeof(bound_port))
		errx(1, "qread short buf");
	close(go[1]);
	close(port[0]);

	/* first datagram: egress only, the listener was unknown on ingress */
	qev = drain_for_pid(&qq, child);
	assert_dns_packet(qev->packet, af, bound_port,
	    QUARK_PACKET_DIR_EGRESS, 0);
	/* second datagram: recvmsg learned the listener, both directions */
	qev = drain_for_pid(&qq, child);
	assert_dns_packet(qev->packet, af, bound_port,
	    QUARK_PACKET_DIR_EGRESS, 0);
	qev = drain_for_pid(&qq, child);
	assert_dns_packet(qev->packet, af, bound_port,
	    QUARK_PACKET_DIR_INGRESS, 0);

	quark_queue_close(&qq);

	return (0);
}

static int
t_dns_existing(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_existing_af(t, qa, AF_INET, 0));
}

static int
t_dns6_existing(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_existing_af(t, qa, AF_INET6, 0));
}

static int
t_dns_existing_connect(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_existing_af(t, qa, AF_INET, 1));
}

static int
t_dns6_existing_connect(const struct test *t, struct quark_queue_attr *qa)
{
	return (t_dns_existing_af(t, qa, AF_INET6, 1));
}

static int
t_cgroup_parse(const struct test *t, struct quark_queue_attr *qa)
{
	char	cid[NAME_MAX];
	int	i, r;

	struct {
		const char	*in;
		const char	*out;
		int		 expected_ret;	/* -1 fail, 0 found, any other fail */
	} cases[] = {
		{ "foo/docker-f6aa2e3fa923d32f4d7905727cf1011148e4da0fd101492e98a27e8c55c5c829.scope",
		  "docker://f6aa2e3fa923d32f4d7905727cf1011148e4da0fd101492e98a27e8c55c5c829",
		  0 },
		{ "foo/cri-containerd-abc123def456.scope", "containerd://abc123def456", 0 },
		{ "foo/containerd-abc123def456.scope", "containerd://abc123def456", 0 },
		{ "foo/crio-0123456789abcdef.scope", "cri-o://0123456789abcdef", 0 },
		{ "foo/libpod-0123456789abcdef.scope", "cri-o://0123456789abcdef", 0 },
		/* negative cases */
		{ "crio-0123456789abcdef.scope", "cri-o://0123456789abcdef", -1 },
		{ "docker-.scope", NULL, -1 },
		{ "containerd-.scope", NULL, -1 },
		{ "crio-.scope", NULL, -1 },
		{ "nothex", NULL, -1 },
		{ "ABCDEF", NULL, -1 },
		{ "something-abcdef.scope", NULL, -1 },
		{ "docker-abcdef.scopeX", NULL, -1 },
		/* with a directory, so they reach the prefix check */
		{ "foo/docker-.scope", NULL, -1 },
		{ "foo/containerd-.scope", NULL, -1 },
		{ "foo/crio-.scope", NULL, -1 },
		{ "foo/something-abcdef.scope", NULL, -1 },
		{ "foo/docker-abcdef.scopeX", NULL, -1 },
		{ "foo/docker-abcdef.service", NULL, -1 },
		{ "foo/docker-abcdef", NULL, -1 },
		{ "foo/docker-ABCDEF.scope", NULL, -1 },
		{ "foo/docker-abc.def.scope", NULL, -1 },
		{ "foo/docker-abcdeg.scope", NULL, -1 },
		/* host units that share a runtime prefix */
		{ "/system.slice/crio-wipe.service", NULL, -1 },
		{ "/system.slice/docker-cleanup.service", NULL, -1 },
		{ "/system.slice/crio-conmon-0123abcd.scope", NULL, -1 },
		{ "/machine.slice/libpod-conmon-0123abcd.scope", NULL, -1 },
		{ NULL, NULL, -1 }
	};

	for (i = 0; cases[i].in != NULL; i++) {
		bzero(cid, sizeof(cid));

		r = parse_container_cgroup(cases[i].in, cid, sizeof(cid));
		assert(r == cases[i].expected_ret);
		if (r == 0)
			assert(!strcmp(cid, cases[i].out));
	}

	return (0);
}

static struct quark_process *
test_process_event(struct quark_queue *qq, u32 pid, const char *cgroup)
{
	const struct quark_event *qev;
	struct raw_event	*raw;

	raw = raw_event_alloc(RAW_GETPID);
	assert(raw != NULL);
	raw->pid = pid;
	raw->task.cgroup = strdup(cgroup);
	assert(raw->task.cgroup != NULL);
	assert(raw_event_insert(qq, raw) == 0);
	qev = quark_queue_get_event(qq);
	assert(qev != NULL);
	assert(qev->process != NULL);

	return ((struct quark_process *)qev->process);
}

/* Raw BPF events retain actor identity without a process-cache entry. */
static int
t_bpf_event(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue qq;
	struct quark_bpf expected, empty = {0};
	const struct quark_event *event;
	struct quark_process *process;
	struct raw_event *raw;
	char *text;
	size_t length;
	FILE *stream;
	int i;

	for (i = 0; i < 4; i++) {
		quark_queue_init_bare(&qq);
		process = i == 0 ? NULL : test_process_event(&qq, 12345, "/");
		bzero(&expected, sizeof(expected));
		expected.start_time_ns = 987654321;
		expected.tgid = 12345;
		expected.tid = 12346;
		expected.cmd = BPF_PROG_LOAD;
		expected.ret = i == 0 || i == 3 ? 0 : -EINVAL;
		/* Nonzero fields without ATTR must not appear in the dump. */
		expected.type = i == 0 ? BPF_PROG_TYPE_SOCKET_FILTER : UINT32_MAX;
		expected.insn_cnt = 2;
		expected.attach_type = UINT32_MAX;
		expected.flags = 0x80;
		strlcpy(expected.name, "test_load", sizeof(expected.name));
		if (i < 2)
			expected.valid = QUARK_BPF_VALID_ATTR;
		if (i == 0 || i == 3) {
			expected.valid |= QUARK_BPF_VALID_OBJECT;
			expected.kind = QUARK_BPF_PROG;
			expected.id = 71;
		}
		raw = raw_event_alloc(RAW_BPF);
		assert(raw != NULL);
		raw->pid = expected.tgid;
		raw->time = 123;
		raw->bpf.quark_bpf = expected;
		assert(raw_event_insert(&qq, raw) == 0);
		event = quark_queue_get_event(&qq);
		assert(event != NULL && event->events == QUARK_EV_BPF);
		assert(event->process == process && event->time == 123);
		assert(!memcmp(&event->bpf, &expected, sizeof(expected)));
		text = NULL;
		length = 0;
		stream = open_memstream(&text, &length);
		assert(stream != NULL);
		assert(quark_event_dump(event, stream) == (process == NULL ? -1 : 0));
		assert(fclose(stream) == 0);
		assert(strstr(text, "cmd=PROG_LOAD(5)") != NULL);
		assert(strstr(text, "tgid=12345 tid=12346") != NULL);
		assert((strstr(text, "prog=71") != NULL) == (i == 0 || i == 3));
		assert((strstr(text, "name=test_load") != NULL) == (i < 2));
		assert((strstr(text, "insns=2") != NULL) == (i < 2));
		assert((strstr(text, "attach_type=4294967295") != NULL) == (i < 2));
		assert((strstr(text, "flags=0x80") != NULL) == (i < 2));
		assert((strstr(text, " type=") != NULL) == (i != 2));
		if (i == 1) {
			assert(strstr(text, "ret=-22") != NULL);
			assert(strstr(text, "type=4294967295") != NULL);
		}
		free(text);
		assert(quark_queue_get_event(&qq) == NULL);
		assert(!memcmp(&qq.event_storage.bpf, &empty, sizeof(empty)));
		quark_queue_close(&qq);
	}
	return (0);
}

static struct quark_process *
test_raw_task_event(struct quark_queue *qq, int type, u32 pid,
    const char *cgroup)
{
	const struct quark_event *qev;
	struct raw_event	*raw;

	raw = raw_event_alloc(type);
	assert(raw != NULL);
	raw->pid = pid;
	if (cgroup != NULL) {
		raw->task.cgroup = strdup(cgroup);
		assert(raw->task.cgroup != NULL);
	}
	assert(raw_event_insert(qq, raw) == 0);
	qev = quark_queue_get_event(qq);
	assert(qev != NULL);
	assert(qev->process != NULL);

	return ((struct quark_process *)qev->process);
}

/*
 * A fork for a PID we saw exit is a reused PID, the new process must not
 * keep the cgroup and the container link of the previous owner, even if
 * the fork carries no cgroup, as with the kprobe backend. A fork of a
 * live process, like a kprobe thread event, keeps them.
 */
static int
t_fork_pid_reuse_cgroup(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_container	*container;
	struct quark_process	*qp, *old;
	struct quark_ruleset	 ruleset;

	quark_queue_init_bare(&qq);
	ruleset_from_string(&ruleset, "pass on event.scope host\n");
	qq.ruleset = &ruleset;
	/* Keep exited processes cached, as within the gc grace window. */
	qq.cache_grace_time = MS_TO_NS(60000);
	container = quark_container_create(&qq, "docker://abc", NULL, NULL,
	    NULL);
	assert(container != NULL);

	qp = test_process_event(&qq, 100, "/system.slice/docker-abc.scope");
	assert(qp->container == container);

	/* A fork without a cgroup on a live process keeps everything. */
	assert(test_raw_task_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, NULL) == qp);
	assert(!strcmp(qp->cgroup, "/system.slice/docker-abc.scope"));
	assert(qp->container == container);

	/*
	 * The owner exits and a new process reuses the PID, without a cgroup.
	 * The new process gets its own entry, the old one keeps its data but
	 * loses its container link.
	 */
	assert(test_raw_task_event(&qq, RAW_EXIT_THREAD, 100, NULL) == qp);
	assert(qp->flags & QUARK_F_EXIT);
	old = qp;
	qp = test_raw_task_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, NULL);
	assert(qp != old);
	assert(quark_process_lookup(&qq, 100) == qp);
	assert(!strcmp(old->cgroup, "/system.slice/docker-abc.scope"));
	assert(old->container == NULL);
	assert(qp->cgroup == NULL);
	assert(qp->container == NULL);
	assert(TAILQ_EMPTY(&container->processes));
	assert(qp->container_id == NULL);
	assert(!qp->container_id_parsed);

	/* A reuse by a process in the same container links it again. */
	assert(test_raw_task_event(&qq, RAW_EXIT_THREAD, 100, NULL) == qp);
	qp = test_raw_task_event(&qq, RAW_WAKE_UP_NEW_TASK, 100,
	    "/system.slice/docker-abc.scope");
	assert(qp->container == container);

	/* A reuse by a host process does not keep the link. */
	assert(test_raw_task_event(&qq, RAW_EXIT_THREAD, 100, NULL) == qp);
	qp = test_raw_task_event(&qq, RAW_WAKE_UP_NEW_TASK, 100,
	    "/user.slice/user-1000.slice");
	assert(!strcmp(qp->cgroup, "/user.slice/user-1000.slice"));
	assert(qp->container == NULL);
	assert(TAILQ_EMPTY(&container->processes));
	assert(qp->host_scope == QUARK_RULE_SCOPE_HOST);

	/* Reusing a host PID also clears the cached host scope. */
	assert(test_raw_task_event(&qq, RAW_EXIT_THREAD, 100, NULL) == qp);
	qp = test_raw_task_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, NULL);
	assert(qp->cgroup == NULL);
	assert(qp->host_scope == QUARK_RULE_SCOPE_INVALID);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * A raw process event with the given parent, group and session ids. It's on a
 * tty, so a session leader is the entry leader of its session.
 */
static struct raw_event *
test_ids_raw(int type, u32 pid, u32 ppid, u32 pgid, u32 sid, u32 id_change)
{
	static u64		 time;
	struct raw_event	*raw;
	struct raw_task		*task;

	raw = raw_event_alloc(type);
	assert(raw != NULL);
	raw->pid = pid;
	raw->time = ++time;
	task = &raw->task;
	if (type == RAW_EXEC) {
		raw->exec.flags |= RAW_EXEC_F_EXT;
		task = &raw->exec.ext.task;
	}
	task->ppid = ppid;
	task->pgid = pgid;
	task->sid = sid;
	task->id_change = id_change;
	task->tty_major = 4;
	task->tty_minor = 64;
	/* As the backends do, the exit time is the event time */
	if (type == RAW_EXIT_THREAD)
		task->exit_time_event = raw->time;

	return (raw);
}

/* Like test_ids_raw(), as kprobe sends it for thread tid of process pid */
static struct raw_event *
test_kprobe_raw(int type, u32 pid, u32 tid, u32 ppid, u32 pgid, u32 sid)
{
	struct raw_event	*raw;

	raw = test_ids_raw(type, pid, ppid, pgid, sid, 0);
	raw->opid = pid;
	raw->tid = tid;

	return (raw);
}

static struct quark_process *
test_raw_event(struct quark_queue *qq, struct raw_event *raw)
{
	const struct quark_event	*qev;
	u32				 pid;

	pid = raw->pid;
	assert(raw_event_insert(qq, raw) == 0);
	qev = quark_queue_get_event(qq);
	assert(qev != NULL);
	assert(qev->process != NULL);
	assert(qev->process->pid == pid);

	return ((struct quark_process *)qev->process);
}

static struct quark_process *
test_ids_event(struct quark_queue *qq, int type, u32 pid, u32 ppid, u32 pgid,
    u32 sid, u32 id_change)
{
	return (test_raw_event(qq,
	    test_ids_raw(type, pid, ppid, pgid, sid, id_change)));
}

/*
 * With QQ_RELATIONS, an exited process is kept while another process points to
 * it. The parent only changes on fork and exec.
 */
static int
t_relations(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_process_iter	 qi;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	struct raw_event		*raw;
	struct quark_process		*init, *p, *c;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.flags |= QQ_ENTRY_LEADER;
	/* No grace time, an exited process is only kept if pointed to */
	qq.cache_grace_time = 0;

	raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, 1, 0, 1, 1, 0);
	raw->task.start_boottime = MS_TO_NS(1000);
	init = test_raw_event(&qq, raw);
	assert(init->parent == NULL);
	assert(init->entry_leader == init);
	p = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	assert(p->parent == init);
	assert(p->group_leader == p);
	assert(p->session_leader == p);
	assert(p->entry_leader == p);
	/* In seconds, as kprobe start times on older kernels, init's in ns */
	raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	raw->task.start_boottime = 2;
	c = test_raw_event(&qq, raw);
	assert(c->parent == p);
	assert(c->group_leader == p);
	assert(c->session_leader == p);
	assert(c->entry_leader == p);
	assert(p->refcnt == 4);

	/* p exits, it's retained as c points to it, and drops its pointers */
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 100, 1, 100, 100, 0) == p);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(p->retained);
	assert(qq.stats.retained_processes == 1);
	assert(p->parent == NULL);
	assert(init->refcnt == 0);

	/* Only found through c, not by pid in lookups or other events */
	assert(quark_process_lookup(&qq, 100) == NULL);
	quark_process_iter_init(&qi, &qq);
	while ((qp = quark_process_iter_next(&qi)) != NULL)
		assert(qp != p);
	raw = raw_event_alloc(RAW_PACKET);
	assert(raw != NULL);
	raw->pid = 100;
	raw->packet.quark_packet = calloc(1, sizeof(struct quark_packet));
	assert(raw->packet.quark_packet != NULL);
	assert(raw_event_insert(&qq, raw) == 0);
	qev = quark_queue_get_event(&qq);
	assert(qev != NULL);
	assert(qev->events == QUARK_EV_PACKET);
	assert(qev->process == NULL);

	/* The kernel moves c to init, c follows on exec, not on setuid */
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 1, 100, 100,
	    QUARK_ID_CHANGE_SETUID) == c);
	assert(c->parent == p);
	assert(c->proc_ppid == 100);
	assert(test_ids_event(&qq, RAW_EXEC, 101, 1, 100, 100, 0) == c);
	assert(c->parent == init);
	assert(c->proc_ppid == 1);
	assert(c->entry_leader == init);
	assert(c->session_leader == p);
	assert(p->refcnt == 2);

	/* setsid makes c its own leader, nothing points to p, it's freed */
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 1, 101, 101,
	    QUARK_ID_CHANGE_SETSID) == c);
	assert(c->group_leader == c);
	assert(c->session_leader == c);
	assert(quark_process_lookup(&qq, 100) == NULL);
	assert(qq.stats.retained_processes == 0);

	/* An exit doesn't change the parent either, then c is freed */
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 101, 50, 101, 101, 0) == c);
	assert(c->proc_ppid == 1);
	assert(c->parent == init);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(quark_process_lookup(&qq, 101) == NULL);
	assert(init->refcnt == 0);

	quark_queue_close(&qq);

	return (0);
}

/*
 * A process whose pid was taken by a new process stays for those that point to
 * it, and lookups of that pid find the new process. The new process can't be
 * the parent of a process that started before it.
 */
static int
t_relations_pid_reuse(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct raw_event	*raw;
	struct quark_process	*p, *c, *n, *nc, *o;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.cache_grace_time = 0;

	p = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	c = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 100, 1, 100, 100, 0) == p);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(p->retained);

	n = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	assert(n != p);
	assert(quark_process_lookup(&qq, 100) == n);
	assert(c->parent == p);
	assert(p->pid == 100 && (p->flags & QUARK_F_EXIT));
	nc = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 102, 100, 100, 100, 0);
	assert(nc->parent == n);
	assert(nc->session_leader == n);
	/* c execs in the same session, it keeps p as its leader */
	assert(test_ids_event(&qq, RAW_EXEC, 101, 1, 100, 100, 0) == c);
	assert(c->session_leader == p);

	/* c exits and is freed, so is p, n stays */
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 101, 1, 100, 100, 0) == c);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(quark_process_lookup(&qq, 101) == NULL);
	assert(quark_process_lookup(&qq, 100) == n);

	/* The parent of o isn't known, a process started after o took its pid */
	raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, 103, 200, 103, 103, 0);
	raw->task.start_boottime = MS_TO_NS(1000);
	o = test_raw_event(&qq, raw);
	raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, 200, 1, 200, 200, 0);
	raw->task.start_boottime = MS_TO_NS(2000);
	assert(test_raw_event(&qq, raw) != NULL);
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 103, 1, 103, 103,
	    QUARK_ID_CHANGE_SETUID) == o);
	assert(o->parent == NULL);

	quark_queue_close(&qq);

	return (0);
}

/*
 * With aggregation, the fork and exit of p are processed together, before the
 * fork of its child. With no grace time, p must still be kept for its child,
 * without delaying the removal of other things, as a container.
 */
static int
t_relations_queued(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*p;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.cache_grace_time = 0;
	assert(quark_queue_set_agg_matrix(&qq, RAW_WAKE_UP_NEW_TASK,
	    RAW_EXIT_THREAD, quark_can_aggregate_single) == 0);
	assert(quark_container_create(&qq, "docker://abc", NULL, NULL,
	    NULL) != NULL);

	assert(raw_event_insert(&qq,
	    test_ids_raw(RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0)) == 0);
	assert(raw_event_insert(&qq,
	    test_ids_raw(RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0)) == 0);
	assert(raw_event_insert(&qq,
	    test_ids_raw(RAW_EXIT_THREAD, 100, 1, 100, 100, 0)) == 0);

	qev = quark_queue_get_event(&qq);
	assert(qev != NULL);
	assert(qev->events == (QUARK_EV_FORK | QUARK_EV_EXIT));
	p = qev->process;
	/* Queued after p, freed while p still waits for its child */
	assert(quark_container_remove(&qq, "docker://abc") == 0);
	qev = quark_queue_get_event(&qq);
	assert(qev != NULL);
	assert(qev->process->pid == 101);
	assert(qev->process->parent == p);
	assert(quark_container_lookup(&qq, "docker://abc") == NULL);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(p->retained);

	quark_queue_close(&qq);

	return (0);
}

/*
 * An event for the pid of a retained process makes a new process, nothing finds
 * the retained one by pid. A retained process points to nothing, so freeing it
 * can't free another. Only the exit of the main thread ends a process.
 */
static int
t_relations_retained_event(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_process	*p, *c, *n;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.cache_grace_time = 0;

	p = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	c = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	/* c gets its own group, p joins it, they point to each other */
	assert(test_ids_event(&qq, RAW_EXEC, 101, 100, 101, 100, 0) == c);
	assert(test_ids_event(&qq, RAW_EXEC, 100, 1, 101, 100, 0) == p);
	assert(p->group_leader == c);
	assert(c->parent == p);

	/* Another thread of p exits */
	assert(test_raw_event(&qq,
	    test_kprobe_raw(RAW_EXIT_THREAD, 100, 102, 1, 101, 100)) == p);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(!p->retained);
	assert(quark_process_lookup(&qq, 100) == p);

	/* The main thread exits, p is retained for c, and drops its pointers */
	assert(test_raw_event(&qq,
	    test_kprobe_raw(RAW_EXIT_THREAD, 100, 100, 1, 101, 100)) == p);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(p->retained);
	assert(p->group_leader == NULL);
	/* A process took the pid of p, we missed its fork, it's not p */
	assert(test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 104, 100, 104, 104,
	    0)->parent == NULL);

	/* The other thread execs, that's a new process, not p */
	n = test_raw_event(&qq,
	    test_kprobe_raw(RAW_EXEC, 100, 100, 1, 101, 100));
	assert(n != p);
	assert(n->group_leader == c);
	assert(quark_process_lookup(&qq, 100) == n);

	/* c exits and is retained for n, p is freed */
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 101, 100, 101, 100,
	    0) == c);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(c->retained);
	assert(c->parent == NULL);
	assert(qq.stats.retained_processes == 1);

	/*
	 * Another thread of n exits and we miss the exit of its main thread. A
	 * fork that reuses the pid still frees n, and c with it.
	 */
	assert(test_raw_event(&qq,
	    test_kprobe_raw(RAW_EXIT_THREAD, 100, 103, 1, 101, 100)) == n);
	assert(test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100,
	    0) != n);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(qq.stats.retained_processes == 0);

	quark_queue_close(&qq);

	return (0);
}

/*
 * A process points to at most four others. They are kept after they exit, but
 * keep nothing themselves, not even their env.
 */
static int
t_relations_bound(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_process	*p, *l[3];
	struct raw_event	*raw;
	u32			 e, i;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.flags |= QQ_ENTRY_LEADER;
	qq.cache_grace_time = 0;

	for (i = 0; i < 3; i++) {
		e = 100 + i * 10;
		/* e leads a session on a tty, so it's an entry leader */
		test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, e, 1, e, e, 0);
		/* s inherits e as entry leader and calls setsid */
		test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, e + 1, e, e, e, 0);
		test_ids_event(&qq, RAW_ID_CHANGE, e + 1, e, e + 1, e + 1,
		    QUARK_ID_CHANGE_SETSID);
		/* g calls setpgid, which shows on its next event */
		test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, e + 2, e + 1, e + 1,
		    e + 1, 0);
		test_ids_event(&qq, RAW_ID_CHANGE, e + 2, e + 1, e + 2, e + 1,
		    QUARK_ID_CHANGE_SETUID);
		raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, e + 3, e + 2, e + 2,
		    e + 1, 0);
		raw->task.env = strdup("A=1");
		assert(raw->task.env != NULL);
		raw->task.env_len = sizeof("A=1");
		p = test_raw_event(&qq, raw);
		assert(p->env != NULL);
		/* The leaf points to four different processes */
		l[i] = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, e + 4, e + 3,
		    e + 2, e + 1, 0);
		assert(l[i]->parent == p);
		assert(l[i]->group_leader->pid == e + 2);
		assert(l[i]->session_leader->pid == e + 1);
		assert(l[i]->entry_leader->pid == e);
		/* They all exit */
		test_ids_event(&qq, RAW_EXIT_THREAD, e, 1, e, e, 0);
		test_ids_event(&qq, RAW_EXIT_THREAD, e + 1, 1, e + 1, e + 1, 0);
		test_ids_event(&qq, RAW_EXIT_THREAD, e + 2, 1, e + 2, e + 1, 0);
		test_ids_event(&qq, RAW_EXIT_THREAD, e + 3, 1, e + 2, e + 1, 0);
	}
	assert(quark_queue_get_event(&qq) == NULL);
	assert(qq.stats.retained_processes == 12);
	assert(p->retained);
	assert(p->parent == NULL);
	assert(p->env == NULL);
	for (i = 0; i < 3; i++) {
		assert(l[i]->parent->retained);
		assert(l[i]->group_leader->retained);
		assert(l[i]->session_leader->retained);
		assert(l[i]->entry_leader->retained);
	}

	/* The leaves exit, everything is freed */
	for (i = 0; i < 3; i++) {
		e = 100 + i * 10;
		test_ids_event(&qq, RAW_EXIT_THREAD, e + 4, 1, e + 2, e + 1, 0);
	}
	assert(quark_queue_get_event(&qq) == NULL);
	assert(qq.stats.retained_processes == 0);
	for (i = 0; i < 50; i++)
		assert(quark_process_lookup(&qq, 100 + i) == NULL);

	quark_queue_close(&qq);

	return (0);
}

/*
 * A setsid aggregated into an earlier event of its process drops the old
 * session leader before a fork from before the setsid is processed. The old
 * leader is freed at once, and the child of that fork has its group and session
 * leaders unknown.
 */
static int
t_relations_release(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_process	*p, *c, *d;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.cache_grace_time = 0;
	assert(quark_queue_set_agg_matrix(&qq, RAW_ID_CHANGE, RAW_ID_CHANGE,
	    quark_can_aggregate_mult) == 0);

	/* p leads the session of its grandchild c, p and its child exit */
	p = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	c = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 102, 101, 100, 100, 0);
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 100, 1, 100, 100, 0) == p);
	test_ids_event(&qq, RAW_EXIT_THREAD, 101, 1, 100, 100, 0);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(p->retained);
	assert(p->refcnt == 2);
	/* p and 101, the parent of c, are retained */
	assert(qq.stats.retained_processes == 2);

	/* c forks d, then calls setsid, aggregated into an earlier setuid */
	assert(raw_event_insert(&qq, test_ids_raw(RAW_ID_CHANGE, 102, 1, 100,
	    100, QUARK_ID_CHANGE_SETUID)) == 0);
	assert(raw_event_insert(&qq,
	    test_ids_raw(RAW_WAKE_UP_NEW_TASK, 103, 102, 100, 100, 0)) == 0);
	assert(raw_event_insert(&qq, test_ids_raw(RAW_ID_CHANGE, 102, 1, 102,
	    102, QUARK_ID_CHANGE_SETSID)) == 0);
	assert(quark_queue_get_event(&qq)->process == c);
	assert(c->session_leader == c);
	assert(qq.stats.retained_processes == 1);
	d = (struct quark_process *)quark_queue_get_event(&qq)->process;
	assert(d->pid == 103);
	assert(d->group_leader == NULL);
	assert(d->session_leader == NULL);
	assert(quark_queue_get_event(&qq) == NULL);

	quark_queue_close(&qq);

	return (0);
}

/*
 * The group and session are taken from every event, as setpgid has no event of
 * its own. An orphan keeps its original parent. A parent or leader not found so
 * far is looked for again on a later event. The leader of a group the process
 * joins later is looked up by pid, as the group of its parent with that id
 * might be gone.
 */
static int
t_relations_ids(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct raw_event	*raw;
	struct quark_process	*p, *c, *n;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	/* An exited p keeps its pointers during its grace time */
	qq.cache_grace_time = MS_TO_NS(60000);

	/*
	 * The fork of c is seen before the fork of p. p started first, but its
	 * start time is later than the one of c, which was read from /proc and
	 * rounded down to a clock tick.
	 */
	raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	raw->task.start_boottime = MS_TO_NS(1000);
	c = test_raw_event(&qq, raw);
	assert(c->parent == NULL);
	assert(c->session_leader == NULL);
	raw = test_ids_raw(RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	raw->task.start_boottime = MS_TO_NS(1005);
	p = test_raw_event(&qq, raw);
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 100, 100, 100,
	    QUARK_ID_CHANGE_SETUID) == c);
	assert(c->parent == p);
	assert(c->group_leader == p);
	assert(c->session_leader == p);

	/* c calls setpgid, which shows on its next event */
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 100, 101, 100,
	    QUARK_ID_CHANGE_SETGID) == c);
	assert(c->group_leader == c);
	assert(c->session_leader == p);
	assert(c->proc_pgid == 101);

	/* p exits, the kernel moves c to init, and c calls setsid */
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 100, 1, 100, 100, 0) == p);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 1, 101, 101,
	    QUARK_ID_CHANGE_SETSID) == c);
	assert(c->parent == p);
	assert(c->proc_ppid == 100);
	assert(c->group_leader == c);
	assert(c->session_leader == c);
	assert(c->proc_pgid == 101);
	assert(c->proc_sid == 101);

	/* A child of c takes the free pid 100 and leads a new group c joins */
	n = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 101, 100, 101, 0);
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 1, 100, 101,
	    QUARK_ID_CHANGE_SETUID) == c);
	assert(c->group_leader == n);

	quark_queue_close(&qq);

	return (0);
}

/*
 * Without QQ_RELATIONS, processes don't point to each other and nothing is kept
 * after its grace time. The parent follows the kernel on every event, and a
 * reused pid still gets a new process.
 */
static int
t_relations_off(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_process	*p, *c, *n;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_ENTRY_LEADER;
	qq.cache_grace_time = 0;

	p = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	c = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	assert(c->parent == NULL);
	assert(c->group_leader == NULL);
	assert(c->session_leader == NULL);
	assert(c->entry_leader == NULL);
	assert(c->proc_entry_leader == 100);
	assert(p->refcnt == 0);

	/* p exits and is freed at once */
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 100, 1, 100, 100, 0) == p);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(quark_process_lookup(&qq, 100) == NULL);
	assert(qq.stats.retained_processes == 0);

	/* c takes its current parent from any event */
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 1, 100, 100,
	    QUARK_ID_CHANGE_SETUID) == c);
	assert(c->proc_ppid == 1);

	/* c exits, within its grace time a new process reuses its pid */
	qq.cache_grace_time = UINT64_MAX;
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 101, 1, 100, 100, 0) == c);
	n = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 101, 1, 101, 101, 0);
	assert(n != c);
	assert(c->flags & QUARK_F_EXIT);
	assert((n->flags & QUARK_F_EXIT) == 0);
	assert(quark_process_lookup(&qq, 101) == n);

	quark_queue_close(&qq);

	return (0);
}

/*
 * An inherited entry leader is the one of the parent, even after its pid was
 * taken by another process, or by the process itself.
 */
static int
t_relations_entry_reuse(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_process		*e, *c, *d, *x;
	char				*buf;
	size_t				 len;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_RELATIONS;
	qq.flags |= QQ_ENTRY_LEADER;
	qq.cache_grace_time = 0;

	e = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 100, 1, 100, 100, 0);
	assert(e->entry_leader == e);
	d = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 101, 100, 100, 100, 0);
	assert(d->entry_leader == e);
	c = test_ids_event(&qq, RAW_WAKE_UP_NEW_TASK, 102, 100, 100, 100, 0);
	/* d leaves the session but keeps its entry leader, e exits */
	assert(test_ids_event(&qq, RAW_ID_CHANGE, 101, 100, 101, 101,
	    QUARK_ID_CHANGE_SETSID) == d);
	assert(test_ids_event(&qq, RAW_EXIT_THREAD, 100, 1, 100, 100, 0) == e);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(e->retained);
	assert(d->entry_leader == e);
	/*
	 * kprobe reports a new thread of c as a fork. The parent of c, e, is
	 * retained and no longer points to its own entry leader, c keeps e all
	 * the same.
	 */
	assert(test_raw_event(&qq, test_kprobe_raw(RAW_WAKE_UP_NEW_TASK, 102,
	    103, 1, 100, 100)) == c);
	assert(c->entry_leader == e);

	/* d forks x, which gets the pid of e */
	assert(raw_event_insert(&qq,
	    test_ids_raw(RAW_WAKE_UP_NEW_TASK, 100, 101, 101, 101, 0)) == 0);
	qev = quark_queue_get_event(&qq);
	assert(qev != NULL);
	x = (struct quark_process *)qev->process;
	assert(x != e);
	assert(x->proc_entry_leader == 100);
	assert(x->entry_leader == e);
	assert(quark_event_to_ecs(&qq, qev, &buf, &len) == 0);
	assert(strstr(buf, "\"same_as_process\":true") == NULL);
	assert(strstr(buf, "\"same_as_process\":false") != NULL);
	free(buf);

	quark_queue_close(&qq);

	return (0);
}

/*
 * Test the parsed container ID cache and cgroup replacement.
 */
static int
t_process_container_cache(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_process	 qp;
	struct quark_container	 container;
	const char		*cached;
	char			*cgroup;

	bzero(&qp, sizeof(qp));
	bzero(&container, sizeof(container));
	TAILQ_INIT(&container.processes);

	/* Parse and cache the first container ID. */
	cgroup = strdup("/system.slice/docker-0a1d.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(process_container_id(&qp) != NULL);
	assert(!strcmp(qp.container_id, "docker://0a1d"));
	assert(qp.container_id_parsed);
	assert(qp.container_id != NULL);
	cached = qp.container_id;

	/*
	 * The same cgroup must preserve the cached ID and the container
	 * link.
	 */
	TAILQ_INSERT_TAIL(&container.processes, &qp, entry_container);
	qp.container = &container;

	cgroup = strdup("/system.slice/docker-0a1d.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(qp.container == &container);
	assert(qp.container_id == cached);
	assert(TAILQ_FIRST(&container.processes) == &qp);

	/*
	 * Any cgroup change drops the link and the cached ID, even a nested
	 * cgroup inside the same container. The parser only looks at the
	 * basename, so it does not relink nested cgroups yet.
	 */
	cgroup = strdup("/system.slice/docker-0a1d.scope/init.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(!strcmp(qp.cgroup, "/system.slice/docker-0a1d.scope/init.scope"));
	assert(qp.container == NULL);
	assert(TAILQ_EMPTY(&container.processes));
	assert(qp.container_id == NULL);
	assert(!qp.container_id_parsed);

	/*
	 * A different container cgroup must remove the old link and clear
	 * the cached ID.
	 */
	cgroup = strdup("/system.slice/docker-0a1d.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(!strcmp(process_container_id(&qp), "docker://0a1d"));
	TAILQ_INSERT_TAIL(&container.processes, &qp, entry_container);
	qp.container = &container;

	cgroup = strdup("/system.slice/containerd-0e3.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(qp.container == NULL);
	assert(TAILQ_EMPTY(&container.processes));
	assert(qp.container_id == NULL);
	assert(!qp.container_id_parsed);

	assert(!strcmp(process_container_id(&qp), "containerd://0e3"));
	assert(qp.container_id_parsed);

	/*
	 * A host cgroup, like a reused PID now owned by a host process,
	 * must not keep the container link or the cached ID.
	 */
	TAILQ_INSERT_TAIL(&container.processes, &qp, entry_container);
	qp.container = &container;
	cgroup = strdup("/user.slice/user-1000.slice");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(qp.container == NULL);
	assert(TAILQ_EMPTY(&container.processes));
	assert(qp.container_id == NULL);
	assert(!qp.container_id_parsed);
	assert(process_container_id(&qp) == NULL);
	assert(qp.container_id_parsed);

	free(qp.cgroup);
	free(qp.container_id);

	/* Cache a negative parse result on a fresh process. */
	bzero(&qp, sizeof(qp));
	cgroup = strdup("/user.slice/user-1000.slice");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(process_container_id(&qp) == NULL);
	assert(qp.container_id_parsed);

	/* The second call uses the cached negative result. */
	assert(process_container_id(&qp) == NULL);
	assert(qp.container_id_parsed);

	/* A container cgroup after a negative result must be parsed. */
	cgroup = strdup("/system.slice/docker-1a7e.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(!qp.container_id_parsed);
	assert(!strcmp(process_container_id(&qp), "docker://1a7e"));
	assert(qp.container_id_parsed);

	free(qp.cgroup);
	free(qp.container_id);

	return (0);
}

/*
 * Test container linking when metadata arrives before or after the
 * process.
 */
static int
t_link_container_data(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_process	 qp;
	struct quark_process	*iter_qp, *lookup_qp;
	struct quark_process_iter qi;
	struct quark_container	*container;
	struct quark_queue_stats qs;
	const struct quark_process *seen;
	const char		*cached;

	quark_queue_init_bare(&qq);
	bzero(&qp, sizeof(qp));

	qp.cgroup = strdup("/system.slice/docker-7a6e7.scope");
	assert(qp.cgroup != NULL);

	/* No metadata exists. RB_EMPTY must stop the parse. */
	link_container_data(&qq, &qp);
	assert(qp.container == NULL);
	assert(qp.container_id == NULL);
	assert(!qp.container_id_parsed);

	/*
	 * Unrelated metadata now exists. The lookup fails, but the parsed
	 * ID stays in the process cache.
	 */
	assert(quark_container_get(&qq, "docker://other", NULL) != NULL);
	link_container_data(&qq, &qp);
	assert(qp.container == NULL);
	assert(qp.container_id_parsed);
	assert(!strcmp(qp.container_id, "docker://7a6e7"));
	cached = qp.container_id;

	/* A second failed lookup must use the same cached string. */
	link_container_data(&qq, &qp);
	assert(qp.container == NULL);
	assert(qp.container_id == cached);

	/* Matching metadata arrives after the process. */
	container = quark_container_get(&qq, "docker://7a6e7", NULL);
	assert(container != NULL);
	link_container_data(&qq, &qp);
	assert(qp.container == container);
	assert(TAILQ_FIRST(&container->processes) == &qp);

	/* Public cache reads must link metadata that arrived later. */
	lookup_qp = test_process_event(&qq, 100,
	    "/system.slice/docker-100c.scope");
	iter_qp = test_process_event(&qq, 200,
	    "/system.slice/docker-17e6a7.scope");

	assert(quark_container_get(&qq, "docker://100c", NULL) != NULL);
	assert(quark_container_get(&qq, "docker://17e6a7", NULL) != NULL);
	assert(lookup_qp->container == NULL);
	assert(iter_qp->container == NULL);

	seen = quark_process_lookup(&qq, lookup_qp->pid);
	assert(seen == lookup_qp);
	assert(lookup_qp->container != NULL);
	assert(!strcmp(lookup_qp->container->container_id, "docker://100c"));

	quark_process_iter_init(&qi, &qq);
	seen = quark_process_iter_next(&qi);
	assert(seen == lookup_qp);
	seen = quark_process_iter_next(&qi);
	assert(seen == iter_qp);
	assert(iter_qp->container != NULL);
	assert(!strcmp(iter_qp->container->container_id, "docker://17e6a7"));
	assert(quark_process_iter_next(&qi) == NULL);

	/* Stats must work without a backend. */
	quark_queue_get_stats(&qq, &qs);
	assert(qs.insertions == 2);

	quark_queue_close(&qq);
	assert(qp.container == NULL);

	free(qp.cgroup);
	free(qp.container_id);

	return (0);
}

/*
 * A container created through the API before the kube talker reports its
 * pod must be attached to that pod and completed, not rejected as a
 * duplicate. Processes already linked to it must survive, a repeated pod
 * update must be a NOP and a second pod claiming the same container must
 * be refused without touching the first link.
 */
static int
t_kube_container_attach(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_container	*container;
	struct quark_process	*qp;
	const struct quark_pod	*pod, *other;
	cJSON			*json, *other_json;
	const char		*pod_json =
	    "{\"kind\":\"Pod\","
	    "\"metadata\":{\"name\":\"web\",\"namespace\":\"default\","
	    "\"uid\":\"pod-1\",\"labels\":{\"app\":\"web\"}},"
	    "\"spec\":{\"containers\":[{\"name\":\"nginx\"}]},"
	    "\"status\":{\"phase\":\"Running\","
	    "\"podIPs\":[{\"ip\":\"10.0.0.7\"}],"
	    "\"containerStatuses\":[{\"name\":\"nginx\","
	    "\"image\":\"registry.k8s.io/nginx:1.25\","
	    "\"imageID\":\"docker-pullable://registry.k8s.io/nginx@sha256:abc\","
	    "\"containerID\":\"docker://abc\","
	    "\"state\":{\"running\":{}}}]}}";
	const char		*other_pod_json =
	    "{\"kind\":\"Pod\","
	    "\"metadata\":{\"name\":\"web2\",\"namespace\":\"default\","
	    "\"uid\":\"pod-2\"},"
	    "\"spec\":{\"containers\":[{\"name\":\"nginx\"}]},"
	    "\"status\":{\"phase\":\"Running\","
	    "\"containerStatuses\":[{\"name\":\"nginx\","
	    "\"image\":\"registry.k8s.io/nginx:1.25\","
	    "\"imageID\":\"docker-pullable://registry.k8s.io/nginx@sha256:abc\","
	    "\"containerID\":\"docker://abc\","
	    "\"state\":{\"running\":{}}}]}}";

	quark_queue_init_bare(&qq);

	/* The library user registers the container first, pod unknown. */
	container = quark_container_create(&qq, "docker://abc", NULL, NULL,
	    NULL);
	assert(container != NULL);
	assert(container->pod == NULL);
	qp = test_process_event(&qq, 100, "/system.slice/docker-abc.scope");
	assert(qp->container == container);

	/* The talker reports the pod that owns it. */
	json = cJSON_Parse(pod_json);
	assert(json != NULL);
	assert(kube_handle_pod(&qq, json) == 0);

	/* Same object, now attached to the pod and completed. */
	assert(quark_container_lookup(&qq, "docker://abc") == container);
	pod = quark_pod_lookup(&qq, "pod-1");
	assert(pod != NULL);
	assert(container->pod == pod);
	assert(!RB_EMPTY(&pod->containers));
	assert(!strcmp(container->name, "nginx"));
	assert(!strcmp(container->image, "registry.k8s.io/nginx:1.25"));
	assert(!strcmp(container->image_id,
	    "docker-pullable://registry.k8s.io/nginx@sha256:abc"));
	assert(!strcmp(container->image_name, "nginx"));
	assert(!strcmp(container->image_tag, "1.25"));
	assert(!strcmp(container->image_hash, "sha256:abc"));
	assert(qp->container == container);
	assert(TAILQ_FIRST(&container->processes) == qp);

	/* A repeated update of the same pod changes nothing. */
	assert(kube_handle_pod(&qq, json) == 0);
	assert(quark_container_lookup(&qq, "docker://abc") == container);
	assert(container->pod == pod);
	assert(qp->container == container);
	cJSON_Delete(json);

	/*
	 * Another pod claiming the same container is refused per container,
	 * the pod itself is still created, and the first link is untouched.
	 */
	other_json = cJSON_Parse(other_pod_json);
	assert(other_json != NULL);
	assert(kube_handle_pod(&qq, other_json) == 0);
	other = quark_pod_lookup(&qq, "pod-2");
	assert(other != NULL);
	assert(RB_EMPTY(&other->containers));
	assert(container->pod == pod);
	assert(qp->container == container);
	cJSON_Delete(other_json);

	quark_queue_close(&qq);

	return (0);
}

/*
 * A pod created through the API before the kube talker reports it must
 * be completed by the talker, not left with unset fields. Fields the API
 * user did set are kept, first writer wins, like for containers.
 */
static int
t_kube_pod_attach(const struct test *t, struct quark_queue_attr *qa)
{
	const struct {
		const char *name, *ns;
		const char *expected_name, *expected_ns;
	} cases[] = {
		{ NULL, NULL, "web", "default" },
		{ "api-web", NULL, "api-web", "default" },
		{ NULL, "api-ns", "web", "api-ns" },
		{ "api-web", "api-ns", "api-web", "api-ns" },
	};
	const char	*pod_json =
	    "{\"kind\":\"Pod\","
	    "\"metadata\":{\"name\":\"web\",\"namespace\":\"default\","
	    "\"uid\":\"pod-1\"},"
	    "\"spec\":{\"containers\":[]},"
	    "\"status\":{\"phase\":\"Running\",\"containerStatuses\":[]}}";
	size_t		 i;

	for (i = 0; i < nitems(cases); i++) {
		struct quark_queue	 qq;
		struct quark_pod	*pod;
		cJSON			*json;

		quark_queue_init_bare(&qq);
		pod = quark_pod_create(&qq, "pod-1", cases[i].name,
		    cases[i].ns, NULL);
		assert(pod != NULL);

		json = cJSON_Parse(pod_json);
		assert(json != NULL);
		assert(kube_handle_pod(&qq, json) == 0);
		cJSON_Delete(json);

		assert(quark_pod_lookup(&qq, "pod-1") == pod);
		assert(pod->name != NULL);
		assert(!strcmp(pod->name, cases[i].expected_name));
		assert(pod->ns != NULL);
		assert(!strcmp(pod->ns, cases[i].expected_ns));
		assert(pod->phase != NULL);
		assert(!strcmp(pod->phase, "Running"));

		quark_queue_close(&qq);
	}

	return (0);
}

/*
 * quark_queue_open() must refuse anything but exactly one backend
 * with EINVAL, and the default attr must select only EBPF.
 */
static int
t_backend_flags(const struct test *t, struct quark_queue_attr *unused)
{
	struct quark_queue	 qq;
	struct quark_queue_attr	 attr;
	size_t			 i;
	int			 bad_backends[] = {
		0,
		QQ_EBPF | QQ_KPROBE,
		QQ_EBPF | QQ_NOVA,
		QQ_KPROBE | QQ_NOVA,
		QQ_EBPF | QQ_KPROBE | QQ_NOVA,
	};

	quark_queue_default_attr(&attr);
	assert((attr.flags & (QQ_EBPF | QQ_KPROBE | QQ_NOVA)) == QQ_EBPF);

	for (i = 0; i < nitems(bad_backends); i++) {
		quark_queue_default_attr(&attr);
		attr.flags &= ~(QQ_EBPF | QQ_KPROBE | QQ_NOVA);
		attr.flags |= bad_backends[i];
		errno = 0;
		assert(quark_queue_open(&qq, &attr) == -1);
		assert(errno == EINVAL);
	}

	return (0);
}

/* A failed diagnostic write must preserve the nova validation error. */
static void
check_nova_ruleset_errno(struct quark_queue_attr *attr)
{
	struct quark_queue	 qq;
	char			*verbose_env;
	int			 full_fd, stderr_fd, saved_verbose;
	int			 r, saved_errno, stderr_error;

	verbose_env = getenv("QUARK_VERBOSE");
	if (verbose_env != NULL) {
		if ((verbose_env = strdup(verbose_env)) == NULL)
			err(1, "copy QUARK_VERBOSE");
		if (unsetenv("QUARK_VERBOSE") == -1)
			err(1, "unset QUARK_VERBOSE");
	}
	saved_verbose = quark_verbose;
	quark_verbose = QUARK_VL_WARN;

	if ((stderr_fd = dup(STDERR_FILENO)) == -1)
		err(1, "dup stderr");
	if ((full_fd = open("/dev/full", O_WRONLY | O_CLOEXEC)) == -1)
		err(1, "open /dev/full");
	if (dup2(full_fd, STDERR_FILENO) == -1)
		err(1, "redirect stderr");
	close(full_fd);
	clearerr(stderr);

	errno = 0;
	r = quark_queue_open(&qq, attr);
	saved_errno = errno;
	stderr_error = ferror(stderr);

	if (dup2(stderr_fd, STDERR_FILENO) == -1)
		err(1, "restore stderr");
	close(stderr_fd);
	clearerr(stderr);
	quark_verbose = saved_verbose;
	if (verbose_env != NULL) {
		if (setenv("QUARK_VERBOSE", verbose_env, 1) == -1)
			err(1, "restore QUARK_VERBOSE");
		free(verbose_env);
	}

	assert(stderr_error);
	assert(r == -1);
	assert(saved_errno == ENOTSUP);
}

static int
t_nova_ruleset_validation(const struct test *t, struct quark_queue_attr *unused)
{
	struct quark_queue	 qq;
	struct quark_queue_attr	 attr;
	struct quark_ruleset	 ruleset;
	size_t			 i;
	char			*policies[] = {
		"tag log {\n on any\n}\n",
		"drop on process.pid { 1 2 }\n",
		"drop on file.exec_change\n",
		"drop on event.scope container\n",
		"drop on pod.name test\n",
		"drop on container.image test\n",
	};

	quark_queue_default_attr(&attr);
	attr.flags = QQ_NOVA;
	attr.ruleset = &ruleset;
	for (i = 0; i < nitems(policies); i++) {
		ruleset_from_string(&ruleset, policies[i]);
		errno = 0;
		assert(quark_queue_open(&qq, &attr) == -1);
		assert(errno == ENOTSUP);
		quark_ruleset_clear(&ruleset);
	}

	ruleset_from_string(&ruleset, policies[0]);
	check_nova_ruleset_errno(&attr);
	quark_ruleset_clear(&ruleset);

	quark_ruleset_init(&ruleset);
	for (i = 0; i < NOVA_MAX_RULES + 1; i++)
		assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP,
		    0) != NULL);
	errno = 0;
	assert(quark_queue_open(&qq, &attr) == -1);
	assert(errno == EFBIG);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_hanson(const struct test *t, struct quark_queue_attr *qa)
{
	struct hanson	 h;
	char		*buf;
	size_t		 buf_len;
	int		 basic_first = 1;
	const char	*expected =
	    "{\"basic\":{"
	    "\"foo\":\"bar\","
	    "\"zero\":0,"
	    "\"one\":1,"
	    "\"two\":2,"
	    "\"neg_one\":-1,"
	    "\"int64_min\":-9223372036854775808,"
	    "\"int64_min_plus_one\":-9223372036854775807,"
	    "\"int64_max\":9223372036854775807"
	    "}}";

	assert(hanson_open(&h) == 0);

	hanson_add_object(&h, "basic", NULL);
	/* Test escaped strings */
	hanson_add_key_value(&h, "foo", "bar", &basic_first);
	hanson_add_key_value_int(&h, "zero", 0, &basic_first);
	hanson_add_key_value_int(&h, "one", 1, &basic_first);
	hanson_add_key_value_int(&h, "two", 2, &basic_first);
	hanson_add_key_value_int(&h, "neg_one", -1, &basic_first);
	hanson_add_key_value_int(&h, "int64_min", INT64_MIN, &basic_first);
	hanson_add_key_value_int(&h, "int64_min_plus_one", -9223372036854775807LL, &basic_first);
	hanson_add_key_value_int(&h, "int64_max", INT64_MAX, &basic_first);
	hanson_close_object(&h);

	assert(hanson_close(&h, &buf, &buf_len) == 0);

	if (strcmp(buf, expected)) {
		errx(1, "json doesn't match\n got: %s\nwant: %s\n",
		    buf, expected);
	}
	free(buf);

	return (0);
}

static int
t_hanson_escape(const struct test *t, struct quark_queue_attr *qa)
{
	struct hanson	 h;
	char		*buf;
	size_t		 buf_len;
	int		 esc_first = 1;
	const char	*expected =
	    "{\"mytest\":{"
	    "\"esc_bslash\":\"_\\\\_\","
	    "\"esc_dquote\":\"_\\\"_\","
	    "\"esc_bspace\":\"_\\b_\","
	    "\"esc_feed\":\"_\\f_\","
	    "\"esc_nl\":\"_\\n_\","
	    "\"esc_cr\":\"_\\r_\","
	    "\"esc_tab\":\"_\\t_\","
	    "\"esc_unicode\":\"_\\u0001_\""
	    "}}";

	assert(hanson_open(&h) == 0);

	hanson_add_object(&h, "mytest", NULL);
	/* Test escaped strings */
	hanson_add_key_value(&h, "esc_bslash", "_\\_", &esc_first);
	hanson_add_key_value(&h, "esc_dquote", "_\"_", &esc_first);

	hanson_add_key_value(&h, "esc_bspace", "_\b_", &esc_first);
	hanson_add_key_value(&h, "esc_feed", "_\f_", &esc_first);
	hanson_add_key_value(&h, "esc_nl", "_\n_", &esc_first);
	hanson_add_key_value(&h, "esc_cr", "_\r_", &esc_first);
	hanson_add_key_value(&h, "esc_tab", "_\t_", &esc_first);
	hanson_add_key_value(&h, "esc_unicode", "_\1_", &esc_first);
	hanson_close_object(&h);

	assert(hanson_close(&h, &buf, &buf_len) == 0);

	if (strcmp(buf, expected)) {
		errx(1, "json doesn't match\n got: %s\nwant: %s\n",
		    buf, expected);
	}
	free(buf);

	return (0);
}

/*
 * The digits after the dot of an ECS date are a decimal fraction of a
 * second, so milliseconds always take three of them: 5ms is .005 and
 * not .5 which parses as 'half a second'.
 */
static int
t_ecs_date(const struct test *t, struct quark_queue_attr *qa)
{
	/* 2016-05-23T08:05:34Z */
	const u64	base = 1463990734ULL * NS_PER_S;
	const struct {
		u64		 ns;
		const char	*expected;
	} cases[] = {
		{ 0,			"2016-05-23T08:05:34.000Z" },
		{ MS_TO_NS(5),		"2016-05-23T08:05:34.005Z" },
		{ MS_TO_NS(50),		"2016-05-23T08:05:34.050Z" },
		{ MS_TO_NS(99),		"2016-05-23T08:05:34.099Z" },
		{ MS_TO_NS(100),	"2016-05-23T08:05:34.100Z" },
		{ MS_TO_NS(853),	"2016-05-23T08:05:34.853Z" },
		/* Truncated, never rounded into the next second */
		{ NS_PER_S - 1,		"2016-05-23T08:05:34.999Z" },
	};
	const char	*keys[] = { "ctime", "mtime", "atime" };
	size_t		 i, j;

	for (i = 0; i < nitems(cases); i++) {
		struct quark_queue	 qq;
		struct quark_file	 file;
		struct quark_event	 event = {
			.events = QUARK_EV_FILE,
			.file = &file
		};
		char			 want[64], *ecs = NULL;
		size_t			 ecs_len = 0;

		quark_queue_init_bare(&qq);
		bzero(&file, sizeof(file));
		file.path = "/tmp/file";
		file.op_mask = QUARK_FILE_OP_MODIFY;
		file.ctime = file.mtime = file.atime = base + cases[i].ns;
		assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
		for (j = 0; j < nitems(keys); j++) {
			snprintf(want, sizeof(want), "\"%s\":\"%s\"",
			    keys[j], cases[i].expected);
			if (strstr(ecs, want) == NULL)
				errx(1, "no %s in:\n%s", want, ecs);
		}
		free(ecs);
		quark_queue_close(&qq);
	}

	return (0);
}

/*
 * ECS puts the effective ids in process.{user,group} and the real and saved
 * ones next to them, not inside process.user. The same goes for the parent
 * and the leaders. The bare queue has no passwd or group entries, so the
 * names are not checked. The ids are keywords in ECS, so strings.
 */
static int
t_ecs_process_user(const struct test *t, struct quark_queue_attr *qa)
{
	const char		*keys[] = {
		"user", "real_user", "saved_user",
		"group", "real_group", "saved_group"
	};
	const char		*nested[] = {
		"parent", "group_leader", "session_leader", "entry_leader"
	};
	struct quark_queue	 qq;
	struct quark_process	*qps[1 + nitems(nested)];
	struct quark_event	 event;
	const char		*legacy[] = {
		"group", "real_user", "real_group", "saved_user", "saved_group"
	};
	cJSON			*json, *proc, *id;
	char			 want[16], *ecs = NULL;
	size_t			 ecs_len = 0, i, j;

	quark_queue_init_bare(&qq);
	qq.flags |= QQ_ENTRY_LEADER;
	/* qps[0] is the process, the others its parent and leaders */
	for (i = 0; i < nitems(qps); i++) {
		qps[i] = test_process_event(&qq, 100 + i, "/");
		qps[i]->flags |= QUARK_F_PROC;
		/* Distinct ids, i * 10 + the index in keys[] */
		qps[i]->proc_euid = i * 10;
		qps[i]->proc_uid = i * 10 + 1;
		qps[i]->proc_suid = i * 10 + 2;
		qps[i]->proc_egid = i * 10 + 3;
		qps[i]->proc_gid = i * 10 + 4;
		qps[i]->proc_sgid = i * 10 + 5;
	}
	qps[0]->proc_ppid = qps[1]->pid;
	qps[0]->proc_pgid = qps[2]->pid;
	qps[0]->proc_sid = qps[3]->pid;
	qps[0]->proc_entry_leader = qps[4]->pid;

	bzero(&event, sizeof(event));
	event.process = qps[0];
	assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
	json = cJSON_Parse(ecs);
	assert(json != NULL);
	for (i = 0; i < nitems(qps); i++) {
		proc = cJSON_GetObjectItemCaseSensitive(json, "process");
		if (i > 0)
			proc = cJSON_GetObjectItemCaseSensitive(proc,
			    nested[i - 1]);
		for (j = 0; j < nitems(keys); j++) {
			id = cJSON_GetObjectItemCaseSensitive(
			    cJSON_GetObjectItemCaseSensitive(proc, keys[j]),
			    "id");
			snprintf(want, sizeof(want), "%zu", i * 10 + j);
			if (!cJSON_IsString(id) || strcmp(id->valuestring, want))
				errx(1, "%s %s.id is not \"%s\" in:\n%s",
				    i > 0 ? nested[i - 1] : "process",
				    keys[j], want, ecs);
		}
		/* user only has id and name, nothing nested */
		for (j = 0; j < nitems(legacy); j++)
			if (cJSON_GetObjectItemCaseSensitive(
			    cJSON_GetObjectItemCaseSensitive(proc, "user"),
			    legacy[j]) != NULL)
				errx(1, "%s user.%s in:\n%s",
				    i > 0 ? nested[i - 1] : "process",
				    legacy[j], ecs);
	}
	cJSON_Delete(json);
	free(ecs);
	quark_queue_close(&qq);

	return (0);
}

/*
 * file.{uid,gid,inode} are keywords in ECS, so strings. The inode is 64 bits
 * wide and must not be truncated.
 */
static int
t_ecs_file_ids(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_file	 file;
	struct quark_event	 event = {
		.events = QUARK_EV_FILE,
		.file = &file
	};
	cJSON			*json, *f;
	char			*ecs = NULL;
	size_t			 ecs_len = 0, i;
	const char		*keys[] = { "uid", "gid", "inode" };
	const char		*want[] = { "1001", "1002", "18446744073709551615" };

	quark_queue_init_bare(&qq);
	bzero(&file, sizeof(file));
	file.path = "/tmp/file";
	file.op_mask = QUARK_FILE_OP_MODIFY;
	file.uid = 1001;
	file.gid = 1002;
	file.inode = UINT64_MAX;
	assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
	json = cJSON_Parse(ecs);
	assert(json != NULL);
	for (i = 0; i < nitems(keys); i++) {
		f = cJSON_GetObjectItemCaseSensitive(
		    cJSON_GetObjectItemCaseSensitive(json, "file"), keys[i]);
		if (!cJSON_IsString(f) || strcmp(f->valuestring, want[i]))
			errx(1, "file.%s is not \"%s\" in:\n%s",
			    keys[i], want[i], ecs);
	}
	cJSON_Delete(json);
	free(ecs);
	quark_queue_close(&qq);

	return (0);
}

/* key of obj is the string want, or is absent if want is NULL */
static void
assert_ecs_string(const cJSON *obj, const char *key, const char *want,
    size_t i, const char *ecs)
{
	const cJSON	*v;

	v = cJSON_GetObjectItemCaseSensitive(obj, key);
	if (want == NULL) {
		if (v != NULL)
			errx(1, "case %zu: unexpected %s in:\n%s", i, key, ecs);
	} else if (!cJSON_IsString(v) || strcmp(v->valuestring, want))
		errx(1, "case %zu: %s is not \"%s\" in:\n%s", i, key, want, ecs);
}

/*
 * The old path of a rename or a link is file.Ext.original.path, with its
 * extension, and the target of a symlink is file.target_path. A file event
 * without them has neither.
 */
static int
t_ecs_file_paths(const struct test *t, struct quark_queue_attr *qa)
{
	const struct {
		u32		 op_mask;
		const char	*path;
		const char	*old_path;
		const char	*old_ext;
		const char	*sym_target;
	} cases[] = {
		{ QUARK_FILE_OP_MOVE, "/tmp/run.sh", "/tmp/x.tmp", "tmp", NULL },
		{ QUARK_FILE_OP_LINK, "/tmp/link", "/tmp/file", NULL, NULL },
		{ QUARK_FILE_OP_LINK, "/tmp/s2", "/tmp/s", NULL, "/etc/hosts" },
		{ QUARK_FILE_OP_REMOVE, "/tmp/s", NULL, NULL, "/etc/hosts" },
		{ QUARK_FILE_OP_MODIFY, "/tmp/file", NULL, NULL, NULL },
	};
	size_t		 i;

	for (i = 0; i < nitems(cases); i++) {
		struct quark_queue	 qq;
		struct quark_file	 file;
		struct quark_event	 event;
		cJSON			*json, *f, *ext, *original;
		char			*ecs = NULL;
		size_t			 ecs_len = 0;

		quark_queue_init_bare(&qq);
		bzero(&event, sizeof(event));
		bzero(&file, sizeof(file));
		file.op_mask = cases[i].op_mask;
		file.path = cases[i].path;
		file.old_path = cases[i].old_path;
		file.sym_target = cases[i].sym_target;
		event.events = QUARK_EV_FILE;
		event.file = &file;
		assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
		json = cJSON_Parse(ecs);
		assert(json != NULL);
		f = cJSON_GetObjectItemCaseSensitive(json, "file");
		assert(f != NULL);
		assert_ecs_string(f, "path", cases[i].path, i, ecs);
		assert_ecs_string(f, "target_path", cases[i].sym_target, i, ecs);
		ext = cJSON_GetObjectItemCaseSensitive(f, "Ext");
		if (cases[i].old_path == NULL) {
			if (ext != NULL)
				errx(1, "case %zu: unexpected Ext in:\n%s",
				    i, ecs);
		} else {
			original = cJSON_GetObjectItemCaseSensitive(ext,
			    "original");
			if (original == NULL)
				errx(1, "case %zu: no Ext.original in:\n%s",
				    i, ecs);
			assert_ecs_string(original, "path", cases[i].old_path,
			    i, ecs);
			assert_ecs_string(original, "extension",
			    cases[i].old_ext, i, ecs);
		}
		cJSON_Delete(json);
		free(ecs);
		quark_queue_close(&qq);
	}

	return (0);
}

/*
 * event.action is an array with one value per operation of the event. A file
 * open for write is "open", any other modify, a content change too, is
 * "modification", both when aggregated.
 */
static int
t_ecs_action(const struct test *t, struct quark_queue_attr *qa)
{
#define FC(_c)		QUARK_FILE_CH_ ## _c
#define FO(_o)		QUARK_FILE_OP_ ## _o
	const struct {
		u64		 events;
		u32		 op_mask;
		u32		 change_mask;
		const char	*expected;
	} cases[] = {
		{ QUARK_EV_FORK,	0, 0,	"[\"fork\"]" },
		{ QUARK_EV_FORK | QUARK_EV_EXEC | QUARK_EV_EXIT, 0, 0,
					"[\"fork\",\"exec\",\"end\"]" },
		{ QUARK_EV_SOCK_CONN_ESTABLISHED | QUARK_EV_SOCK_CONN_CLOSED,
		    0, 0, "[\"connection-established\",\"connection-closed\"]" },
		{ QUARK_EV_PACKET,	0, 0,	"[\"packet-dns-received\"]" },
		{ QUARK_EV_FILE,	FO(CREATE), 0,	"[\"creation\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(CONTENT),
							"[\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(OPEN_WRITE), "[\"open\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(OPEN_WRITE) | FC(CONTENT),
					"[\"open\",\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(CONTENT) | FC(PERMS),
							"[\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(PERMS),
							"[\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(OWNER),
							"[\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(XATTRS),
							"[\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), 0,	"[\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MODIFY), FC(OPEN_WRITE) | FC(PERMS),
					"[\"open\",\"modification\"]" },
		{ QUARK_EV_FILE,	FO(MOVE), 0,	"[\"rename\"]" },
		{ QUARK_EV_FILE,	FO(LINK), 0,	"[\"link\"]" },
		{ QUARK_EV_FILE,	FO(REMOVE), 0,	"[\"deletion\"]" },
		{ QUARK_EV_FILE,	FO(CREATE) | FO(MODIFY) | FO(MOVE) |
		    FO(REMOVE), FC(OPEN_WRITE) | FC(CONTENT),
		    "[\"creation\",\"open\",\"modification\",\"rename\","
		    "\"deletion\"]" },
	};
#undef FC
#undef FO
	size_t		 i;

	for (i = 0; i < nitems(cases); i++) {
		struct quark_queue	 qq;
		struct quark_file	 file;
		struct quark_packet	 packet;
		struct quark_event	 event;
		char			 want[128], *ecs = NULL;
		size_t			 ecs_len = 0;

		quark_queue_init_bare(&qq);
		bzero(&event, sizeof(event));
		bzero(&file, sizeof(file));
		bzero(&packet, sizeof(packet));
		event.events = cases[i].events;
		if (event.events & QUARK_EV_PACKET) {
			packet.origin = QUARK_PACKET_ORIGIN_DNS;
			packet.direction = QUARK_PACKET_DIR_INGRESS;
			event.packet = &packet;
		}
		if (event.events & QUARK_EV_FILE) {
			file.path = "/tmp/file";
			file.op_mask = cases[i].op_mask;
			file.change_mask = cases[i].change_mask;
			event.file = &file;
		}
		assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
		snprintf(want, sizeof(want), "\"action\":%s",
		    cases[i].expected);
		if (strstr(ecs, want) == NULL)
			errx(1, "case %zu: no %s in:\n%s", i, want, ecs);
		/* An open for write is not a file access event. */
		if (file.change_mask & QUARK_FILE_CH_OPEN_WRITE)
			assert(strstr(ecs, "\"access\":") == NULL);
		free(ecs);
		quark_queue_close(&qq);
	}

	return (0);
}

static int
t_rule_path(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*rule;
	char				 path1[] = "/tmp/quark-test-path1.XXXXXX";
	char				 path2[] = "/tmp/quark-test-path2.XXXXXX";
	int				 fd1, fd2;
	char				*text_ruleset;

	if ((fd1 = mkstemp(path1)) == -1)
		err(1, "mkstemp");
	if ((fd2 = mkstemp(path2)) == -1)
		err(1, "mkstemp");

	/*
	 * Make a rule that will drop file events to path1 from ourselves.
	 * We then write to both path1 and path2, we should see only the path2
	 * write.
	 */

	if (asprintf(&text_ruleset,
	    "drop on process.pid %d file.path /tmp/quark-test-path1*",
	    getpid()) == -1)
		err(1, "asprintf");
	ruleset_from_string(&ruleset, text_ruleset);
	free(text_ruleset);

	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->action == QUARK_RA_DROP);
	assert(rule->n_conds == 2);

	qa->ruleset = &ruleset;
	qa->flags |= QQ_FILE;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Write to a path1 */
	assert(write(fd1, "1", 1) == 1);
	close(fd1);
	if (unlink(path1) == -1)
		err(1, "unlink");
	/* Write to a path2 */
	assert(write(fd2, "1", 1) == 1);
	close(fd2);
	if (unlink(path2) == -1)
		err(1, "unlink");
	/* Fetch the path2 event */
	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_FILE);
	assert(!strcmp(qev->file->path, path2));
	/* Make sure it hits the rule once */
	assert(rule->hits == 1);
	assert(rule->evals > rule->hits);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_rule_exec_change(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*pass_rule, *drop_rule;
	char				 execpath[] = "/tmp/quark-test-exec.XXXXXX";
	char				 transientpath[] = "/tmp/quark-test-exectransient.XXXXXX";
	char				 modpath[] = "/tmp/quark-test-execmod.XXXXXX";
	char				 plainpath[] = "/tmp/quark-test-plain.XXXXXX";
	char				 createpath[64];
	int				 execfd, transientfd, modfd, plainfd, createfd;
	mode_t				 omask;
	char				*text_ruleset;

	/* createpath is created executable once we watch, it must not exist */
	snprintf(createpath, sizeof(createpath),
	    "/tmp/quark-test-execcreate.%d", getpid());
	if (unlink(createpath) == -1 && errno != ENOENT)
		err(1, "unlink");
	if ((execfd = mkstemp(execpath)) == -1)
		err(1, "mkstemp");
	if ((transientfd = mkstemp(transientpath)) == -1)
		err(1, "mkstemp");
	if ((modfd = mkstemp(modpath)) == -1)
		err(1, "mkstemp");
	if ((plainfd = mkstemp(plainpath)) == -1)
		err(1, "mkstemp");
	/* modpath is already executable before we start watching */
	if (chmod(modpath, 0755) == -1)
		err(1, "chmod");

	/*
	 * Pass executable-change events under execpath, drop everything else.
	 * We chmod execpath executable and leave plainpath alone, so we should
	 * only see the execpath event.
	 */
	if (asprintf(&text_ruleset,
	    "pass on process.pid %d file.path /tmp/quark-test-exec* file.exec_change\n"
	    "drop on process.pid %d\n",
	    getpid(), getpid()) == -1)
		err(1, "asprintf");
	ruleset_from_string(&ruleset, text_ruleset);
	free(text_ruleset);

	assert(ruleset.n_rules == 2);
	pass_rule = &ruleset.rules[0];
	assert(pass_rule->action == QUARK_RA_PASS);
	assert(pass_rule->n_conds == 3);
	drop_rule = &ruleset.rules[1];
	assert(drop_rule->action == QUARK_RA_DROP);
	assert(drop_rule->n_conds == 1);

	qa->ruleset = &ruleset;
	qa->flags |= QQ_FILE;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Touch plainpath without making it executable, must be dropped */
	assert(write(plainfd, "1", 1) == 1);
	close(plainfd);
	if (unlink(plainpath) == -1)
		err(1, "unlink");
	/* Modify contents of an already-executable file, must be dropped */
	assert(write(modfd, "1", 1) == 1);
	close(modfd);
	if (unlink(modpath) == -1)
		err(1, "unlink");
	/* Make execpath executable, must pass */
	assert(write(execfd, "1", 1) == 1);
	if (chmod(execpath, 0755) == -1)
		err(1, "chmod");
	close(execfd);
	if (unlink(execpath) == -1)
		err(1, "unlink");
	/* A transient executable mode must also pass after chmod removes it */
	assert(write(transientfd, "1", 1) == 1);
	if (chmod(transientpath, 0755) == -1)
		err(1, "chmod");
	if (chmod(transientpath, 0644) == -1)
		err(1, "chmod");
	close(transientfd);
	if (unlink(transientpath) == -1)
		err(1, "unlink");
	/*
	 * Create createpath executable, without a chmod, must pass: the create
	 * matches by itself, whatever file_events says about chmod.
	 */
	omask = umask(022);
	createfd = open(createpath, O_CREAT | O_EXCL | O_WRONLY, 0755);
	if (createfd == -1)
		err(1, "open %s", createpath);
	umask(omask);
	assert(write(createfd, "1", 1) == 1);
	close(createfd);
	if (unlink(createpath) == -1)
		err(1, "unlink");

	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_FILE);
	assert(!strcmp(qev->file->path, execpath));
	assert(qev->file->op_mask & QUARK_FILE_OP_MODIFY);
	assert(qev->file->mode & (S_IXUSR | S_IXGRP | S_IXOTH));
	/* Make sure it hits the rule once */
	assert(pass_rule->hits == 1);

	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_FILE);
	assert(!strcmp(qev->file->path, transientpath));
	assert(qev->file->op_mask & QUARK_FILE_OP_MODIFY);
	assert(qev->file->change_mask & QUARK_FILE_CH_PERMS);
	assert(qev->file->mode & (S_IXUSR | S_IXGRP | S_IXOTH));
	/* The transient executable change must hit the rule too */
	assert(pass_rule->hits == 2);

	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_FILE);
	assert(!strcmp(qev->file->path, createpath));
	assert(qev->file->op_mask & QUARK_FILE_OP_CREATE);
	assert(!(qev->file->change_mask & QUARK_FILE_CH_PERMS));
	assert(qev->file->mode & (S_IXUSR | S_IXGRP | S_IXOTH));
	/* The executable create must hit the rule without a chmod */
	assert(pass_rule->hits == 3);
	/* evals must be bigger than hits, since it must have dropped others */
	assert(pass_rule->evals > pass_rule->hits);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_rule_path2(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*suff_rule, *inf_rule, *drop_rule;
	char				 suff[] = "/tmp/quark-test-suff.XXXXXX";
	char				 other[] = "/tmp/quark-test-other.XXXXXX";
	char				 inf[512];
	int				 suff_fd, other_fd, inf_fd;
	char				*text_ruleset;

	if ((suff_fd = mkstemp(suff)) == -1)
		err(1, "mkstemp");
	if ((other_fd = mkstemp(other)) == -1)
		err(1, "mkstemp");
	snprintf(inf, sizeof(inf), "/tmp/quark-test-%d-infix", getpid());
	if ((inf_fd = open(inf, O_RDWR | O_CREAT, 0644)) == -1)
		err(1, "open");

	if (asprintf(&text_ruleset,
	    "pass on process.pid %d file.path /tmp/quark-test-suff*\n"
	    "pass on process.pid %d file.path /tmp/quark-test-*-infix\n"
	    "drop on process.pid %d\n",
	    getpid(), getpid(), getpid()) == -1)
		err(1, "asprintf");
	ruleset_from_string(&ruleset, text_ruleset);
	free(text_ruleset);

	assert(ruleset.n_rules == 3);

	/* Assert suff_rule */
	suff_rule = &ruleset.rules[0];
	assert(suff_rule->action == QUARK_RA_PASS);
	assert(suff_rule->n_conds == 2);

	/* Assert inf_rule */
	inf_rule = &ruleset.rules[1];
	assert(inf_rule->action == QUARK_RA_PASS);
	assert(inf_rule->n_conds == 2);

	/* Assert drop_rule */
	drop_rule = &ruleset.rules[2];
	assert(drop_rule->action == QUARK_RA_DROP);
	assert(drop_rule->n_conds == 1);

	/* Start the ball */
	qa->ruleset = &ruleset;
	qa->flags |= QQ_FILE;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Write to a other, this must be dropped */
	assert(write(other_fd, "1", 1) == 1);
	close(other_fd);
	if (unlink(other) == -1)
		err(1, "unlink");
	/* Write to a suff file, this must pass */
	assert(write(suff_fd, "1", 1) == 1);
	close(suff_fd);
	if (unlink(suff) == -1)
		err(1, "unlink");
	/* Write to a inf file, this must pass */
	assert(write(inf_fd, "1", 1) == 1);
	close(inf_fd);
	if (unlink(inf) == -1)
		err(1, "unlink");
	/* Fetch suff event, other should have been dropped */
	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_FILE);
	assert(!strcmp(qev->file->path, suff));
	/* Fetch inf event, other should have been dropped */
	qev = drain_for_pid(&qq, getpid());
	assert(qev->events & QUARK_EV_FILE);
	assert(!strcmp(qev->file->path, inf));
	/* Make sure it hits the rule once */
	assert(suff_rule->hits == 1);
	assert(inf_rule->hits == 1);
	assert(drop_rule->hits == 1);
	/* evals must be bigger than hits, since it must have dropped other */
	assert(suff_rule->evals > 1);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * quark_queue_get_event() must not return NULL when a ruleset drops an
 * event but an acceptable event is still buffered in the same batch.
 */
static int
t_rule_drop_batch(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*pass_rule, *drop_rule;
	uid_t				 uid;
	char				*text_ruleset;

	/*
	 * Pass events from uid 66666, drop everything else. We fork one
	 * child as uid 0, then one as uid 66666, and wait until both events
	 * expired, so the first quark_queue_get_event() sees both in the
	 * same batch: it must skip over the dropped uid 0 event and return
	 * the uid 66666 event instead of NULL.
	 */
	uid = 66666;
	if (asprintf(&text_ruleset,
	    "pass on process.uid %d\n"
	    "drop on any",
	    uid) == -1)
		err(1, "asprintf");
	ruleset_from_string(&ruleset, text_ruleset);
	free(text_ruleset);

	assert(ruleset.n_rules == 2);
	pass_rule = &ruleset.rules[0];
	assert(pass_rule->action == QUARK_RA_PASS);
	drop_rule = &ruleset.rules[1];
	assert(drop_rule->action == QUARK_RA_DROP);

	qa->ruleset = &ruleset;
	qa->hold_time = 10;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Fork the uid 0 child first, so its event precedes uid 66666's */
	fork_exec_nop();
	(void)fork_exec_nop1(0, uid);

	/* Wait until both events expired */
	msleep(qa->hold_time * 10);

	/* First call must be the uid 66666 event, NULL is a bug */
	qev = quark_queue_get_event(&qq);
	assert(qev != NULL);
	assert(qev->process != NULL);
	assert(qev->process->flags & QUARK_F_PROC);
	assert(qev->process->proc_euid == uid);
	assert(pass_rule->hits == 1);
	/* At least the uid 0 child's event was dropped to get here */
	assert(drop_rule->hits >= 1);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * When a ruleset drops all buffered events, quark_queue_get_event() must
 * filter through the whole batch in one call and then return NULL, instead
 * of chasing events that keep arriving mid-call.
 */
static int
t_rule_drop_all(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*rule;
	pid_t				 child;
	int				 i, status;

	ruleset_from_string(&ruleset, "drop on any");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->action == QUARK_RA_DROP);

	qa->ruleset = &ruleset;
	qa->hold_time = 10;

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* Generate three process events, all of which will be dropped */
	for (i = 0; i < 3; i++)
		fork_exec_nop();

	/*
	 * Fork a child that keeps generating events, so the stream is
	 * continuously replenished while we filter.
	 */
	if ((child = fork()) == -1)
		err(1, "fork");
	else if (child == 0) {
		/*
		 * Die with our parent, otherwise we linger holding the test
		 * harness' stderr pipe if an assert trips in the parent.
		 */
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) == -1)
			_exit(1);
		if (getppid() == 1)
			_exit(1);
		for (;;) {
			pid_t	spam;

			if ((spam = fork()) == -1)
				_exit(1);
			else if (spam == 0)
				_exit(0);
			if (waitpid(spam, NULL, 0) == -1)
				_exit(1);
		}
	}

	/* Wait until our three events expired */
	msleep(qa->hold_time * 10);

	assert(rule->hits == 0);
	/*
	 * One call must drop the whole expired batch and return NULL, bounded
	 * by a single populate, it may not chase the child's event stream.
	 * The alarm catches a runaway loop.
	 */
	alarm(10);
	qev = quark_queue_get_event(&qq);
	alarm(0);
	assert(qev == NULL);
	/* All three of our events were dropped within a single call */
	assert(rule->hits >= 3);

	if (kill(child, SIGKILL) == -1)
		err(1, "kill");
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_rule_poison(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	char				*text_ruleset;
	u64				 poison_tag;
	int				 i;

	/*
	 * We will add 3 rules.
	 * First rule poisons all our children with poison_tag.
	 * Second rule PASSes everything with poison_tag.
	 * Third rule DROPs everything else.
	 * We then fork children up to gran-gran-children(4 levels) and wait for
	 * their events.
	 */

	poison_tag = 1805;

	if (asprintf(&text_ruleset,
	    "poison %llu on process.ppid %d\n"
	    "pass on poison %llu\n"
	    "drop on any",
	    poison_tag, getpid(), poison_tag) == -1)
		err(1, "asprintf");
	ruleset_from_string(&ruleset, text_ruleset);
	free(text_ruleset);

	/* Start the ball */
	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/*
	 * Fork up to gran-gran-children, this only returns when they've all
	 * been waited for by their parents
	 */
	fork_n(4);

	/* There should be now exactly 4 events, all with FORK+EXIT */
	for (i = 0; i < 4; i++) {
		qev = drain_any(&qq);
		assert(qev->events == (QUARK_EV_FORK | QUARK_EV_EXIT));
		assert(qev->process != NULL);
		assert(qev->process->poison_tag == poison_tag);
	}

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_rule_poison_existing(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_process	*qp;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*rule;
	struct quark_rule_field		 rf;
	u64				 poison_tag;

	poison_tag = 1805;
	quark_ruleset_init(&ruleset);

	/* Add a rule to poison just ourselves */
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_POISON, poison_tag);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_PID;
	rf.pid = getpid();
	assert(!quark_rule_match_field(rule, rf));

	/* Start the ball, we should be poison even before getting any event */
	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	qp = quark_process_lookup(&qq, getpid());
	assert(qp != NULL);
	assert(qp->poison_tag == poison_tag);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_rule_id(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*rule;
	struct quark_rule_field		 rf;
	uid_t				 uid;
	struct timespec			 start, now;

	/*
	 * We will add 2 rules.
	 * First rule accepts only events from uid 66666.
	 * Second rule drops all events.
	 * We then generate one event from uid 0, and another from 66666, if we
	 * ever see the one with uid 0, it failed.
	 */

	uid = 66666;
	quark_ruleset_init(&ruleset);

	/* Accept events that match uid 66666 */
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_PASS, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_UID;
	rf.id = uid;
	assert(!quark_rule_match_field(rule, rf));

	/* Now block everything else */
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
	assert(rule != NULL);

	/* Start the ball */
	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/*
	 * fork a process in uid 0 followed by uid 66666.
	 */
	fork_exec_nop();
	(void)fork_exec_nop1(0, uid);

	/* There should be now exactly 4 events, all with FORK+EXIT */
	if (clock_gettime(CLOCK_MONOTONIC, &start) == -1)
		err(1, "clock_gettime");
	for (now = start; ;(void)clock_gettime(CLOCK_MONOTONIC, &now)) {
		if ((now.tv_sec - start.tv_sec) >= 5) {
			errno = ETIME;
			err(1, "timed out waiting event");
		}
		qev = drain_any(&qq);
		assert(qev->process != NULL);
		assert(qev->process->flags & QUARK_F_PROC);
		assert(qev->process->proc_euid == uid);
		break;
	}

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

static int
t_rule_parser(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_ruleset	  ruleset;
	int			  i;
	size_t			  j;
	char			**s;
	char			  parser_error[1024];
	char *good_cases[] = {
		"drop on any",
		"pass on any\n",
		"drop on process.pid 77\n",
		"pass on process.ppid 84\n",
		"drop on process.uid 230000\n",
		"drop on process.gid 1313\n",
		"pass on process.sid 11\n",
		"drop on file.path /foo/bar\n",
		"pass on file.path foo-bar\n",
		"pass on file.path /foo/* file.exec_change\n",
		"pass on event.scope container\n",
		"pass on pod.name nginx-*\n",
		"drop on pod.name *-sidecar\n",
		"drop on pod.name \"my pod\"\n",
		"drop on container.image docker.io/library/nginx:1.25\n",
		"drop on container.image */nginx:1.25\n",
		"pass on container.image registry.k8s.io/* event.scope container\n",
		"drop on process.exe /foo/bar\n",
		"drop on process.exe /foo/*\n",
		"drop on process.exe */bar\n",
		"drop on process.exe /*/bar\n",
		"pass on process.exe foo-bar\n",
		"drop on process.exe \"foo bar lero\"\n",
		"pass on process.exe /foo/*\n",
		"drop on process.exe \"/foo bar/*\"\n",
		"pass on process.exe \\\nfoo",	/* line split by \ */
		/* value lists */
		"drop on process.pid { 1 2 3 }\n",
		"drop on process.pid {1 2}\n",
		"drop on process.pid { 7 }\n",
		"drop on process.ppid { 1 2 } process.uid { 0 1000 }\n",
		"drop on process.gid { 0 1 } process.sid { 5 6 }\n",
		"drop on process.exe { /bin/* /usr/bin/* \"/opt/my app/*\" }\n",
		"drop on file.path { /tmp/* */.bashrc } file.exec_change\n",
		"pass on pod.name { nginx-* *-sidecar } container.image { a b }\n",
		"pass on event.scope { container }\n",
		"drop on event.scope host\n",
		"drop on event.scope unknown\n",
		"drop on event.scope { host unknown }\n",
		"poison 3 on poison { 1 2 }\n",
		"drop on pod.name {\n\tnginx-*\n\n\t*-sidecar # comment\n}\n",
		"drop on pod.name { a\n b } process.pid 1\n",
		/* braces are tokens, unless quoted or escaped */
		"drop on file.path \"/a{b}\"\n",
		"drop on file.path /a\\{b\\}\n",
		/* tag blocks */
		"tag log {\n\ton any\n}\n",
		"tag log {\n\ton any\n}",
		"tag alert {\n\texcept on file.path /tmp/*\n"
		    "\ton file.exec_change\n\ton process.pid { 1 2 }\n}\n",
		"tag log {\n\texcept on process.pid 1\n"
		    "\texcept on process.uid { 0 1 }\n\ton any\n}\n",
		"tag log {\n\n# comment\n\ton any # comment\n\n}\n",
		"tag log {\n\ton any\n}\ntag log {\n\ton process.pid 1\n}\n",
		"tag log {\n\ton any\n}\ntag alert {\n\ton any\n}\n",
		"tag \"alert\" {\n\ton any\n}\n",
		"tag log {\n\ton pod.name {\n\t\tx\n\t\ty\n\t}\n}\n",
		"drop on event.scope { host unknown }\n"
		    "tag log {\n\ton any\n}\ndrop on any\n",
		/* * is every value of a text field, as the any errors say */
		"drop on pod.name *\n",
		/*
		 * Words of the language as values, the keyword loop below tries
		 * each one alone after pod.name
		 */
		"drop on file.path on\n",
		"drop on pod.name { pass drop on tag except \"any\" }\n",
		"drop on pod.name { \"file.path\" tag }\n",
		/* a lone \ continues the rule, the next word may be a keyword */
		"drop on process.pid 1 \\\nprocess.uid 0\n",
		"drop on process.pid 1 \\\n\tprocess.uid 0\n",
		"drop \\\non \\\n\tany\n",
		"tag log {\n\ton pod.name a \\\n\t    process.exe /bin/sh\n}\n",
		"drop on process.pid \\\n1 \\\nprocess.uid \\\n0\n",
		"drop on process.pid\\\n\t\t  1 process.uid 0\n",
		"drop\\\n on\\\n any\n",
		"tag log {\n\ton pod.name\\\n\t    a process.exe /bin/sh\n}\n",
		"tag log {\n\texcept on pod.name except\n"
		    "\ton pod.name tag\n}\n",
		NULL
	};
	char *bad_cases[] = {
		"pass on pXrocess.pid 77",
		"pass",
		"pass\n",
		"pass on",
		"foo",
		"drop on process.exe /foo/bar**\n",
		"drop on process.exe **/foo/bar\n",
		"drop on process.exe **/foo/**bar\n",
		"drop on process.exe */foo/bar*\n",
		"drop on process.exe /foo**/bar\n",
		"pass on any any",
		"pass on any process.pid 1\n",
		"pass on process.pid 1 2",
		"pass on process.pid \"1 \"2",
		"drop on process.gid",
		"drop on foobar\n",
		"drop on process.exe",
		"drop on file.name \"foo\n",
		"drop on event.scope\n",
		"drop on event.scope guest\n",
		"drop on event.scope Host\n",
		"drop on event.scope { host guest }\n",
		"drop on pod.name\n",
		"drop on pod.name a*b*\n",
		"drop on container.image\n",
		"drop on container.image */nginx:*\n",
		/* value lists */
		"drop on process.pid { }\n",
		"drop on process.pid {\n",
		"drop on process.pid { 1 2\n",
		"drop on process.pid { 1 2",
		"drop on process.pid 1 }\n",
		"drop on process.pid } 1 {\n",
		"drop on { process.pid 1 }\n",
		"drop on process.pid { 1 { 2 } }\n",
		"drop on process.pid { 1 x }\n",
		"drop on process.pid { 1 0 }\n",
		"drop on process.exe { /a /b** }\n",
		"drop on file.exec_change { 1 }\n",
		"drop on any { }\n",
		"drop on event.scope { container guest }\n",
		"poison { 1 } on any\n",
		"drop on file.path /a{b\n",
		/* a word of the language is still checked as a value */
		"drop on process.pid any\n",
		"drop on event.scope tag\n",
		"poison on on any\n",
		"drop on file.exec_change any\n",
		/* tag blocks */
		"tag log {\n}\n",
		"tag log {\n\texcept on process.pid 1\n}\n",
		"tag log {\n\ton any\n\texcept on process.pid 1\n}\n",
		"tag log {\n\texcept on any\n\ton any\n}\n",
		"tag log {\n\tpass on any\n}\n",
		"tag log {\n\tpoison 1 on any\n}\n",
		"tag log {\n\ton any\n",
		"tag log { on any }\n",
		"tag log {\n\ton any }\n",
		"tag log\n{\n\ton any\n}\n",
		"tag log {\n\ttag alert {\n\t\ton any\n\t}\n}\n",
		"tag log {\n\ton any\n} drop on any\n",
		"tag log {\n\ton\n}\n",
		/* tag names: log and alert only */
		"tag a {\n\ton any\n}\n",
		"tag x.y_z-1 {\n\ton any\n}\n",
		"tag Log {\n\ton any\n}\n",
		"tag \"log \" {\n\ton any\n}\n",
		"tag blocked {\n\ton any\n}\n",
		"tag \"\" {\n\ton any\n}\n",
		"tag {\n\ton any\n}\n",
		"tag log alert {\n\ton any\n}\n",
		"tag on {\n\ton any\n}\n",
		"tag al\xe9rt {\n\ton any\n}\n",	/* a Latin-1 byte */
		"}\n",
		"on any\n",
		"except on any\n",
		NULL
	};
	struct {
		char		*rules;
		const char	*error;
	} error_cases[] = {
		{ "drop on pod.name\n", "missing value at line 1 column 17" },
		{ "drop on pod.name", "missing value at line 1 column 17" },
		{ "drop on pod.name\ndrop on any\n",
		    "missing value at line 1 column 17" },
		{ "drop on process.pid 1 process.exe\n",
		    "missing value at line 1 column 34" },
		{ "tag log {\n\ton pod.name\n}\n",
		    "missing value at line 2 column 13" },
		{ "tag log {\n\texcept on process.uid\n\ton any\n}\n",
		    "missing value at line 2 column 23" },
		/* an error on a '\n' is at the end of its line */
		{ "drop on pod.name # no value\ndrop on any\n",
		    "missing value at line 1 column 18" },
		{ "drop on\npass on any\n", "at line 1 column 8" },
		{ "drop on pod.name }\n", "missing value" },
		{ "tag log {\n\ton pod.name }\n", "missing value" },
		{ "drop on pod.name {}\n", "empty list" },
		{ "drop on pod.name {\n}\n", "empty list" },
		{ "drop on pod.name a b\n", "unexpected value b" },
		{ "drop on process.pid 1 2\n", "unexpected value 2" },
		{ "drop on process.pid 1 process.exe a b\n",
		    "unexpected value b" },
		{ "drop on pod.name tag except\n", "unexpected value except" },
		{ "drop on pod.name { a } b\n", "unexpected value b" },
		{ "drop on file.exec_change x\n",
		    "unexpected value x, file.exec_change takes no value" },
		{ "drop on pod.name a file.exec_change tag\n",
		    "unexpected value tag, file.exec_change takes no value" },
		{ "drop on file.exec_change pod.name a b\n",
		    "unexpected value b, a field takes one value" },
		{ "tag log {\n\ton pod.name a any\n}\n",
		    "unexpected value any" },
		{ "drop on pod.name a poison\n", "missing value" },
		/* any after on is every event, after a field it is an error */
		{ "tag alert {\n\ton process.exe any\n}\n",
		    "any matches every event only after on, use * to match "
		    "every value, or quote it at line 2 column 20" },
		{ "pass on pod.name any # every pod\ndrop on any\n",
		    "use * to match every value" },
		{ "pass on container.image any\ndrop on any\n",
		    "use * to match every value" },
		{ "drop on process.uid any\n",
		    "leave the field out to match every value, or write on any "
		    "if it is the only field" },
		{ "drop on event.scope any\n",
		    "leave the field out to match every value" },
		{ "drop on poison any\n",
		    "any matches every event only after on, poison takes a "
		    "tag number or a { } list of them" },
		/* an escaped character makes a word a value, not a keyword */
		{ "drop on \\any\n", "syntax error, unexpected STRING" },
		{ "drop on process\\.exe /bin/sh\n",
		    "syntax error, unexpected STRING" },
		{ "drop on process.exe { /bin/sh any }\n",
		    "any is not a value in a list, quote it to match the word "
		    "any, or if the list lacks its }, end it before the next "
		    "rule" },
		/* quoting is no hint for a number field */
		{ "drop on process.pid { 1 any }\n",
		    "any is not a value in a list, if the list lacks its }, "
		    "end it before the next rule at" },
		/* a } after the next field of the same rule */
		{ "drop on process.pid { 1 process.uid 0 }\n",
		    "process.uid is a field name, end the list with } before it "
		    "if it belongs to this rule, else before the next rule at" },
		{ "drop on pod.name { a process.exe /bin/sh }\n",
		    "process.exe is a field name, end the list with } before it "
		    "if it belongs to this rule, else before the next rule, or "
		    "quote it to use it as a "
		    "value" },
		{ "drop on process.pid process.exe /bin/sh\n",
		    "missing value before process.exe at" },
		/* except on takes no any and needs a condition */
		{ "tag log {\n\texcept on process.uid any\n\ton any\n}\n",
		    "any matches every event only after on, except on needs a "
		    "condition, leave the field out only if another one "
		    "remains at" },
		{ "tag log {\n\texcept on pod.name a process.uid any\n"
		    "\ton any\n}\n", "except on needs a condition" },
		{ "tag log {\n\ton process.uid any\n}\n",
		    "or write on any if it is the only field at" },
		{ "drop on pod.name a any\n", "unexpected value any" },
		{ "drop on file.exec_change any\n",
		    "unexpected value any, file.exec_change takes no value" },
		/* a list without its } is reported at the next rule */
		{ "drop on pod.name {\n\ta\n\tb\ndrop on process.exe /bin/sh\n",
		    "process.exe is a field name, end the list with } before it "
		    "if it belongs to this rule, else before the next rule, or "
		    "quote it to use it as a value "
		    "at line 4" },
		{ "drop on pod.name {\n\ta\n\tb\ndrop on any\n",
		    "any is not a value in a list, quote it to match the word "
		    "any, or if the list lacks its }, end it before the next "
		    "rule at line 4" },
		{ "tag alert {\n\ton pod.name { a b\n\ton any\n}\n}\n",
		    "any is not a value in a list, quote it to match the word "
		    "any, or if the list lacks its }, end it before the next "
		    "rule at line 3" },
		{ "drop on process.pid {\n\t1\ndrop on any\n",
		    "any is not a value in a list, if the list lacks its }, "
		    "end it before the next rule at line 3" },
		{ "drop on process.pid {\n\t1\ndrop on process.uid 0\n",
		    "process.uid is a field name, end the list with } before it "
		    "if it belongs to this rule, else before the next rule at "
		    "line 3" },
		/* a keyword split by a continuation is a plain value */
		{ "drop on process.p\\\nid 1\n",
		    "syntax error, unexpected STRING" },
		/* a bad value is reported at its own line, not at the next */
		{ "drop on process.pid nope\ndrop on any\n",
		    "bad number: nope: invalid at line 1 column 25" },
		/* a missing value after except on */
		{ "tag log {\n\texcept on pod.name event.scope host\n"
		    "\ton any\n}\n", "missing value before event.scope" },
		{ "drop on pod.name {\n\tfile.path\n}\n",
		    "file.path is a field name" },
		{ NULL, NULL }
	};
	/* v: plain value, f: field name, a: any */
	struct {
		const char	*word;
		int		 kind;
	} keyword_cases[] = {
		{ "pass", 'v' },
		{ "drop", 'v' },
		{ "on", 'v' },
		{ "tag", 'v' },
		{ "except", 'v' },
		{ "any", 'a' },
		{ "poison", 'f' },
		{ "process.pid", 'f' },
		{ "process.ppid", 'f' },
		{ "process.uid", 'f' },
		{ "process.gid", 'f' },
		{ "process.sid", 'f' },
		{ "process.exe", 'f' },
		{ "file.path", 'f' },
		{ "file.exec_change", 'f' },
		{ "event.scope", 'f' },
		{ "pod.name", 'f' },
		{ "container.image", 'f' },
		{ NULL, 0 }
	};

	for (s = good_cases, i = 1; *s != NULL; s++, i++) {
		parser_error[0] = 0;
		quark_ruleset_init(&ruleset);
		if (ruleset_from_string1(&ruleset, *s,
		    parser_error, sizeof(parser_error)) != 0)
			errx(1, "rule %d failed: %s\n%s", i, *s, parser_error);
		quark_ruleset_clear(&ruleset);
	}

	for (s = bad_cases, i = 1; *s != NULL; s++, i++) {
		quark_ruleset_init(&ruleset);
		if (ruleset_from_string1(&ruleset, *s, NULL, 0) == 0)
			errx(1, "rule %d should have failed: %s", i, *s);
		quark_ruleset_clear(&ruleset);
	}

	/* Common mistakes after a field get their own error message */
	for (j = 0; error_cases[j].rules != NULL; j++) {
		parser_error[0] = 0;
		quark_ruleset_init(&ruleset);
		if (ruleset_from_string1(&ruleset, error_cases[j].rules,
		    parser_error, sizeof(parser_error)) == 0)
			errx(1, "error case %zu should have failed: %s",
			    j + 1, error_cases[j].rules);
		if (strstr(parser_error, error_cases[j].error) == NULL)
			errx(1, "error case %zu: %s: want %s, got %s", j + 1,
			    error_cases[j].rules, error_cases[j].error,
			    parser_error);
		quark_ruleset_clear(&ruleset);
	}

	/*
	 * Every keyword of parse.y as a value: alone, in a list and
	 * quoted. A plain value word loads, a field name and any fail,
	 * quoted or escaped every keyword is a value. Keep in sync with
	 * keywords[].
	 */
	for (j = 0; keyword_cases[j].word != NULL; j++) {
		const char	*w = keyword_cases[j].word;
		char		 rules[4][128];
		const char	*want[4];
		int		 k;

		snprintf(rules[0], sizeof(rules[0]), "drop on pod.name %s\n", w);
		snprintf(rules[1], sizeof(rules[1]),
		    "drop on pod.name { %s }\n", w);
		snprintf(rules[2], sizeof(rules[2]),
		    "drop on pod.name \"%s\"\n", w);
		snprintf(rules[3], sizeof(rules[3]),
		    "drop on pod.name \\%s\n", w);
		switch (keyword_cases[j].kind) {
		case 'v':
			want[0] = want[1] = NULL;
			break;
		case 'f':
			want[0] = "missing value before";
			want[1] = "is a field name";
			break;
		case 'a':
			want[0] = "any matches every event only after on";
			want[1] = "any is not a value";
			break;
		default:
			errx(1, "bad keyword case %s", w);
		}
		want[2] = want[3] = NULL;
		for (k = 0; k < 4; k++) {
			struct quark_rule_cond *cond;

			parser_error[0] = 0;
			quark_ruleset_init(&ruleset);
			if (ruleset_from_string1(&ruleset, rules[k],
			    parser_error, sizeof(parser_error)) == -1) {
				if (want[k] == NULL)
					errx(1, "keyword %s: %s: %s", w,
					    rules[k], parser_error);
				if (strstr(parser_error, want[k]) == NULL)
					errx(1, "keyword %s: %s: want %s, "
					    "got %s", w, rules[k], want[k],
					    parser_error);
				quark_ruleset_clear(&ruleset);
				continue;
			}
			if (want[k] != NULL)
				errx(1, "keyword %s should have failed: %s",
				    w, rules[k]);
			cond = &ruleset.rules[0].conds[0];
			if (cond->code != QUARK_RF_POD_NAME ||
			    strcmp(cond->values[0].wild.pre, w) != 0)
				errx(1, "keyword %s: %s: bad value", w,
				    rules[k]);
			quark_ruleset_clear(&ruleset);
		}
	}

	return (0);
}

/*
 * The values of a field are ORed, the fields of a rule are ANDed.
 */
static int
t_rule_values(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_file	 file;
	struct quark_rule	*rule;
	struct quark_rule_field	 rfs[3];
	struct quark_ruleset	 ruleset;
	char			 exe[] = "/usr/bin/curl";
	u32			 pid;

	bzero(&qev, sizeof(qev));
	bzero(&qp, sizeof(qp));
	bzero(&file, sizeof(file));
	qev.process = &qp;
	qp.flags = QUARK_F_PROC;

	ruleset_from_string(&ruleset,
	    "pass on process.pid { 10 20 30 } process.uid { 0 1000 }\n"
	    "drop on process.exe { /bin/* /usr/bin/curl *-helper }\n"
	    "poison 9 on file.path { /tmp/* \"/srv/a b\" }\n");
	assert(ruleset.n_rules == 3);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 2);
	assert(rule->conds[0].code == QUARK_RF_PID);
	assert(rule->conds[0].n_values == 3);
	assert(rule->conds[1].code == QUARK_RF_UID);
	assert(rule->conds[1].n_values == 2);
	assert(ruleset.rules[1].conds[0].n_values == 3);
	assert(ruleset.rules[2].conds[0].n_values == 2);

	/* First, middle and last value, with both uids */
	for (pid = 10; pid <= 30; pid += 10) {
		qp.pid = pid;
		qp.proc_uid = pid == 20 ? 1000 : 0;
		rule = quark_ruleset_match(&ruleset, &qev);
		assert(rule != NULL && rule->number == 0);
	}
	/* One field matches, the other does not: no AND */
	qp.pid = 10;
	qp.proc_uid = 5;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	qp.pid = 11;
	qp.proc_uid = 0;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Wildcard values: prefix, exact and suffix */
	qp.exe = exe;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	strlcpy(exe, "/bin/sh", sizeof(exe));
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	strlcpy(exe, "/opt/x-helper", sizeof(exe));
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	strlcpy(exe, "/usr/bin/cur", sizeof(exe));
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	qp.exe = NULL;

	/* A quoted value with a space, and no file is no match */
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qp.poison_tag == 0);
	qev.file = &file;
	file.path = "/srv/a b";
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qp.poison_tag == 9);
	qp.poison_tag = 0;
	file.path = "/tmp/x";
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qp.poison_tag == 9);
	qp.poison_tag = 0;
	file.path = "/srv/a";
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qp.poison_tag == 0);

	quark_ruleset_clear(&ruleset);

	/* A word of the language is a plain value in a value position */
	ruleset_from_string(&ruleset,
	    "drop on pod.name { tag except } process.exe \"any\"\n");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 2);
	assert(rule->conds[0].code == QUARK_RF_POD_NAME);
	assert(rule->conds[0].n_values == 2);
	assert(!strcmp(rule->conds[0].values[0].wild.pre, "tag"));
	assert(!strcmp(rule->conds[0].values[1].wild.pre, "except"));
	assert(rule->conds[1].code == QUARK_RF_EXE);
	assert(!strcmp(rule->conds[1].values[0].wild.pre, "any"));
	quark_ruleset_clear(&ruleset);

	/* An escaped character makes a keyword a plain value */
	ruleset_from_string(&ruleset,
	    "drop on pod.name { \\any process\\.exe } process.exe \\poison\n");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 2);
	assert(rule->conds[0].code == QUARK_RF_POD_NAME);
	assert(rule->conds[0].n_values == 2);
	assert(!strcmp(rule->conds[0].values[0].wild.pre, "any"));
	assert(!strcmp(rule->conds[0].values[1].wild.pre, "process.exe"));
	assert(rule->conds[1].code == QUARK_RF_EXE);
	assert(!strcmp(rule->conds[1].values[0].wild.pre, "poison"));
	quark_ruleset_clear(&ruleset);

	/*
	 * A lone \ continues the rule and the next word is still a field
	 * name, a word split by a continuation is a plain value
	 */
	ruleset_from_string(&ruleset,
	    "drop on process.pid 1 \\\n\tpod.name pod\\\n.name\n");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 2);
	assert(rule->conds[0].code == QUARK_RF_PID);
	assert(rule->conds[0].values[0].pid == 1);
	assert(rule->conds[1].code == QUARK_RF_POD_NAME);
	assert(!strcmp(rule->conds[1].values[0].wild.pre, "pod.name"));
	quark_ruleset_clear(&ruleset);

	/* A word that ends at a continuation is still a field name */
	ruleset_from_string(&ruleset,
	    "drop on process.pid\\\n\t1 pod.name\\\n a\n");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 2);
	assert(rule->conds[0].code == QUARK_RF_PID);
	assert(rule->conds[0].values[0].pid == 1);
	assert(rule->conds[1].code == QUARK_RF_POD_NAME);
	assert(!strcmp(rule->conds[1].values[0].wild.pre, "a"));
	quark_ruleset_clear(&ruleset);

	/* A quoted value continued by closing and opening the quotes */
	ruleset_from_string(&ruleset,
	    "drop on pod.name \"my \"\\\n\"pod\"\n");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 1);
	assert(!strcmp(rule->conds[0].values[0].wild.pre, "my pod"));
	quark_ruleset_clear(&ruleset);

	/* A continuation after every word */
	ruleset_from_string(&ruleset,
	    "drop on process.pid \\\n1 \\\nprocess.uid \\\n1000\n");
	assert(ruleset.n_rules == 1);
	rule = &ruleset.rules[0];
	assert(rule->n_conds == 2);
	assert(rule->conds[0].code == QUARK_RF_PID);
	assert(rule->conds[0].values[0].pid == 1);
	assert(rule->conds[1].code == QUARK_RF_UID);
	assert(rule->conds[1].values[0].pid == 1000);	/* uid is in pid */
	quark_ruleset_clear(&ruleset);

	/* The list API */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_PASS, 0);
	assert(rule != NULL);
	bzero(rfs, sizeof(rfs));
	rfs[0].code = rfs[1].code = rfs[2].code = QUARK_RF_EXE;
	rfs[0].wild.pre = "/a/*";
	rfs[1].wild.pre = "/b";
	rfs[2].wild.pre = "/c/**";
	/* No values */
	errno = 0;
	assert(quark_rule_match_field_list(rule, rfs, 0) == -1);
	assert(errno == EINVAL);
	assert(quark_rule_match_field_list(rule, NULL, 1) == -1);
	/* A bad value after good ones leaves the rule unchanged */
	errno = 0;
	assert(quark_rule_match_field_list(rule, rfs, 3) == -1);
	assert(errno == EINVAL);
	assert(rule->n_conds == 0);
	/* Mixed codes */
	rfs[2].code = QUARK_RF_FILEPATH;
	rfs[2].wild.pre = "/c";
	errno = 0;
	assert(quark_rule_match_field_list(rule, rfs, 3) == -1);
	assert(errno == EINVAL);
	assert(rule->n_conds == 0);
	/* The values are copied, the caller keeps its strings */
	assert(quark_rule_match_field_list(rule, rfs, 2) == 0);
	assert(rule->n_conds == 1);
	assert(rule->conds[0].n_values == 2);
	assert(rule->conds[0].values[0].wild.pre != rfs[0].wild.pre);
	/* A single field is a list of one */
	assert(quark_rule_match_field(rule, rfs[2]) == 0);
	assert(rule->n_conds == 2);
	assert(rule->conds[1].n_values == 1);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/* An event of a process with pid, its file is NULL unless path is set */
static void
tag_test_event(struct quark_event *qev, struct quark_process *qp,
    struct quark_file *file, u32 pid, const char *path, u32 mode, u32 op)
{
	bzero(qev, sizeof(*qev));
	bzero(qp, sizeof(*qp));
	bzero(file, sizeof(*file));
	qp->pid = pid;
	qev->process = qp;
	if (path != NULL) {
		file->path = path;
		file->mode = mode;
		file->op_mask = op;
		qev->file = file;
	}
}

/*
 * Tag blocks: an except line applies to its own block only, so an event
 * excluded from one tag can still get another.
 */
static int
t_rule_tag(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_file	 file;
	struct quark_rule	*rule;
	struct quark_ruleset	 ruleset;
	u64			 alert, log;
	FILE			*dump_f;
	char			*dump_buf;
	size_t			 dump_len;

	ruleset_from_string(&ruleset,
	    "tag alert {\n"
	    "\texcept on file.path /tmp/*\n"
	    "\ton file.exec_change\n"
	    "\ton file.path /usr/bin/*\n"
	    "}\n"
	    "tag log {\n"
	    "\ton file.path *\n"
	    "}\n"
	    "drop on any\n");
	assert(ruleset.n_rules == 5);
	alert = QUARK_TAG_ALERT;
	log = QUARK_TAG_LOG;
	assert(ruleset.rules[0].action == QUARK_RA_EXCEPT);
	assert(ruleset.rules[1].action == QUARK_RA_TAG);
	assert(ruleset.rules[2].action == QUARK_RA_TAG);
	assert(ruleset.rules[3].action == QUARK_RA_TAG);
	assert(ruleset.rules[4].action == QUARK_RA_DROP);
	assert(ruleset.rules[0].skip_to == 3 && ruleset.rules[2].skip_to == 3);
	assert(ruleset.rules[3].skip_to == 4);
	assert(ruleset.rules[0].tags == alert && ruleset.rules[1].tags == alert);
	assert(ruleset.rules[3].tags == log);

	/* A new executable in /tmp: the exclude stops the alert only */
	tag_test_event(&qev, &qp, &file, 1, "/tmp/x", 0755,
	    QUARK_FILE_OP_CREATE);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->action == QUARK_RA_DROP);
	assert(qev.tags == log);
	/* The except line left the block, its on lines were not evaluated */
	assert(ruleset.rules[0].hits == 1);
	assert(ruleset.rules[1].evals == 0 && ruleset.rules[2].evals == 0);

	/* Elsewhere: both tags, the first on line decides the block */
	tag_test_event(&qev, &qp, &file, 1, "/usr/bin/x", 0755,
	    QUARK_FILE_OP_CREATE);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->action == QUARK_RA_DROP);
	assert(qev.tags == (alert | log));
	assert(ruleset.rules[1].hits == 1);
	assert(ruleset.rules[2].evals == 0);

	/* The dump prints the names, in bit order */
	dump_buf = NULL;
	dump_len = 0;
	dump_f = open_memstream(&dump_buf, &dump_len);
	assert(dump_f != NULL);
	assert(quark_event_dump(&qev, dump_f) == 0);
	fclose(dump_f);
	if (strstr(dump_buf, "  TAGS\ttags=[ log, alert ]\n") == NULL)
		errx(1, "no TAGS line in:\n%s", dump_buf);
	free(dump_buf);

	/* Not executable: the second on line of the block */
	tag_test_event(&qev, &qp, &file, 1, "/usr/bin/y", 0644,
	    QUARK_FILE_OP_CREATE);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(qev.tags == (alert | log));
	assert(ruleset.rules[2].hits == 1);

	/* Not executable, not /usr/bin: log only */
	tag_test_event(&qev, &qp, &file, 1, "/etc/z", 0644,
	    QUARK_FILE_OP_CREATE);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(qev.tags == log);

	/* No file: no tag, the last rule drops it */
	tag_test_event(&qev, &qp, &file, 1, NULL, 0, 0);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 4);
	assert(qev.tags == 0);
	/* No tags, no TAGS line */
	dump_buf = NULL;
	dump_f = open_memstream(&dump_buf, &dump_len);
	assert(dump_f != NULL);
	assert(quark_event_dump(&qev, dump_f) == 0);
	fclose(dump_f);
	assert(strstr(dump_buf, "TAGS") == NULL);
	free(dump_buf);

	/* A match starts with no tags */
	qev.tags = alert;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(qev.tags == 0);
	quark_ruleset_clear(&ruleset);
	assert(ruleset.n_rules == 0);

	/*
	 * Two blocks with the same tag are an OR, and the second is skipped
	 * when the first set the tag. Except is local to its block.
	 */
	ruleset_from_string(&ruleset,
	    "poison 5 on process.pid 1\n"
	    "tag log {\n"
	    "\texcept on process.pid 2\n"
	    "\ton process.pid { 1 2 }\n"
	    "}\n"
	    "tag log {\n"
	    "\ton process.pid { 1 3 }\n"
	    "}\n"
	    "tag alert {\n"
	    "\ton any\n"
	    "}\n");
	tag_test_event(&qev, &qp, &file, 1, NULL, 0, 0);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 3);
	assert(qp.poison_tag == 5);
	assert(ruleset.rules[3].evals == 0);
	tag_test_event(&qev, &qp, &file, 2, NULL, 0, 0);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 2);
	assert(qp.poison_tag == 0);
	tag_test_event(&qev, &qp, &file, 3, NULL, 0, 0);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 3);
	assert(ruleset.rules[3].hits == 1);
	quark_ruleset_clear(&ruleset);

	/*
	 * An event without a process: a process field matches no line, so
	 * the except line does not leave the block and on any tags it.
	 */
	ruleset_from_string(&ruleset,
	    "tag alert {\n"
	    "\ton process.ppid 1\n"
	    "}\n"
	    "tag log {\n"
	    "\texcept on process.ppid 1\n"
	    "\ton any\n"
	    "}\n"
	    "drop on any\n");
	tag_test_event(&qev, &qp, &file, 1, NULL, 0, 0);
	qev.process = NULL;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->action == QUARK_RA_DROP);
	assert(qev.tags == QUARK_TAG_LOG);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/* Insert a process event for pid and get it back, NULL if it was dropped */
static const struct quark_event *
tag_queue_event(struct quark_queue *qq, u32 pid)
{
	struct raw_event	*raw;

	raw = raw_event_alloc(RAW_GETPID);
	assert(raw != NULL);
	raw->pid = pid;
	assert(raw_event_insert(qq, raw) == 0);

	return (quark_queue_get_event(qq));
}

/*
 * The delivery rule through quark_queue_get_event(): an event with a tag
 * is delivered, drop removes only an event without tags.
 */
static int
t_rule_tag_delivery(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_ruleset		 ruleset;
	const struct quark_event	*qev;

	quark_queue_init_bare(&qq);
	ruleset_from_string(&ruleset,
	    "drop on process.pid 1\n"
	    "tag log {\n"
	    "\texcept on process.pid 3\n"
	    "\ton process.pid { 1 2 3 4 }\n"
	    "}\n"
	    "tag alert {\n"
	    "\ton process.pid 4\n"
	    "}\n"
	    "drop on any\n");
	qq.ruleset = &ruleset;

	/* A drop before the block ends the evaluation, no tag, dropped */
	assert(tag_queue_event(&qq, 1) == NULL);
	/* Tagged, the last drop keeps it */
	qev = tag_queue_event(&qq, 2);
	assert(qev != NULL && qev->process->pid == 2);
	assert(qev->tags == QUARK_TAG_LOG);
	/* Excepted, no tag, dropped */
	assert(tag_queue_event(&qq, 3) == NULL);
	/* Two tags */
	qev = tag_queue_event(&qq, 4);
	assert(qev != NULL && qev->tags == 3);
	/* No rule but the last matches */
	assert(tag_queue_event(&qq, 5) == NULL);
	quark_ruleset_clear(&ruleset);

	/* A pass before the block ends the evaluation, delivered, no tag */
	ruleset_from_string(&ruleset,
	    "pass on process.pid 6\n"
	    "tag log {\n"
	    "\ton any\n"
	    "}\n"
	    "drop on any\n");
	qq.ruleset = &ruleset;
	qev = tag_queue_event(&qq, 6);
	assert(qev != NULL && qev->tags == 0);
	qev = tag_queue_event(&qq, 7);
	assert(qev != NULL && qev->tags == 1);
	quark_ruleset_clear(&ruleset);

	/* Without a terminal rule an event is delivered, as before */
	ruleset_from_string(&ruleset,
	    "tag log {\n"
	    "\ton process.pid 8\n"
	    "}\n");
	qq.ruleset = &ruleset;
	qev = tag_queue_event(&qq, 9);
	assert(qev != NULL && qev->tags == 0);
	quark_ruleset_clear(&ruleset);

	qq.ruleset = NULL;
	quark_queue_close(&qq);

	return (0);
}

/* Building tag blocks with the library calls */
static int
t_rule_tag_api(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_ruleset	 ruleset;
	struct quark_queue_attr	 attr;
	struct quark_queue	 qq;
	struct quark_rule	*rule;
	struct quark_rule_field	 rf;
	struct quark_event	 qev;
	const char		*bad_names[] = {
		"", "a", "Log", "log ", " log", "logs", "blocked", "alert\n"
	};
	size_t			 i;

	quark_ruleset_init(&ruleset);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_PID;
	rf.pid = 1;

	/* Block lines only inside a block */
	errno = 0;
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_TAG, 0) == NULL);
	assert(errno == EINVAL);
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_EXCEPT, 0) == NULL);
	assert(quark_ruleset_tag_end(&ruleset) == -1);

	/* The names are log and alert */
	assert(quark_ruleset_tag_begin(&ruleset, NULL) == -1);
	for (i = 0; i < nitems(bad_names); i++) {
		errno = 0;
		if (quark_ruleset_tag_begin(&ruleset, bad_names[i]) != -1 ||
		    errno != EINVAL)
			errx(1, "tag name \"%s\" should fail", bad_names[i]);
	}
	assert(!ruleset.block_open);
	assert(quark_ruleset_tag_begin(&ruleset, "log") == 0);
	assert(quark_ruleset_tag_end(&ruleset) == -1);	/* no on line */
	assert(ruleset.block_open);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_TAG, 0);
	assert(rule != NULL && rule->tags == QUARK_TAG_LOG);
	assert(quark_ruleset_tag_end(&ruleset) == 0);

	/* One block at a time, and pass, drop, poison stay outside */
	assert(quark_ruleset_tag_begin(&ruleset, "alert") == 0);
	errno = 0;
	assert(quark_ruleset_tag_begin(&ruleset, "log") == -1);
	assert(errno == EINVAL);
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_PASS, 0) == NULL);
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0) == NULL);
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_POISON, 1) == NULL);

	/* An open block is refused by the queue */
	quark_queue_default_attr(&attr);
	attr.ruleset = &ruleset;
	errno = 0;
	assert(quark_queue_open(&qq, &attr) == -1);
	assert(errno == EINVAL);

	/* Except lines first, an except line needs a field */
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_EXCEPT, 0);
	assert(rule != NULL && rule->tags == QUARK_TAG_ALERT);
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_TAG, 0) != NULL);

	/*
	 * A direct match on the open block returns: until the block is
	 * closed, skip_to is past each rule. The except line has no field
	 * yet and matches, a skip_to of 0 would loop forever.
	 */
	assert(ruleset.rules[1].skip_to == 2 && ruleset.rules[2].skip_to == 3);
	bzero(&qev, sizeof(qev));
	alarm(5);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	alarm(0);
	errno = 0;
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_EXCEPT, 0) == NULL);
	assert(errno == EINVAL);
	assert(quark_ruleset_tag_end(&ruleset) == -1);	/* except on any */
	assert(quark_rule_match_field(&ruleset.rules[1], rf) == 0);
	assert(quark_ruleset_tag_end(&ruleset) == 0);
	assert(ruleset.rules[1].skip_to == 3 && ruleset.rules[2].skip_to == 3);
	assert(!ruleset.block_open);
	assert(quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0) != NULL);
	assert(ruleset.rules[3].tags == 0);

	quark_ruleset_clear(&ruleset);

	/* The bits are fixed, they don't follow the first use */
	assert(quark_ruleset_tag_begin(&ruleset, "alert") == 0);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_TAG, 0);
	assert(rule != NULL && rule->tags == QUARK_TAG_ALERT);
	assert(quark_ruleset_tag_end(&ruleset) == 0);
	quark_ruleset_clear(&ruleset);

	/* quark_tag_name() takes one QUARK_TAG_* bit */
	assert(!strcmp(quark_tag_name(QUARK_TAG_LOG), "log"));
	assert(!strcmp(quark_tag_name(QUARK_TAG_ALERT), "alert"));
	assert(quark_tag_name(0) == NULL);
	assert(quark_tag_name(QUARK_TAG_LOG | QUARK_TAG_ALERT) == NULL);
	assert(quark_tag_name(1ULL << 2) == NULL);
	assert(quark_tag_name(1ULL << 63) == NULL);

	return (0);
}

static int
t_rule_scope(const struct test *t, struct quark_queue_attr *qa)
{
	const char *host_cgroups[] = {
		"/init.scope",
		"/system.slice",
		"/system.slice/sshd.service",
		"/system.slice//cron.service/",
		"/user.slice/user-1000.slice/session-2.scope",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
		/* host units that share a runtime prefix */
		"/system.slice/crio-wipe.service",
		"/system.slice/docker-cleanup.service",
		"/system.slice/crio-conmon-0123abcd.scope",
		"/user.slice/user-1000.slice/user@1000.service/user.slice/"
		    "libpod-conmon-0123abcd.scope",
	};
	const char *unknown_cgroups[] = {
		"",
		"/",
		"//",
		"system.slice/sshd.service",
		"/../system.slice/sshd.service",
		"/system.slice/../kubepods.slice",
		"/system.slice/docker-abc123.scope/init.scope",
		"/user.slice/user-1000.slice/user@1000.service/user.slice/"
		    "libpod-abc123.scope/container",
		"/kubepods/burstable/pod1234/abc123",
		"/kubepods.slice/kubepods-burstable.slice/"
		    "kubepods-burstable-pod1234.slice",
		"/docker/abc123",
		"/machine.slice/machine-qemu-1.scope",
		"/lxc.payload.c1",
		"/init.scopes",
		"/system.slicex/sshd.service",
		"/kubepods.slice/kubepods-pod1234.slice/crio-conmon-0123abcd.scope",
	};
	size_t			 i;
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_rule	*rule;
	struct quark_rule_field	 rf;
	struct quark_ruleset	 ruleset;
	const char		*cached;
	char			*cgroup;

	bzero(&qev, sizeof(qev));
	bzero(&qp, sizeof(qp));

	/* Keep only container events. */
	ruleset_from_string(&ruleset,
	    "pass on event.scope container\n"
	    "drop on any\n");

	/* A process with an unknown cgroup is not a container. */
	qev.process = &qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 1);
	assert(rule->action == QUARK_RA_DROP);
	assert(!qp.container_id_parsed);

	/* Scope must use the process cgroup without container metadata. */
	cgroup = strdup("/system.slice/docker-abc123.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	assert(qp.container == NULL);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 0);
	assert(rule->action == QUARK_RA_PASS);
	assert(qp.container_id_parsed);
	assert(!strcmp(qp.container_id, "docker://abc123"));
	cached = qp.container_id;

	/* A second match must use the cached container ID. */
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 0);
	assert(qp.container_id == cached);

	qev.process = NULL;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 1);

	/*
	 * A move to a cgroup that does not name a container drops the
	 * cached container ID, see t_process_container_cache.
	 */
	cgroup = strdup("/user.slice/user-1000.slice");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	qev.process = &qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 1);
	assert(rule->action == QUARK_RA_DROP);
	assert(qp.container_id_parsed);
	assert(qp.container_id == NULL);

	/*
	 * Only the last cgroup component is parsed, a nested cgroup of a
	 * container is not a container.
	 */
	free(qp.cgroup);
	bzero(&qp, sizeof(qp));
	cgroup = strdup("/system.slice/docker-abc123.scope/init.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 1);
	assert(qp.container_id_parsed);
	assert(qp.container_id == NULL);

	/* The cgroupfs driver layout is not a container. */
	free(qp.cgroup);
	bzero(&qp, sizeof(qp));
	cgroup = strdup("/kubepods/burstable/pod1234/abc123");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(cgroup == NULL);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL);
	assert(rule->number == 1);
	assert(qp.container_id_parsed);
	assert(qp.container_id == NULL);

	quark_ruleset_clear(&ruleset);
	free(qp.cgroup);
	free(qp.container_id);

	/* Every event has exactly one of the three values. */
	ruleset_from_string(&ruleset,
	    "pass on event.scope host\n"
	    "pass on event.scope unknown\n"
	    "pass on event.scope container\n");
	bzero(&qp, sizeof(qp));

	/* No process, or a process without a cgroup, is unknown. */
	qev.process = NULL;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	qev.process = &qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	assert(!qp.container_id_parsed);

	/* A cgroup in the systemd host layout is host. */
	cgroup = strdup("/user.slice/user-1000.slice");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0);
	assert(qp.host_scope == QUARK_RULE_SCOPE_HOST);

	/* A sidecar seen from another cgroup namespace. */
	cgroup = strdup("/../cri-containerd-abc123.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(qp.host_scope == QUARK_RULE_SCOPE_INVALID);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 2);
	assert(qp.container_id != NULL);
	assert(!strcmp(qp.container_id, "containerd://abc123"));
	assert(qp.host_scope == QUARK_RULE_SCOPE_INVALID);

	/*
	 * Not recognized as a container (see above), and not host either:
	 * a cgroup nested in a container, the cgroupfs driver, the root, a
	 * path relative to a cgroup namespace, and an empty cgroup.
	 */
	for (i = 0; i < nitems(unknown_cgroups); i++) {
		cgroup = strdup(unknown_cgroups[i]);
		assert(cgroup != NULL);
		process_set_cgroup(&qp, &cgroup);
		rule = quark_ruleset_match(&ruleset, &qev);
		assert(rule != NULL);
		if (rule->number != 1)
			errx(1, "%s: scope rule %u", unknown_cgroups[i],
			    rule->number);
		if (*unknown_cgroups[i] != '\0')
			assert(qp.host_scope == QUARK_RULE_SCOPE_UNKNOWN);
	}
	cgroup = strdup("/system.slice/sshd.service");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	assert(qp.host_scope == QUARK_RULE_SCOPE_INVALID);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0);
	assert(qp.host_scope == QUARK_RULE_SCOPE_HOST);
	quark_ruleset_clear(&ruleset);

	/* Host needs positive evidence, see cgroup_is_host() */
	for (i = 0; i < nitems(host_cgroups); i++) {
		if (!cgroup_is_host(host_cgroups[i]))
			errx(1, "%s should be host", host_cgroups[i]);
	}
	for (i = 0; i < nitems(unknown_cgroups); i++) {
		if (cgroup_is_host(unknown_cgroups[i]))
			errx(1, "%s should not be host", unknown_cgroups[i]);
	}
	assert(!cgroup_is_host(NULL));
	assert(!cgroup_is_host("/system.slice/docker-abc123.scope"));

	/* "Containers only" is one rule with a list. */
	ruleset_from_string(&ruleset,
	    "drop on event.scope { host unknown }\n"
	    "pass on any\n");
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->action == QUARK_RA_DROP);
	cgroup = strdup("/system.slice/crio-def456.scope");
	assert(cgroup != NULL);
	process_set_cgroup(&qp, &cgroup);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->action == QUARK_RA_PASS);
	qev.process = NULL;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->action == QUARK_RA_DROP);
	quark_ruleset_clear(&ruleset);

	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_PASS, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_EVENT_SCOPE;
	rf.id = 42;
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1);
	assert(errno == EINVAL);
	rf.id = QUARK_RULE_SCOPE_INVALID;
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1);
	assert(errno == EINVAL);
	rf.id = QUARK_RULE_SCOPE_UNKNOWN;
	assert(quark_rule_match_field(rule, rf) == 0);
	quark_ruleset_clear(&ruleset);
	free(qp.cgroup);
	free(qp.container_id);

	return (0);
}

/*
 * kprobe doesn't know the cgroup of new processes, so it must reject
 * every container field.
 */
static int
t_rule_container_kprobe(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	  qq;
	struct quark_ruleset	  ruleset;
	char			**r, *rules[] = {
		"pass on event.scope container\ndrop on any\n",
		"drop on pod.name nginx-*\n",
		"drop on container.image docker.io/library/nginx:1.25\n",
		NULL
	};

	for (r = rules; *r != NULL; r++) {
		ruleset_from_string(&ruleset, *r);
		qa->ruleset = &ruleset;
		errno = 0;
		assert(quark_queue_open(&qq, qa) == -1);
		assert(errno == ENOTSUP);
		quark_ruleset_clear(&ruleset);
	}

	return (0);
}

/*
 * Set up a process linked to a new container in a pod through the public
 * API, as an embedder would. The pod name and image come from the caller,
 * each cid must be unique within a test.
 */
static struct quark_process *
rule_kube_process(struct quark_queue *qq, u32 pid, const char *cid,
    const char *pod_uid, const char *pod_name, const char *image)
{
	struct quark_pod	*pod;
	struct quark_container	*container;
	struct quark_process	*qp;
	char			*cgroup, *container_id;

	/* The cgroup docker-<cid>.scope parses into docker://<cid> */
	assert(asprintf(&container_id, "docker://%s", cid) != -1);
	if (pod_uid != NULL) {
		pod = quark_pod_get(qq, pod_uid);
		assert(pod != NULL);
		assert(pod->name == NULL);
		if (pod_name != NULL) {
			pod->name = strdup(pod_name);
			assert(pod->name != NULL);
		}
	}
	container = quark_container_create(qq, container_id, pod_uid, NULL,
	    image);
	assert(container != NULL);
	free(container_id);

	/* The container exists, so the event assembly links the process */
	assert(asprintf(&cgroup, "/system.slice/docker-%s.scope", cid) != -1);
	qp = test_process_event(qq, pid, cgroup);
	free(cgroup);
	assert(qp->container == container);

	return (qp);
}

static int
t_rule_pod_name(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_event	 qev;
	struct quark_process	 bare;
	struct quark_process	*qp;
	struct quark_rule	*rule;
	struct quark_ruleset	 ruleset;

	quark_queue_init_bare(&qq);
	bzero(&qev, sizeof(qev));
	bzero(&bare, sizeof(bare));

	ruleset_from_string(&ruleset,
	    "pass on pod.name nginx-*\n"
	    "drop on pod.name *-sidecar\n"
	    "poison 7 on pod.name exact\n");

	/* No process, no match. */
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Process without a container, no match. */
	qev.process = &bare;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Prefix wildcard. */
	qp = rule_kube_process(&qq, 100, "aaa", "pod-a",
	    "nginx-7c5b8d-x9k2p", NULL);
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0 &&
	    rule->action == QUARK_RA_PASS);

	/* The wildcard may be empty, but the prefix must be complete. */
	qp = rule_kube_process(&qq, 101, "bbb", "pod-b", "nginx", NULL);
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	qp = rule_kube_process(&qq, 107, "a08", "pod-h", "nginx-", NULL);
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0);

	/* PoC: pod.name ignores the namespace. */
	qp = rule_kube_process(&qq, 108, "a09", "pod-i", "nginx-web", NULL);
	qp->container->pod->ns = strdup("default");
	assert(qp->container->pod->ns != NULL);
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0);
	qp = rule_kube_process(&qq, 109, "a0a", "pod-j", "nginx-web", NULL);
	qp->container->pod->ns = strdup("other");
	assert(qp->container->pod->ns != NULL);
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0);

	/* Suffix wildcard. */
	qp = rule_kube_process(&qq, 102, "ccc", "pod-c",
	    "istio-sidecar", NULL);
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1 &&
	    rule->action == QUARK_RA_DROP);

	/* Exact, via poison. */
	qp = rule_kube_process(&qq, 103, "ddd", "pod-d", "exact", NULL);
	qev.process = qp;
	assert(qp->poison_tag == 0);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qp->poison_tag == 7);
	qp = rule_kube_process(&qq, 104, "eee", "pod-e", "exactly", NULL);
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qp->poison_tag == 0);

	/* Pod without a name, no match. */
	qp = rule_kube_process(&qq, 105, "fff", "pod-f", NULL, NULL);
	qev.process = qp;
	assert(qp->container->pod->name == NULL);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Container without a pod, no match. */
	qp = rule_kube_process(&qq, 106, "a07", NULL, NULL, NULL);
	qev.process = qp;
	assert(qp->container->pod == NULL);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	quark_ruleset_clear(&ruleset);
	quark_queue_close(&qq);

	return (0);
}

static int
t_rule_container_image(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_event	 qev;
	struct quark_process	 bare;
	struct quark_process	*qp;
	struct quark_rule	*rule;
	struct quark_rule_field	 rf;
	struct quark_ruleset	 ruleset;

	quark_queue_init_bare(&qq);
	bzero(&qev, sizeof(qev));
	bzero(&bare, sizeof(bare));

	ruleset_from_string(&ruleset,
	    "drop on container.image docker.io/library/nginx:1.25\n"
	    "drop on container.image */busybox:1.36\n"
	    "drop on container.image quay.io/*\n"
	    "pass on container.image registry.k8s.io/e2e-test-images/agnhost:2.39"
	    " pod.name e2e-*\n");

	/* No process, no match. */
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Process without a container, no match. */
	qev.process = &bare;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Exact match on the full image reference. */
	qp = rule_kube_process(&qq, 100, "aaa", "pod-a", "web",
	    "docker.io/library/nginx:1.25");
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0 &&
	    rule->action == QUARK_RA_DROP);

	/* A different tag or registry of the same image is not exact. */
	qp = rule_kube_process(&qq, 101, "bbb", "pod-b", "web",
	    "docker.io/library/nginx:1.26");
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	qp = rule_kube_process(&qq, 102, "ccc", "pod-c", "web",
	    "nginx:1.25");
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Prefix wildcard covers the registry. */
	qp = rule_kube_process(&qq, 103, "ddd", "pod-d", "web",
	    "docker.io/library/busybox:1.36");
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	/* PoC: the reference is a label, a wildcard matches any registry. */
	qp = rule_kube_process(&qq, 104, "eee", "pod-e", "web",
	    "localhost:5000/busybox:1.36");
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 1);
	/* A different tag is not a match. */
	qp = rule_kube_process(&qq, 105, "fff", "pod-f", "web",
	    "docker.io/library/busybox:1.37");
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Suffix wildcard matches a whole registry, digests included. */
	qp = rule_kube_process(&qq, 106, "a07", "pod-g", "web",
	    "quay.io/prometheus/node-exporter@sha256:0123456789abcdef");
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 2);
	/* The wildcard may be empty, but the prefix must be complete. */
	qp = rule_kube_process(&qq, 107, "a08", "pod-h", "web", "quay.io/");
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 2);
	qp = rule_kube_process(&qq, 112, "a0d", "pod-m", "web", "quay.io");
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Container without an image, no match. */
	qp = rule_kube_process(&qq, 108, "a09", "pod-i", "web", NULL);
	qev.process = qp;
	assert(qp->container->image == NULL);
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Container without a pod still matches on the image. */
	qp = rule_kube_process(&qq, 109, "a0a", NULL, NULL,
	    "docker.io/library/nginx:1.25");
	qev.process = qp;
	assert(qp->container->pod == NULL);
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 0);

	/* Combined with pod.name, both must match. */
	qp = rule_kube_process(&qq, 110, "a0b", "pod-k", "e2e-test",
	    "registry.k8s.io/e2e-test-images/agnhost:2.39");
	qev.process = qp;
	rule = quark_ruleset_match(&ruleset, &qev);
	assert(rule != NULL && rule->number == 3 &&
	    rule->action == QUARK_RA_PASS);
	qp = rule_kube_process(&qq, 111, "a0c", "pod-l", "prod-test",
	    "registry.k8s.io/e2e-test-images/agnhost:2.39");
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	quark_ruleset_clear(&ruleset);

	/* Empty and double wildcard are rejected by the field API. */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_PASS, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_CONTAINER_IMAGE;
	rf.wild.pre = (char *)"*/nginx:*";
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1);
	assert(errno == EINVAL);
	rf.wild.pre = (char *)"";
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1);
	assert(errno == EINVAL);
	quark_ruleset_clear(&ruleset);

	quark_queue_close(&qq);

	return (0);
}

static int
t_trusted_pid(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;

	if (in_valgrind) {
		warnx("%s: skipping due to valgrind false positive: "
		    "short memset before sys_bpf", __func__);
		return (0);
	}

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	assert(!quark_queue_trusted_pid_add(&qq, getpid()));
	assert(!quark_queue_trusted_pid_reset(&qq));

	quark_queue_close(&qq);

	return (0);
}

/*
 * Find one of our maps the way a stranger would: walk every map id and match
 * type, sizes, entries and name (bpf_map_info.name is truncated to 15
 * characters, so every elastic_ebpf_events_* map shares one). A zero
 * value_size or max_entries matches any. Returns an fd and fills info.
 * Only a map this process holds is ours: the maps of a closed queue linger in
 * the kernel for a while, and other tools on the host load maps of the same
 * name, both with lower ids than ours.
 */
static int
find_map(struct bpf_map_info *info, u32 type, u32 key_size, u32 value_size,
    u32 max_entries, const char *name)
{
	DIR		*dirp;
	struct dirent	*d;
	FILE		*f;
	char		 path[PATH_MAX], line[64];
	u32		 id, len, ours[512];
	size_t		 i, nours;
	int		 fd;

	/* Before we open any map ourselves */
	if ((dirp = opendir("/proc/self/fdinfo")) == NULL)
		err(1, "opendir");
	for (nours = 0; (d = readdir(dirp)) != NULL;) {
		snprintf(path, sizeof(path), "/proc/self/fdinfo/%s", d->d_name);
		if ((f = fopen(path, "r")) == NULL)
			continue;
		while (fgets(line, sizeof(line), f) != NULL)
			if (sscanf(line, "map_id: %u", &id) == 1 &&
			    nours < nitems(ours))
				ours[nours++] = id;
		fclose(f);
	}
	closedir(dirp);

	id = 0;
	while (bpf_map_get_next_id(id, &id) == 0) {
		for (i = 0; i < nours && ours[i] != id; i++)
			;
		if (i == nours)
			continue;
		if ((fd = bpf_map_get_fd_by_id(id)) < 0) {
			if (fd == -ENOENT)
				continue;
			errno = -fd;
			err(1, "bpf_map_get_fd_by_id");
		}
		bzero(info, sizeof(*info));
		len = sizeof(*info);
		if (bpf_map_get_info_by_fd(fd, info, &len) != 0)
			err(1, "bpf_map_get_info_by_fd");
		if (info->type == type &&
		    info->key_size == key_size &&
		    (value_size == 0 || info->value_size == value_size) &&
		    (max_entries == 0 || info->max_entries == max_entries) &&
		    !strncmp(info->name, name, 15))
			return (fd);
		close(fd);
	}
	errx(1, "map %s not found", name);
}

static int
find_trusted_map(void)
{
	struct bpf_map_info	info;
	int			fd;

	fd = find_map(&info, BPF_MAP_TYPE_HASH, sizeof(u32), sizeof(u32), 512,
	    "elastic_ebpf_events_trusted_pids");

	return (fd);
}

/*
 * Load a hand assembled program that calls helper(map, &key, &value, 0) with
 * a zeroed u32 key and value on the stack. Extra arguments are ignored by
 * map_lookup_elem, so the same body tests both a reader and a writer.
 * Returns 0 if the program loads, -1 with errno set otherwise.
 */
static int
load_map_prog(int map_fd, int helper)
{
	struct bpf_insn	insns[] = {
		/* r1 = map */
		{ .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = 1,
		  .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
		{ 0 },
		/* *(u32 *)(r10 - 4) = 0; r2 = r10 - 4 */
		{ .code = BPF_ST | BPF_W | BPF_MEM, .dst_reg = 10, .off = -4 },
		{ .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = 2, .src_reg = 10 },
		{ .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = 2, .imm = -4 },
		/* *(u32 *)(r10 - 8) = 0; r3 = r10 - 8 */
		{ .code = BPF_ST | BPF_W | BPF_MEM, .dst_reg = 10, .off = -8 },
		{ .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = 3, .src_reg = 10 },
		{ .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = 3, .imm = -8 },
		/* r4 = 0 (BPF_ANY) */
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 4 },
		{ .code = BPF_JMP | BPF_CALL, .imm = helper },
		/* return 0 */
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	int		fd;

	fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, "quark_test_map_prog",
	    "GPL", insns, nitems(insns), NULL);
	if (fd < 0) {
		errno = -fd;
		return (-1);
	}
	close(fd);

	return (0);
}

/*
 * The trusted pids map is BPF_F_RDONLY_PROG: userspace still writes it, a
 * BPF program that reads it still loads, one that writes it does not.
 */
static int
t_trusted_map_rdonly(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct bpf_map_info	 info;
	LIBBPF_OPTS(bpf_map_create_opts, opts,
	    .map_flags = BPF_F_RDONLY_PROG);
	u32			 len = sizeof(info), pid, v;
	int			 fd;

	if (in_valgrind) {
		warnx("%s: skipping due to valgrind false positive: "
		    "short memset before sys_bpf", __func__);
		return (0);
	}

	fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(u32), sizeof(u32),
	    1, &opts);
	if (fd < 0) {
		warnx("%s: kernel lacks BPF_F_RDONLY_PROG, skipping", __func__);
		return (0);
	}
	close(fd);

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	fd = find_trusted_map();
	/* Kernels since 6.18 read hash and hash_size back, garbage is EINVAL */
	bzero(&info, sizeof(info));
	if (bpf_map_get_info_by_fd(fd, &info, &len) != 0)
		err(1, "bpf_map_get_info_by_fd");
	assert(info.map_flags & BPF_F_RDONLY_PROG);

	/* Userspace writes still go through, ours and a stranger's */
	assert(!quark_queue_trusted_pid_add(&qq, getpid()));
	assert(!quark_queue_trusted_pid_reset(&qq));
	pid = getpid();
	v = 1;
	assert(bpf_map_update_elem(fd, &pid, &v, BPF_ANY) == 0);
	assert(bpf_map_delete_elem(fd, &pid) == 0);

	/* A BPF reader loads, a BPF writer is refused by the verifier */
	if (load_map_prog(fd, BPF_FUNC_map_lookup_elem) != 0)
		err(1, "load_map_prog lookup");
	assert(load_map_prog(fd, BPF_FUNC_map_update_elem) == -1);
	assert(errno == EACCES);

	close(fd);
	quark_queue_close(&qq);

	return (0);
}

/*
 * Every map but the trusted one and the ring buffer is frozen: a stranger's
 * bpf(2) write fails with EPERM. Checked on sk_to_tgid, a hash the probes
 * fill, and on the init buffer, which additionally is read-only for programs.
 * The trusted map must still take writes, t_trusted_map_rdonly covers that.
 */
static int
t_map_freeze(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct bpf_map_info	 info;
	LIBBPF_OPTS(bpf_map_create_opts, opts,
	    .map_flags = BPF_F_RDONLY_PROG);
	u64			 key64;
	u32			 v, zero;
	int			 fd;

	if (in_valgrind) {
		warnx("%s: skipping due to valgrind false positive: "
		    "short memset before sys_bpf", __func__);
		return (0);
	}

	fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(u32), sizeof(u32),
	    1, &opts);
	if (fd < 0 || bpf_map_freeze(fd) != 0) {
		warnx("%s: kernel lacks BPF_MAP_FREEZE, skipping", __func__);
		if (fd >= 0)
			close(fd);
		return (0);
	}
	close(fd);

	qa->flags |= QQ_SOCK_CONN;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	/* sk_to_tgid: struct sock * -> u32 */
	fd = find_map(&info, BPF_MAP_TYPE_HASH, sizeof(void *), sizeof(u32), 0,
	    "sk_to_tgid");
	key64 = 0xdeadbeef;
	v = 1;
	assert(bpf_map_update_elem(fd, &key64, &v, BPF_ANY) == -EPERM);
	assert(bpf_map_delete_elem(fd, &key64) == -EPERM);
	close(fd);

	quark_queue_close(&qq);

	/* The init buffer comes with QQ_FILE, which not every kernel loads */
	qa->flags |= QQ_FILE;
	if (quark_queue_open(&qq, qa) != 0) {
		warn("%s: no QQ_FILE, skipping the init buffer", __func__);
		return (0);
	}

	/* init buffer: frozen and read-only for programs */
	fd = find_map(&info, BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(u32), 0, 1,
	    "elastic_ebpf_events_init_buffer");
	assert(info.map_flags & BPF_F_RDONLY_PROG);
	zero = 0;
	assert(bpf_map_update_elem(fd, &zero, &zero, BPF_ANY) == -EPERM);
	close(fd);

	quark_queue_close(&qq);

	return (0);
}

/*
 * How many bytes the probes have written to the ring so far.
 */
static u64
ringbuf_produced(void)
{
	struct bpf_map_info	 info;
	unsigned long		*pos;
	long			 pgsz;
	u64			 produced;
	int			 fd;

	if ((pgsz = sysconf(_SC_PAGESIZE)) == -1)
		err(1, "sysconf");
	fd = find_map(&info, BPF_MAP_TYPE_RINGBUF, 0, 0, 0, "ringbuf");
	/* The consumer page comes first, the producer page follows it */
	pos = mmap(NULL, pgsz, PROT_READ, MAP_SHARED, fd, pgsz);
	if (pos == MAP_FAILED)
		err(1, "mmap ringbuf");
	produced = *pos;
	if (munmap(pos, pgsz) == -1)
		err(1, "munmap");
	close(fd);

	return (produced);
}

/*
 * max_env is how much of an environment is kept for a process, NUL
 * include. A max_env=0 keeps none.
 */
static int
t_env_max(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	const size_t			 env_len = 39000;
	u64				 before, cost, min_cost;
	pid_t				 child;
	int				 i;

	/* No env */
	qa->max_env = 0;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	child = fork_exec_env(env_len);
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_EXEC);
	qp = qev->process;
	assert(qp->env == NULL);
	assert(qp->env_len == 0);
	quark_queue_close(&qq);

	 /* 4096 bytes of env */
	qa->max_env = 4096;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	for (i = 0, child = -1, min_cost = UINT64_MAX; i < 3; i++) {
		before = ringbuf_produced();
		child = fork_exec_env(env_len);
		cost = ringbuf_produced() - before;
		if (cost < min_cost)
			min_cost = cost;
	}
	if (min_cost >= env_len)
		errx(1, "a child took %llu bytes of the ring", min_cost);
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_EXEC);
	qp = qev->process;
	assert(qp->env != NULL);
	assert(qp->env_len == 4096);
	assert(!strncmp(qp->env, "PAD=eeee", 8));
	assert(qp->env[qp->env_len - 1] == 0);
	quark_queue_close(&qq);

	return (0);
}

/* Fixed uapi bit, absent from older system headers in SYSLIB builds. */
#define TB_LOAD_COMMON_ATTRS (1U << 16)
#define TB_LOAD_SYSCALL 31
#define TB_LOAD_SYS_BPF 166
#define TB_LOAD_SLEEPABLE (1U << 4)
#define TB_LOAD_MAX 24
struct bpf_load_expected {
	s64 ret;
	u32 id;
	u32 type;
	u32 insn_cnt;
	u32 flags;
	u32 attach_type;
	int attrs;
	int no_object;
	char name[BPF_OBJ_NAME_LEN];
};
struct bpf_load_results {
	u32 count;
	struct bpf_load_expected call[TB_LOAD_MAX];
};

/* Raw BPF calls bypass libbpf's memlock setup on older kernels. */
static void
bpf_load_bump_memlock(void)
{
	struct rlimit limit;

	limit.rlim_cur = RLIM_INFINITY;
	limit.rlim_max = RLIM_INFINITY;
	if (setrlimit(RLIMIT_MEMLOCK, &limit) == 0)
		return;

	/* Raising the hard limit needs CAP_SYS_RESOURCE. */
	if (getrlimit(RLIMIT_MEMLOCK, &limit) == -1)
		err(1, "getrlimit RLIMIT_MEMLOCK");
	limit.rlim_cur = limit.rlim_max;
	if (setrlimit(RLIMIT_MEMLOCK, &limit) == -1)
		err(1, "setrlimit RLIMIT_MEMLOCK");
}

static void
bpf_load_attr(union bpf_attr *attr, const struct bpf_insn *insns,
    u32 insn_cnt, const char *name)
{
	bzero(attr, sizeof(*attr));
	attr->prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	attr->insn_cnt = insn_cnt;
	attr->insns = (u64)(uintptr_t)insns;
	attr->license = (u64)(uintptr_t)"GPL";
	strlcpy(attr->prog_name, name, sizeof(attr->prog_name));
}

/* Store the kernel's result, independently queried ID, and expected attrs. */
static void
bpf_load_result(struct bpf_load_results *results, int fd, int saved_errno,
    const union bpf_attr *attr, int attrs, int no_object)
{
	struct bpf_load_expected *expected;
	struct bpf_prog_info info;
	u32 len;

	assert(results->count < TB_LOAD_MAX);
	expected = &results->call[results->count++];
	expected->ret = fd == -1 ? -saved_errno : fd;
	expected->attrs = attrs;
	expected->no_object = no_object;
	if (attrs) {
		expected->type = attr->prog_type;
		expected->insn_cnt = attr->insn_cnt;
		expected->flags = attr->prog_flags;
		expected->attach_type = attr->expected_attach_type;
		strlcpy(expected->name, attr->prog_name, sizeof(expected->name));
	}
	if (fd >= 0) {
		bzero(&info, sizeof(info));
		len = sizeof(info);
		if (bpf_prog_get_info_by_fd(fd, &info, &len) != 0)
			err(1, "bpf_prog_get_info_by_fd");
		assert(info.id != 0);
		assert(info.type == expected->type);
		assert(!strcmp((char *)info.name, expected->name));
		expected->id = info.id;
		close(fd);
	}
}

/* Raw calls avoid libbpf feature probes and verifier retries. */
static void
bpf_load_call(struct bpf_load_results *results, u32 cmd,
    const union bpf_attr *uattr, u32 size, const union bpf_attr *expected,
    int attrs, int no_object)
{
	int fd, saved_errno;

	fd = syscall(SYS_bpf, cmd, uattr, size, NULL, 0U);
	saved_errno = errno;
	bpf_load_result(results, fd, saved_errno, expected, attrs, no_object);
}

#ifdef __x86_64__
/*
 * Without ia32 emulation, int $0x80 faults instead of returning ENOSYS.
 * Probe in a child with getpid, which cannot emit a BPF load event.
 */
static int
bpf_load_have_compat(void)
{
	pid_t child;
	long ret;
	int status;

	if ((child = fork()) == -1)
		err(1, "fork ia32 probe");
	if (child == 0) {
		if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == -1)
			err(1, "disable ia32 probe core dumps");
		__asm__ volatile("int $0x80"
		    : "=a" (ret)
		    : "0" (20) /* i386 getpid */
		    : "r8", "r9", "r10", "r11", "memory", "cc");
		if ((int)ret != getpid())
			errx(1, "ia32 getpid returned %d", (int)ret);
		_exit(0);
	}
	while (waitpid(child, &status, 0) == -1) {
		if (errno != EINTR)
			err(1, "waitpid ia32 probe");
	}
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV)
		return (0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "ia32 ABI probe failed");
	return (1);
}

/* A 64-bit process can enter the real ia32 syscall ABI through int $0x80. */
static int
bpf_load_compat(union bpf_attr *attr, u32 size)
{
	long ret;

	if (!bpf_load_have_compat()) {
		errno = ENOSYS;
		return (-1);
	}
	__asm__ volatile("int $0x80"
	    : "=a" (ret)
	    : "0" (357), "b" (BPF_PROG_LOAD), "c" (attr), "d" (size),
	      "S" (0), "D" (0)
	    : "r8", "r9", "r10", "r11", "memory", "cc");
	/* Compat errors occupy a signed 32-bit return register. */
	if ((int)ret < 0) {
		errno = -(int)ret;
		return (-1);
	}
	return ((int)ret);
}
#endif

/*
 * Probe basic SYSCALL-program support before running the child. Once
 * supported, a broken nested loader must fail the test instead of skipping.
 */
static int
bpf_load_have_syscall(void)
{
	const struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	struct rlimit limit;
	union bpf_attr attr;
	int fd, saved_errno;

	if (getrlimit(RLIMIT_MEMLOCK, &limit) == -1)
		err(1, "getrlimit RLIMIT_MEMLOCK");
	bpf_load_bump_memlock();
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_probe");
	attr.prog_type = TB_LOAD_SYSCALL;
	attr.prog_flags = TB_LOAD_SLEEPABLE;
	fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	saved_errno = errno;
	if (setrlimit(RLIMIT_MEMLOCK, &limit) == -1)
		err(1, "restore RLIMIT_MEMLOCK");
	errno = saved_errno;
	if (fd >= 0) {
		close(fd);
		return (1);
	}
	if (errno != EINVAL && errno != EOPNOTSUPP)
		err(1, "probe syscall program support");
	warnx("%s: no SYSCALL programs, skipping nested loads", __func__);
	return (0);
}

#define TB_LOAD_INSN(_code, _dst, _src, _off, _imm) \
	((struct bpf_insn){ .code = (_code), .dst_reg = (_dst), \
	.src_reg = (_src), .off = (short)(_off), .imm = (int)(_imm) })

struct bpf_load_code {
	struct bpf_insn insns[128];
	u32 count;
};

static void
bpf_load_emit(struct bpf_load_code *code, struct bpf_insn insn)
{
	if (code->count >= nitems(code->insns))
		errx(1, "nested BPF program too large");
	code->insns[code->count++] = insn;
}

static void
bpf_load_store64(struct bpf_load_code *code, int off, u64 value)
{
	bpf_load_emit(code, TB_LOAD_INSN(BPF_LD | BPF_DW | BPF_IMM,
	    1, 0, 0, (u32)value));
	bpf_load_emit(code, TB_LOAD_INSN(0, 0, 0, 0, value >> 32));
	bpf_load_emit(code, TB_LOAD_INSN(BPF_STX | BPF_DW | BPF_MEM,
	    10, 1, off, 0));
}

/* Two distinct successful inner loads, then a rejection, under one test run. */
static void
bpf_load_nested(struct bpf_load_results *results)
{
	const struct bpf_insn inner[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	const char names[3][BPF_OBJ_NAME_LEN] = {
		"quark_t_inner1", "quark_t_inner2", "quark_t_inbad"
	};
	struct bpf_load_code code;
	union bpf_attr attr;
	char log[16384];
	s64 ret[3];
	u64 word;
	int i, j, run, fd, runfd, saved_errno;
	const int attr_off = -256, insns_off = -32, license_off = -40;

	assert(sizeof(attr) <= 192);
	code.count = 0;
	/* Save the test context across helper calls and clear the whole attr. */
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_X,
	    6, 1, 0, 0));
	for (i = 0; i < (int)sizeof(attr); i += sizeof(u64))
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_ST | BPF_DW | BPF_MEM,
		    10, 0, attr_off + i, 0));
	for (i = 0; i < (int)nitems(inner); i++) {
		memcpy(&word, &inner[i], sizeof(word));
		bpf_load_store64(&code, insns_off + i * sizeof(word), word);
	}
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ST | BPF_W | BPF_MEM,
	    10, 0, license_off, 'G' | 'P' << 8 | 'L' << 16));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ST | BPF_W | BPF_MEM,
	    10, 0, attr_off + offsetof(union bpf_attr, prog_type),
	    BPF_PROG_TYPE_SOCKET_FILTER));
	/* Point the inner attr at kernel stack memory, never caller memory. */
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_X,
	    1, 10, 0, 0));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_ADD | BPF_K,
	    1, 0, 0, insns_off));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_STX | BPF_DW | BPF_MEM,
	    10, 1, attr_off + offsetof(union bpf_attr, insns), 0));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_X,
	    1, 10, 0, 0));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_ADD | BPF_K,
	    1, 0, 0, license_off));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_STX | BPF_DW | BPF_MEM,
	    10, 1, attr_off + offsetof(union bpf_attr, license), 0));
	for (i = 0; i < (int)nitems(ret); i++) {
		for (j = 0; j < (int)sizeof(names[i]); j += sizeof(word)) {
			memcpy(&word, &names[i][j], sizeof(word));
			bpf_load_store64(&code,
			    attr_off + offsetof(union bpf_attr, prog_name) + j, word);
		}
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_ST | BPF_W | BPF_MEM,
		    10, 0, attr_off + offsetof(union bpf_attr, insn_cnt),
		    i == 2 ? 1 : 2));
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_K,
		    1, 0, 0, BPF_PROG_LOAD));
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_X,
		    2, 10, 0, 0));
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_ADD | BPF_K,
		    2, 0, 0, attr_off));
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_K,
		    3, 0, 0, sizeof(attr)));
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_JMP | BPF_CALL,
		    0, 0, 0, TB_LOAD_SYS_BPF));
		bpf_load_emit(&code, TB_LOAD_INSN(BPF_STX | BPF_DW | BPF_MEM,
		    6, 0, i * sizeof(ret[0]), 0));
	}
	/* Both the syscall result (0) and program result (123) differ from IDs. */
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_ALU64 | BPF_MOV | BPF_K,
	    0, 0, 0, 123));
	bpf_load_emit(&code, TB_LOAD_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
	bpf_load_attr(&attr, code.insns, code.count, "quark_t_loader");
	attr.prog_type = TB_LOAD_SYSCALL;
	attr.prog_flags = TB_LOAD_SLEEPABLE;
	fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	saved_errno = errno;
	if (fd == -1) {
		/* Retry only for diagnostics; retain the original load failure. */
		bzero(log, sizeof(log));
		attr.log_buf = (u64)(uintptr_t)log;
		attr.log_size = sizeof(log);
		attr.log_level = 1;
		fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
		if (fd >= 0)
			close(fd);
		errx(1, "load nested syscall program: %s\n%s",
		    strerror(saved_errno), log);
	}
	if ((runfd = dup(fd)) == -1)
		err(1, "dup syscall program");
	bpf_load_result(results, fd, saved_errno, &attr, 1, 0);
	/* Repeat the nested operations from the same task. */
	for (run = 0; run < 2; run++) {
		bzero(&attr, sizeof(attr));
		bzero(ret, sizeof(ret));
		attr.test.prog_fd = runfd;
		attr.test.ctx_in = (u64)(uintptr_t)ret;
		attr.test.ctx_size_in = sizeof(ret);
		if (syscall(SYS_bpf, BPF_PROG_TEST_RUN, &attr, sizeof(attr)) != 0)
			err(1, "run nested syscall program");
		assert(attr.test.retval == 123 && ret[0] >= 0 && ret[1] >= 0 && ret[2] < 0);
		for (i = 0; i < (int)nitems(ret); i++) {
			bpf_load_attr(&attr, inner, i == 2 ? 1 : 2, names[i]);
			fd = ret[i] < 0 ? -1 : (int)ret[i];
			bpf_load_result(results, fd, ret[i] < 0 ? -(int)ret[i] : 0,
			    &attr, 1, i == 2);
		}
		assert(results->call[results->count - 3].id !=
		    results->call[results->count - 2].id);
	}
	close(runfd);
	/* Follow the nested operations with an ordinary successful load. */
	bpf_load_attr(&attr, inner, nitems(inner), "quark_t_postnest");
	bpf_load_call(results, BPF_PROG_LOAD, &attr, sizeof(attr), &attr, 1, 0);
	assert(results->call[results->count - 1].ret >= 0);
}
#undef TB_LOAD_INSN

static void
bpf_load_child(struct bpf_load_results *results, int have_syscall)
{
	const struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	struct rlimit old_limit, limit;
	union bpf_attr attr, short_attr;
	void *uattr;
	char *oversize;
	char path[] = "/tmp/quark-load-attr.XXXXXX";
	int fd, saved_errno, fillers[64], nfill;
	long pagesize;

	bpf_load_bump_memlock();

	/* fd zero is a successful result too. The child never reads stdin. */
	close(STDIN_FILENO);
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_load0");
	bpf_load_call(results, BPF_PROG_LOAD, &attr, sizeof(attr), &attr, 1, 0);
	assert(results->call[results->count - 1].ret == STDIN_FILENO);

	/* Invalid addresses and oversize attributes fail before validation. */
	bpf_load_call(results, BPF_PROG_LOAD, (void *)(uintptr_t)-1,
	    sizeof(attr), &attr, 0, 1);
	assert(results->call[results->count - 1].ret == -EFAULT);
	pagesize = sysconf(_SC_PAGESIZE);
	assert(pagesize > 0 && pagesize < INT_MAX);
	oversize = calloc(1, (size_t)pagesize + 1);
	if (oversize == NULL)
		err(1, "calloc");
	bpf_load_call(results, BPF_PROG_LOAD, (void *)oversize,
	    (u32)pagesize + 1, &attr, 0, 1);
	assert(results->call[results->count - 1].ret == -E2BIG);
	free(oversize);
	/* A later success must not inherit or lose either failure's state. */
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_after");
	bpf_load_call(results, BPF_PROG_LOAD, &attr, sizeof(attr), &attr, 1, 0);
	assert(results->call[results->count - 1].ret >= 0);

	/* Bytes after size must be zero, even when caller memory has a name. */
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_hidden");
	short_attr = attr;
	short_attr.prog_name[0] = 0;
	bpf_load_call(results, BPF_PROG_LOAD, &attr,
	    offsetof(union bpf_attr, log_level), &short_attr, 1, 0);
	assert(results->call[results->count - 1].ret >= 0);

	/* An exit without initializing r0 is rejected by the verifier. */
	bpf_load_attr(&attr, &insns[1], 1, "quark_t_bad");
	bpf_load_call(results, BPF_PROG_LOAD, &attr, sizeof(attr), &attr, 1, 1);
	assert(results->call[results->count - 1].ret < 0);

	/* The kernel copy must fault in an untouched file-backed attribute. */
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_fault");
	if ((fd = mkstemp(path)) == -1)
		err(1, "mkstemp");
	if (unlink(path) == -1 ||
	    qwrite(fd, &attr, sizeof(attr)) == -1)
		err(1, "write attr");
	/* Newer LOAD paths also copy verifier metadata back into the attr. */
	uattr = mmap(NULL, sizeof(attr), PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (uattr == MAP_FAILED)
		err(1, "mmap attr");
	close(fd);
	bpf_load_call(results, BPF_PROG_LOAD, uattr, sizeof(attr), &attr, 1, 0);
	assert(results->call[results->count - 1].ret >= 0);
	if (munmap(uattr, sizeof(attr)) == -1)
		err(1, "munmap attr");

	/* Old kernels reject the flag; the attempted base command remains. */
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_common");
	fd = syscall(SYS_bpf, BPF_PROG_LOAD | TB_LOAD_COMMON_ATTRS, &attr,
	    sizeof(attr), NULL, 0U);
	saved_errno = errno;
	assert(fd >= 0 || saved_errno == EINVAL);
	bpf_load_result(results, fd, saved_errno, &attr, 1, fd == -1);

	/* Program verification can succeed before fd allocation fails. */
	if (getrlimit(RLIMIT_NOFILE, &old_limit) == -1)
		err(1, "getrlimit");
	limit = old_limit;
	if (limit.rlim_cur > nitems(fillers))
		limit.rlim_cur = nitems(fillers);
	if (setrlimit(RLIMIT_NOFILE, &limit) == -1)
		err(1, "setrlimit");
	for (nfill = 0; nfill < (int)nitems(fillers); nfill++) {
		fillers[nfill] = open("/dev/null", O_RDONLY);
		if (fillers[nfill] == -1)
			break;
	}
	assert(nfill < (int)nitems(fillers) && errno == EMFILE);
	bpf_load_attr(&attr, insns, nitems(insns), "quark_t_nofd");
	bpf_load_call(results, BPF_PROG_LOAD, &attr, sizeof(attr), &attr, 1, 1);
	assert(results->call[results->count - 1].ret == -EMFILE);
	while (nfill > 0)
		close(fillers[--nfill]);
	if (setrlimit(RLIMIT_NOFILE, &old_limit) == -1)
		err(1, "restore rlimit");

#ifdef __x86_64__
	/* Every embedded pointer as well as the attr must fit the ia32 ABI. */
	uattr = mmap(NULL, (size_t)pagesize, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	if (uattr == MAP_FAILED)
		err(1, "mmap compat attr");
	memcpy((char *)uattr + sizeof(attr), insns, sizeof(insns));
	memcpy((char *)uattr + sizeof(attr) + sizeof(insns), "GPL", 4);
	bpf_load_attr(uattr, (void *)((char *)uattr + sizeof(attr)),
	    nitems(insns), "quark_t_compat");
	((union bpf_attr *)uattr)->license = (u64)(uintptr_t)((char *)uattr +
	    sizeof(attr) + sizeof(insns));
	fd = bpf_load_compat(uattr, sizeof(attr));
	saved_errno = errno;
	if (fd == -1 && saved_errno == ENOSYS)
		warnx("%s: ia32 ABI unavailable, skipping compat load", __func__);
	else {
		assert(fd >= 0);
		bpf_load_result(results, fd, saved_errno, uattr, 1, 0);
	}
	if (munmap(uattr, (size_t)pagesize) == -1)
		err(1, "munmap compat attr");
#endif

	/* Keep a successful non-LOAD operation among the fixture calls. */
	bzero(&attr, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_HASH;
	attr.key_size = attr.value_size = sizeof(u32);
	attr.max_entries = 1;
	fd = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
	assert(fd >= 0);
	close(fd);
	if (have_syscall)
		bpf_load_nested(results);
}

static pid_t
bpf_load_run(struct bpf_load_results *results, int have_syscall)
{
	pid_t child;
	int fds[2], status;

	if (pipe(fds) == -1 || (child = fork()) == -1)
		err(1, "load pipe/fork");
	if (child == 0) {
		close(fds[0]);
		bzero(results, sizeof(*results));
		bpf_load_child(results, have_syscall);
		if (qwrite(fds[1], results, sizeof(*results)) == -1)
			err(1, "write load results");
		_exit(0);
	}
	close(fds[1]);
	if (qread(fds[0], results, sizeof(*results)) != sizeof(*results))
		errx(1, "child did not report load results");
	close(fds[0]);
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid load");
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(results->count > 0 && results->count <= TB_LOAD_MAX);
	return (child);
}

/* Exercise kernel LOAD outcomes without a telemetry queue. */
static int
t_bpf_load_fixture(const struct test *t, struct quark_queue_attr *qa)
{
	struct bpf_load_results results;

	if (in_valgrind) {
		warnx("%s: skipping raw BPF fixture under valgrind", __func__);
		return (0);
	}
	bpf_load_run(&results, bpf_load_have_syscall());
	return (0);
}

static int
t_nova(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_ruleset		 ruleset;
	struct quark_queue_stats	 stats;
	char				*text_ruleset;
	size_t				 i;

	if (!noforkflag)
		errx(1, "please run me with -1");

	text_ruleset =
	    "pass on process.exe ishallnevermatch\n"
	    "pass on process.exe /usr/bin/mksh\n"
	    "pass on process.exe /usr/*/bash\n"
	    "pass on process.exe /usr/bin/b*\n"
	    "pass on process.exe /bin/b*\n"
	    "pass on process.exe /usr/bin/bc\n"
	    "pass on process.exe /bin/bc\n"
	    "pass on process.exe /idontexist\n"
	    "pass on any";
	ruleset_from_string(&ruleset, text_ruleset);

	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "%s: quark_queue_open", t->name);
	fprintf(stderr, "\nthis test is a placeholder for temporary fiddling!!!\n");
	fprintf(stderr, "sleeping forevis...\n");
	for (;;) {
		(void)quark_queue_get_event(&qq);
		quark_queue_get_stats(&qq, &stats);
		for (i = 0; i < qq.ruleset->n_rules; i++) {
			printf("rule %zd: evals %llu hits %llu\n",
			    i, qq.ruleset->rules[i].evals, qq.ruleset->rules[i].hits);
		}
		putchar('\n');
		sleep(1);
	}
	quark_queue_close(&qq);

	return (0);
}

static int
t_container_remove(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_process	 process;
	struct quark_pod		*pod;
	struct quark_container	*container, *orphan;
	u64			 marked;

	quark_queue_init_bare(&qq);
	bzero(&process, sizeof(process));
	qq.cache_grace_time = UINT64_MAX;
	pod = quark_pod_get(&qq, "pod");
	assert(pod != NULL);
	container = quark_container_get(&qq, "container", "pod");
	orphan = quark_container_get(&qq, "orphan", NULL);
	assert(container != NULL && orphan != NULL);
	process.container = container;
	TAILQ_INSERT_TAIL(&container->processes, &process, entry_container);

	errno = 0;
	assert(quark_container_remove(&qq, "absent") == -1);
	assert(errno == ESRCH);
	assert(quark_pod_remove(&qq, "absent") == -1);
	assert(errno == ESRCH);
	assert(TAILQ_EMPTY(&qq.event_gc));

	assert(quark_container_remove(&qq, "container") == 0);
	marked = container->gc.gc_time;
	assert(marked != 0);
	/* Repeated removal is idempotent and still reports success. */
	assert(quark_container_remove(&qq, "container") == 0);
	assert(container->gc.gc_time == marked);
	assert(TAILQ_FIRST(&qq.event_gc) == &container->gc);
	assert(TAILQ_NEXT(&container->gc, gc_entry) == NULL);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(quark_container_lookup(&qq, "container") == container);
	assert(process.container == container);

	/* End the grace period without a timed sleep. */
	qq.cache_grace_time = 0;
	assert(quark_queue_get_event(&qq) == NULL);
	assert(quark_container_lookup(&qq, "container") == NULL);
	assert(process.container == NULL);
	assert(quark_pod_lookup(&qq, "pod") == pod);
	assert(RB_EMPTY(&pod->containers));
	assert(TAILQ_EMPTY(&qq.event_gc));
	assert(quark_container_lookup(&qq, "orphan") == orphan);

	/* A collected id is absent again. */
	errno = 0;
	assert(quark_container_remove(&qq, "container") == -1);
	assert(errno == ESRCH);

	assert(quark_container_remove(&qq, "orphan") == 0);
	assert(quark_container_remove(&qq, "orphan") == 0);
	assert(quark_queue_get_event(&qq) == NULL);
	assert(quark_container_lookup(&qq, "orphan") == NULL);
	assert(TAILQ_EMPTY(&qq.event_gc));
	assert(qq.stats.garbage_collections == 2);
	quark_queue_close(&qq);

	return (0);
}

static int
t_pod_remove(const struct test *t, struct quark_queue_attr *qa)
{
	int	 child_first;

	/* Both queue orders must remove each child only once. */
	for (child_first = 0; child_first < 2; child_first++) {
		struct quark_queue	 qq;
		struct quark_process	 process;
		struct quark_pod		*pod;
		struct quark_container	*child, *queued, *orphan;
		u64			 marked;

		quark_queue_init_bare(&qq);
		bzero(&process, sizeof(process));
		qq.cache_grace_time = UINT64_MAX;
		pod = quark_pod_get(&qq, "pod");
		assert(pod != NULL);
		child = quark_container_get(&qq, "child", "pod");
		queued = quark_container_get(&qq, "queued", "pod");
		orphan = quark_container_get(&qq, "orphan", NULL);
		assert(child != NULL && queued != NULL && orphan != NULL);
		process.container = child;
		TAILQ_INSERT_TAIL(&child->processes, &process, entry_container);

		if (child_first)
			assert(quark_container_remove(&qq, "queued") == 0);
		assert(quark_pod_remove(&qq, "pod") == 0);
		marked = pod->gc.gc_time;
		assert(marked != 0);
		assert(quark_pod_remove(&qq, "pod") == 0);
		assert(pod->gc.gc_time == marked);
		if (!child_first)
			assert(quark_container_remove(&qq, "queued") == 0);
		assert(quark_queue_get_event(&qq) == NULL);
		assert(quark_pod_lookup(&qq, "pod") == pod);
		assert(quark_container_lookup(&qq, "child") == child);
		assert(quark_container_lookup(&qq, "queued") == queued);

		qq.cache_grace_time = 0;
		assert(quark_queue_get_event(&qq) == NULL);
		assert(quark_pod_lookup(&qq, "pod") == NULL);
		assert(quark_container_lookup(&qq, "child") == NULL);
		assert(quark_container_lookup(&qq, "queued") == NULL);
		assert(process.container == NULL);
		assert(TAILQ_EMPTY(&qq.event_gc));
		assert(quark_container_lookup(&qq, "orphan") == orphan);
		/* Pod plus both containers, regardless of removal order. */
		assert(qq.stats.garbage_collections == 3);
		errno = 0;
		assert(quark_pod_remove(&qq, "pod") == -1);
		assert(errno == ESRCH);
		quark_queue_close(&qq);
	}

	return (0);
}

static int
t_file_access_format(const struct test *t, struct quark_queue_attr *qa)
{
	const char		*paths[] = { "/first", "/second", "/pending" };
	struct quark_file_access	*owned[nitems(paths)];
	struct quark_queue	 qq;
	struct quark_process	*process;
	struct raw_event	*raw;
	const struct quark_event	*event;
	size_t			 i, len;
	int			 cached;

	for (cached = 0; cached < 2; cached++) {
		quark_queue_init_bare(&qq);
		process = cached ? test_process_event(&qq, 4242, "") : NULL;
		for (i = 0; i < nitems(paths); i++) {
			raw = raw_event_alloc(RAW_FILE_ACCESS);
			assert(raw != NULL);
			raw->pid = 4242;
			raw->time = i + 1;
			len = strlen(paths[i]) + 1;
			owned[i] = calloc(1, sizeof(*owned[i]) + len);
			assert(owned[i] != NULL);
			memcpy(owned[i]->storage, paths[i], len);
			owned[i]->path = owned[i]->storage;
			owned[i]->inode = 100 + i;
			raw->file_access.quark_file_access = owned[i];
			assert(raw_event_insert(&qq, raw) == 0);
		}
		/* Each raw payload transfers separately; these do not aggregate. */
		for (i = 0; i < 2; i++) {
			event = quark_queue_get_event(&qq);
			assert(event != NULL);
			assert(event->events == QUARK_EV_FILE_ACCESS);
			assert(event->time == i + 1);
			assert(event->process == process);
			assert(event->file_access == owned[i]);
			assert(event->file_access->pid == 4242);
			assert(event->file_access->inode == 100 + i);
			assert(!strcmp(event->file_access->path, paths[i]));
		}
		/* Close frees both the last delivered payload and the pending raw. */
		quark_queue_close(&qq);
	}

	return (0);
}

static int
t_file_access_output(const struct test *t, struct quark_queue_attr *qa)
{
	const struct {
		u32		 flags;
		const char	*text;
		const char	*access;
	} cases[] = {
		{ O_RDONLY, "R", "[\"read\"]" },
		{ O_WRONLY, "W", "[\"write\"]" },
		{ O_RDWR, "RW", "[\"read\",\"write\"]" },
		{ O_PATH, "P", "[\"path\"]" },
		{ O_PATH | O_WRONLY, "P", "[\"path\"]" },
		{ O_RDWR | O_CREAT | O_TRUNC | O_APPEND, "RWCTA",
		    "[\"read\",\"write\",\"create\",\"truncate\",\"append\"]" },
		{ 0x20, "RX", "[\"read\",\"exec\"]" }, /* __FMODE_EXEC */
		/* O_ACCMODE also includes O_PATH on musl. */
		{ 3, "", "[]" }, /* Linux mode 3: neither read nor write */
	};
	struct quark_process	 process = { .pid = 4242, .comm = "opener" };
	struct quark_file_access	 access = {
		.path = "/watched/secret.key", .pid = 4242, .inode = ~0ULL,
		.size = 4097, .uid = 123, .gid = 456,
	};
	struct quark_event	 event = {
		.events = QUARK_EV_FILE_ACCESS, .file_access = &access,
	};
	struct quark_queue	 qq;
	char			 expected[512], *text, *ecs;
	size_t			 i, text_len, ecs_len;
	FILE			*stream;
	cJSON			*json, *file, *proc;

	quark_queue_init_bare(&qq);
	for (i = 0; i < nitems(cases); i++) {
		event.process = i & 1 ? &process : NULL;
		access.open_flags = cases[i].flags;
		access.fmode = 0x40 + i;
		access.sym_target = cases[i].flags & O_PATH ? "../target" : NULL;
		access.mode = access.sym_target ? S_IFLNK | 0777 : S_IFREG | 0640;
		text = ecs = NULL;
		text_len = ecs_len = 0;
		stream = open_memstream(&text, &text_len);
		assert(stream != NULL);
		/* As any other event, -1 without a process, the lines stay. */
		assert(quark_event_dump(&event, stream) ==
		    (event.process != NULL ? 0 : -1));
		assert(fclose(stream) == 0);
		assert(strstr(text, "->4242 (FILE_ACCESS)\n") != NULL);
		snprintf(expected, sizeof(expected), "access=%s open_flags=0%o\n",
		    cases[i].text, cases[i].flags);
		assert(strstr(text, expected) != NULL);
		assert(strstr(text, "path=/watched/secret.key\n") != NULL);
		assert((strstr(text, "sym_target=../target\n") != NULL) ==
		    (access.sym_target != NULL));

		assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
		assert(strstr(ecs, "\"action\":[\"open\"]") != NULL);
		json = cJSON_Parse(ecs);
		assert(json != NULL);
		proc = cJSON_GetObjectItemCaseSensitive(json, "process");
		assert(cJSON_IsObject(proc));
		assert(cJSON_GetObjectItemCaseSensitive(proc, "pid")->valueint == 4242);
		assert(cJSON_HasObjectItem(proc, "name") == (event.process != NULL));
		/* The same keyword ids and extension as a file event. */
		snprintf(expected, sizeof(expected),
		    "{\"path\":\"/watched/secret.key\",\"extension\":\"key\","
		    "\"inode\":\"18446744073709551615\",\"size\":4097,"
		    "\"uid\":\"123\",\"gid\":\"456\",\"mode\":\"0%o\",%s"
		    "\"Ext\":{\"open_flags\":%u,\"fmode\":%u,\"access\":%s}}",
		    access.mode,
		    access.sym_target ? "\"target_path\":\"../target\"," : "",
		    access.open_flags, access.fmode, cases[i].access);
		file = cJSON_Parse(expected);
		assert(file != NULL);
		assert(cJSON_Compare(cJSON_GetObjectItemCaseSensitive(json, "file"),
		    file, 1));
		cJSON_Delete(file);
		cJSON_Delete(json);
		free(ecs);
		free(text);
	}
	quark_queue_close(&qq);

	return (0);
}

static int
t_container_dump(const struct test *t, struct quark_queue_attr *qa)
{
	const struct {
		const char *name, *image, *expected, *expected_ecs;
	} cases[] = {
		{ NULL, NULL, "name=<unknown> image=<unknown>\n",
		  "\"container\":{\"id\":\"container\",\"runtime\":" },
		{ "test-container", "test-image",
		  "name=test-container image=test-image\n",
		  "\"container\":{\"id\":\"container\","
		  "\"name\":\"test-container\",\"runtime\":" },
		{ NULL, "test-image", "name=<unknown> image=test-image\n",
		  "\"container\":{\"id\":\"container\",\"runtime\":" },
		{ "test-container", NULL, "name=test-container image=<unknown>\n",
		  "\"container\":{\"id\":\"container\","
		  "\"name\":\"test-container\",\"runtime\":" },
	};
	size_t	 i;

	for (i = 0; i < nitems(cases); i++) {
		struct quark_queue	 qq;
		struct quark_process	 process;
		struct quark_event	 event = { .process = &process };
		struct quark_container	*container;
		FILE			*f;
		char			*buf = NULL, *ecs = NULL;
		size_t			 len = 0, ecs_len = 0;

		quark_queue_init_bare(&qq);
		bzero(&process, sizeof(process));
		container = quark_container_create(&qq, "container", NULL,
		    cases[i].name, cases[i].image);
		assert(container != NULL);
		process.container = container;
		f = open_memstream(&buf, &len);
		assert(f != NULL);
		assert(quark_event_dump(&event, f) == 0);
		assert(fclose(f) == 0);
		assert(strstr(buf, cases[i].expected) != NULL);
		assert(strstr(buf, "container_id=container\n") != NULL);
		assert((container->name == NULL) == (cases[i].name == NULL));
		assert((container->image == NULL) == (cases[i].image == NULL));
		assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
		assert(strstr(ecs, cases[i].expected_ecs) != NULL);
		free(ecs);
		free(buf);
		quark_queue_close(&qq);
	}

	return (0);
}

static int
t_pod_dump(const struct test *t, struct quark_queue_attr *qa)
{
	const struct {
		const char *name, *ns, *phase;
		const char *expected_name_ns, *expected_uid_phase;
		const char *expected_ecs;
	} cases[] = {
		{ NULL, NULL, NULL,
		  "name=<unknown> namespace=<unknown>\n",
		  "uid=pod phase=<unknown>\n",
		  "\"orchestrator\":{\"resource\":{\"type\":\"pod\",\"ip\":" },
		{ "test-pod", "test-ns", "Running",
		  "name=test-pod namespace=test-ns\n", "uid=pod phase=Running\n",
		  "\"orchestrator\":{\"namespace\":\"test-ns\","
		  "\"resource\":{\"type\":\"pod\",\"name\":\"test-pod\",\"ip\":" },
		{ NULL, "test-ns", "Running",
		  "name=<unknown> namespace=test-ns\n", "uid=pod phase=Running\n",
		  "\"orchestrator\":{\"namespace\":\"test-ns\","
		  "\"resource\":{\"type\":\"pod\",\"ip\":" },
		{ "test-pod", NULL, "Running",
		  "name=test-pod namespace=<unknown>\n", "uid=pod phase=Running\n",
		  "\"orchestrator\":{"
		  "\"resource\":{\"type\":\"pod\",\"name\":\"test-pod\",\"ip\":" },
		{ "test-pod", "test-ns", NULL,
		  "name=test-pod namespace=test-ns\n", "uid=pod phase=<unknown>\n",
		  "\"orchestrator\":{\"namespace\":\"test-ns\","
		  "\"resource\":{\"type\":\"pod\",\"name\":\"test-pod\",\"ip\":" },
	};
	size_t	 i;

	for (i = 0; i < nitems(cases); i++) {
		struct quark_queue	 qq;
		struct quark_process	 process;
		struct quark_event	 event = { .process = &process };
		struct quark_pod		*pod;
		FILE			*f;
		char			*buf = NULL, *ecs = NULL;
		size_t			 len = 0, ecs_len = 0;

		quark_queue_init_bare(&qq);
		/*
		 * orchestrator.* is only emitted with a kube talker, fake an
		 * idle one, quark_queue_close() frees it. A real one always
		 * has a node name, kube_prime() fails otherwise.
		 */
		qq.qkube = calloc(1, sizeof(*qq.qkube));
		assert(qq.qkube != NULL);
		qq.qkube->fd = -1;
		qq.qkube->node.name = strdup("test-node");
		assert(qq.qkube->node.name != NULL);
		bzero(&process, sizeof(process));
		pod = quark_pod_create(&qq, "pod", cases[i].name,
		    cases[i].ns, cases[i].phase);
		assert(pod != NULL);
		process.container = quark_container_create(&qq, "container",
		    "pod", "test-container", "test-image");
		assert(process.container != NULL);
		f = open_memstream(&buf, &len);
		assert(f != NULL);
		assert(quark_event_dump(&event, f) == 0);
		assert(fclose(f) == 0);
		assert(strstr(buf, cases[i].expected_name_ns) != NULL);
		assert(strstr(buf, cases[i].expected_uid_phase) != NULL);
		assert((pod->name == NULL) == (cases[i].name == NULL));
		assert((pod->ns == NULL) == (cases[i].ns == NULL));
		assert((pod->phase == NULL) == (cases[i].phase == NULL));
		assert(quark_event_to_ecs(&qq, &event, &ecs, &ecs_len) == 0);
		assert(strstr(ecs, cases[i].expected_ecs) != NULL);
		free(ecs);
		free(buf);
		quark_queue_close(&qq);
	}

	return (0);
}

static int
t_pod_create(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_pod		*pod, *other;
	char			 uid[] = "pod", name[] = "test-pod";
	char			 ns[] = "test-ns", phase[] = "Running";

	quark_queue_init_bare(&qq);
	pod = quark_pod_create(&qq, uid, name, ns, phase);
	assert(pod != NULL);
	assert(quark_pod_lookup(&qq, "pod") == pod);
	assert(quark_pod_get(&qq, "pod") == pod);
	assert(RB_EMPTY(&pod->containers));
	assert(RB_EMPTY(&pod->labels));
	assert(pod->name != NULL && pod->ns != NULL && pod->phase != NULL);

	/* Changes to input buffers must not change the stored values. */
	uid[0] = name[0] = ns[0] = phase[0] = 'x';
	assert(strcmp(pod->uid, "pod") == 0);
	assert(strcmp(pod->name, "test-pod") == 0);
	assert(strcmp(pod->ns, "test-ns") == 0);
	assert(strcmp(pod->phase, "Running") == 0);
	assert(quark_pod_lookup(&qq, "pod") == pod);
	assert(quark_pod_lookup(&qq, uid) == NULL);

	/* A duplicate UID must not replace the pod or its values. */
	errno = 0;
	assert(quark_pod_create(&qq, "pod", "new", "new", "Pending") == NULL);
	assert(errno == EEXIST);
	assert(quark_pod_lookup(&qq, "pod") == pod);
	assert(strcmp(pod->name, "test-pod") == 0);
	assert(strcmp(pod->ns, "test-ns") == 0);
	assert(strcmp(pod->phase, "Running") == 0);

	/* Optional fields can be absent. */
	other = quark_pod_create(&qq, "other", NULL, NULL, NULL);
	assert(other != NULL && other != pod);
	assert(other->name == NULL && other->ns == NULL && other->phase == NULL);
	assert(quark_pod_lookup(&qq, "other") == other);
	assert(quark_pod_get(&qq, "other") == other);
	quark_queue_close(&qq);
	assert(RB_EMPTY(&qq.pod_by_uid));

	return (0);
}

static int
t_pod_get(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_pod		*pod, *other;
	char			 uid[] = "pod";

	quark_queue_init_bare(&qq);
	errno = 0;
	assert(quark_pod_lookup(&qq, uid) == NULL);
	assert(errno == ESRCH);
	pod = quark_pod_get(&qq, uid);
	assert(pod != NULL);
	assert(strcmp(pod->uid, "pod") == 0);
	assert(RB_EMPTY(&pod->containers));
	assert(RB_EMPTY(&pod->labels));
	assert(pod->name == NULL && pod->ns == NULL && pod->phase == NULL);
	assert(quark_pod_lookup(&qq, "pod") == pod);

	/* The pod owns its UID independently of the caller's buffer. */
	uid[0] = 'x';
	assert(strcmp(pod->uid, "pod") == 0);
	assert(quark_pod_lookup(&qq, "pod") == pod);
	assert(quark_pod_lookup(&qq, uid) == NULL);

	/* Getting an existing pod must preserve caller-populated metadata. */
	pod->name = strdup("test-pod");
	pod->ns = strdup("test-namespace");
	pod->phase = strdup("Running");
	assert(pod->name != NULL && pod->ns != NULL && pod->phase != NULL);
	assert(quark_pod_get(&qq, "pod") == pod);
	assert(strcmp(pod->name, "test-pod") == 0);
	assert(strcmp(pod->ns, "test-namespace") == 0);
	assert(strcmp(pod->phase, "Running") == 0);

	other = quark_pod_get(&qq, "other");
	assert(other != NULL && other != pod);
	assert(quark_pod_lookup(&qq, "other") == other);
	assert(quark_pod_get(&qq, "pod") == pod);
	quark_queue_close(&qq);
	assert(RB_EMPTY(&qq.pod_by_uid));

	return (0);
}

static int
t_container_create(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_pod		*pod, *other;
	struct quark_container	*container, *orphan;
	char			 id[] = "container", name[] = "test-container";
	char			 image[] = "test-image";

	quark_queue_init_bare(&qq);
	pod = quark_pod_create(&qq, "pod", NULL, NULL, NULL);
	other = quark_pod_create(&qq, "other", NULL, NULL, NULL);
	assert(pod != NULL && other != NULL);
	container = quark_container_create(&qq, id, "pod", name, image);
	assert(container != NULL);
	assert(quark_container_lookup(&qq, "container") == container);
	assert(quark_container_get(&qq, "container", "pod") == container);
	assert(container->pod == pod && container->linked_by_pod);
	assert(RB_ROOT(&pod->containers) == container);
	assert(TAILQ_EMPTY(&container->processes));
	assert(container->name != NULL && container->image != NULL);

	/* Changes to input buffers must not change the stored values. */
	id[0] = name[0] = image[0] = 'x';
	assert(strcmp(container->container_id, "container") == 0);
	assert(strcmp(container->name, "test-container") == 0);
	assert(strcmp(container->image, "test-image") == 0);
	assert(quark_container_lookup(&qq, "container") == container);
	assert(quark_container_lookup(&qq, id) == NULL);

	/* A duplicate ID must not change the values or the parent pod. */
	errno = 0;
	assert(quark_container_create(&qq, "container", "other", "new", "new") == NULL);
	assert(errno == EEXIST);
	assert(quark_container_lookup(&qq, "container") == container);
	assert(strcmp(container->name, "test-container") == 0);
	assert(strcmp(container->image, "test-image") == 0);
	assert(container->pod == pod && container->linked_by_pod);
	assert(RB_ROOT(&pod->containers) == container);
	assert(RB_EMPTY(&other->containers));

	/* A missing pod must not cause a container to be inserted. */
	errno = 0;
	assert(quark_container_create(&qq, "absent", "missing", NULL, NULL) == NULL);
	assert(errno == ESRCH);
	assert(quark_container_lookup(&qq, "absent") == NULL);

	/* A container can have no pod and no optional fields. */
	orphan = quark_container_create(&qq, "orphan", NULL, NULL, NULL);
	assert(orphan != NULL && orphan != container);
	assert(orphan->pod == NULL && !orphan->linked_by_pod);
	assert(orphan->name == NULL && orphan->image == NULL);
	assert(quark_container_lookup(&qq, "orphan") == orphan);
	assert(quark_container_get(&qq, "orphan", NULL) == orphan);
	quark_queue_close(&qq);
	assert(RB_EMPTY(&qq.container_by_id));
	assert(RB_EMPTY(&qq.pod_by_uid));

	return (0);
}

static int
t_container_get(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_pod		*pod, *other;
	struct quark_container	*container, *direct;

	quark_queue_init_bare(&qq);
	/* These cache operations do not require a kernel backend. */
	pod = quark_pod_get(&qq, "pod");
	other = quark_pod_get(&qq, "other");
	assert(pod != NULL && other != NULL);

	container = quark_container_get(&qq, "container", NULL);
	assert(container != NULL);
	assert(container->pod == NULL && !container->linked_by_pod);
	assert(quark_container_lookup(&qq, "container") == container);
	assert(quark_container_get(&qq, "container", NULL) == container);

	/* A missing pod must leave the existing container unchanged. */
	errno = 0;
	assert(quark_container_get(&qq, "container", "missing") == NULL);
	assert(errno == ESRCH);
	assert(container->pod == NULL && !container->linked_by_pod);

	/* Attach later, and allow repeated requests for the same pod. */
	assert(quark_container_get(&qq, "container", "pod") == container);
	assert(container->pod == pod && container->linked_by_pod);
	assert(RB_ROOT(&pod->containers) == container);
	assert(quark_container_get(&qq, "container", "pod") == container);
	assert(quark_container_get(&qq, "container", NULL) == container);
	assert(container->pod == pod && container->linked_by_pod);

	/* Reject a different parent without changing either pod's tree. */
	errno = 0;
	assert(quark_container_get(&qq, "container", "other") == NULL);
	assert(errno == EEXIST);
	assert(container->pod == pod && container->linked_by_pod);
	assert(RB_ROOT(&pod->containers) == container);
	assert(RB_EMPTY(&other->containers));
	assert(quark_container_lookup(&qq, "container") == container);

	/* Creation with a parent and rejection of a missing parent. */
	direct = quark_container_get(&qq, "direct", "other");
	assert(direct != NULL && direct->pod == other);
	assert(direct->linked_by_pod && RB_ROOT(&other->containers) == direct);
	errno = 0;
	assert(quark_container_get(&qq, "absent", "missing") == NULL);
	assert(errno == ESRCH);
	assert(quark_container_lookup(&qq, "absent") == NULL);

	assert(quark_container_get(&qq, "orphan", NULL) != NULL);
	quark_queue_close(&qq);
	assert(RB_EMPTY(&qq.pod_by_uid));
	assert(RB_EMPTY(&qq.container_by_id));

	return (0);
}

/*
 * Try to order by increasing order of complexity
 * Use T() for tests that require no queue.
 * Define the test twice if for KPROBE and EBPF
 */
#define T(_x)		{ S(_x), _x, 0, 0 }
#define T_KPROBE(_x)	{ S(_x), _x, QQ_KPROBE, 0 }
#define T_EBPF(_x)	{ S(_x), _x, QQ_EBPF, 0 }
#define T_NOVA(_x)	{ S(_x), _x, QQ_NOVA, 0 }
#define S(_x)		#_x
struct test all_tests[] = {
	T(t_test_fs),
	T_EBPF(t_probe),
	T_EBPF(t_probe_all),
	T_EBPF(t_probe_each),
	T_EBPF(t_ringbuf_max),
	T_KPROBE(t_probe),
	T_NOVA(t_probe),
	T_KPROBE(t_kprobe_clockid),
	T_EBPF(t_cloexec),
	T_KPROBE(t_cloexec),
	T(t_siphash),
	T_EBPF(t_entity_id),
	T_KPROBE(t_entity_id),
	T_EBPF(t_entity_id_pid_reuse),
	T_KPROBE(t_entity_id_pid_reuse),
	T_EBPF(t_entity_id_thread),
	T_KPROBE(t_entity_id_thread),
	T_EBPF(t_entity_id_reuse_exec),
	T_KPROBE(t_entity_id_reuse_exec),
	T_EBPF(t_entity_id_reuse_id_change),
	T_KPROBE(t_entity_id_reuse_id_change),
	T_EBPF(t_entity_id_reuse_getpid),
	T_KPROBE(t_entity_id_reuse_getpid),
	T_EBPF(t_entity_id_pid_reuse_queued),
	T_KPROBE(t_entity_id_pid_reuse_queued),
	T_KPROBE(t_entity_id_connector_first),
	T_EBPF(t_os_release),
	T_KPROBE(t_os_release),
	T_EBPF(t_fork_exec_exit),
	T_KPROBE(t_fork_exec_exit),
	T_EBPF(t_fork_exec_exit_rel),
	T_EBPF(t_env_max),
	T_KPROBE(t_exec_long_path),
	T_KPROBE(t_cwd_deep),
	T_EBPF(t_id_change),
	T_EBPF(t_exit_tgid),
	T_KPROBE(t_exit_tgid),
	T_EBPF(t_file),
	T_EBPF(t_file_hardlink),
	T_EBPF(t_file_bad_unlink_rename),
	T_EBPF(t_file_rename),
	T_EBPF(t_file_link),
	T_EBPF(t_file_tmpfile_link),
	T_EBPF(t_file_link_overlay),
	T_EBPF(t_file_events_mask),
	T_EBPF(t_file_open_write),
	T_EBPF(t_file_open_by_handle),
	T_EBPF(t_file_truncate),
	T_EBPF(t_file_truncate_overlay),
	T_EBPF(t_bypass),
	T_EBPF(t_file_access),
	T_EBPF(t_file_access_with_file),
	T_EBPF(t_file_access_smoke),
	T_EBPF(t_file_access_owner),
	T_EBPF(t_file_access_names),
	T_EBPF(t_file_access_name_limits),
	T_EBPF(t_file_bypass),
	T_EBPF(t_file_access_classes),
	T_EBPF(t_file_access_paths),
	T_EBPF(t_file_access_inode_reuse),
	T_EBPF(t_file_access_retry),
	T_EBPF(t_file_access_reset),
	T_EBPF(t_memfd),
	T_EBPF(t_memfd_exec),
	T_EBPF(t_detached_mount_exec),
	T_EBPF(t_chroot_escape_exec),
	T_EBPF(t_container_mntns),
	T_EBPF(t_chroot_paths),
	T_EBPF(t_shmget),
	T_EBPF(t_memfd_stale_state),
	T_EBPF(t_mprotect),
	T_EBPF(t_mprotect_retry),
	T_EBPF(t_mprotect_file_identity),
	T_EBPF(t_shm_open),
	T_EBPF(t_tty_load),
	T_EBPF(t_tty),
	T_EBPF(t_sock_conn),
	T_EBPF(t_sock_conn_disconnect),
	T_EBPF(t_bpf_state_map),
	T_EBPF(t_dns),
	T_EBPF(t_dns6),
	T_EBPF(t_dns6_exthdrs),
	T_EBPF(t_dns_v4_on_v6),
	T_EBPF(t_dns_v4_from_v6),
	T_EBPF(t_dns_existing),
	T_EBPF(t_dns6_existing),
	T_EBPF(t_dns_existing_connect),
	T_EBPF(t_dns6_existing_connect),
	T_EBPF(t_cgroup_parse),
	T(t_process_container_cache),
	T(t_link_container_data),
	T(t_kube_container_attach),
	T(t_kube_pod_attach),
	T(t_fork_pid_reuse_cgroup),
	T(t_relations),
	T(t_relations_pid_reuse),
	T(t_relations_queued),
	T(t_relations_retained_event),
	T(t_relations_bound),
	T(t_relations_release),
	T(t_relations_ids),
	T(t_relations_entry_reuse),
	T(t_relations_off),
	T_EBPF(t_namespace),
	T_KPROBE(t_namespace),
	T_EBPF(t_cache_grace),
	T_KPROBE(t_cache_grace),
	T_EBPF(t_relations_orphan),
	T_KPROBE(t_relations_orphan),
	T_EBPF(t_relations_grace0),
	T_KPROBE(t_relations_grace0),
	T_EBPF(t_min_agg),
	T_KPROBE(t_min_agg),
	T_EBPF(t_set_agg_matrix),
	T_EBPF(t_stats),
	T_KPROBE(t_stats),
	T(t_backend_flags),
	T(t_nova_ruleset_validation),
	T(t_bpf_call_stack),
	T(t_bpf_telemetry),
	T(t_bpf_telemetry_retprobe),
	T(t_bpf_queue),
	T(t_bpf_event),
	T(t_pod_get),
	T(t_pod_create),
	T(t_pod_dump),
	T(t_container_dump),
	T(t_file_access_format),
	T(t_file_access_output),
	T(t_container_get),
	T(t_container_create),
	T(t_pod_remove),
	T(t_container_remove),
	T(t_hanson),
	T(t_hanson_escape),
	T(t_ecs_date),
	T(t_ecs_process_user),
	T(t_ecs_file_ids),
	T(t_ecs_file_paths),
	T(t_ecs_action),
	T_EBPF(t_rule_path),
	T_EBPF(t_rule_exec_change),
	T_EBPF(t_rule_path2),
	T_EBPF(t_rule_drop_batch),
	T_EBPF(t_rule_drop_all),
	T_EBPF(t_rule_poison),
	T_EBPF(t_rule_poison_existing),
	T_EBPF(t_rule_id),
	T_EBPF(t_rule_parser),
	T(t_rule_values),
	T(t_rule_tag),
	T(t_rule_tag_delivery),
	T(t_rule_tag_api),
	T(t_rule_scope),
	T_KPROBE(t_rule_container_kprobe),
	T(t_rule_pod_name),
	T(t_rule_container_image),
	T_EBPF(t_trusted_pid),
	T_EBPF(t_trusted_map_rdonly),
	T_EBPF(t_map_freeze),
	T_EBPF(t_bpf_load_fixture),
	T_NOVA(t_nova),		/* XXX temporary XXX */
	/* Last: after a suspend BOOTTIME stays ahead of MONOTONIC */
	T_EBPF(t_suspend),
	T_KPROBE(t_suspend),
	{ NULL,	NULL, 0, 0 }
};
#undef S
#undef T

static void
display_tests(void)
{
	const struct test	*t;

	for (t = all_tests; t->name != NULL; t++)
		printf("%s\n", t->name);

	exit(0);
}

static void
toggle_test(const char *name, int excluded)
{
	struct test	*t;
	int		 matches;

	matches = 0;
	for (t = all_tests; t->name != NULL; t++) {
		if (strcmp(t->name, name))
			continue;
		t->excluded = excluded;
		matches++;
	}

	if (!matches)
		errx(1, "no test named %s", name);
}

#define exclude_test(_n) toggle_test(_n, 1)
#define include_test(_n) toggle_test(_n, 0)

/*
 * Exclude each test of a comma separated list. CI passes the arguments on the
 * guest kernel command line, and old kernels panic past 32 init arguments, so
 * a long list must fit in one argument.
 */
static void
exclude_tests(const char *arg)
{
	char	*list, *name, *last;

	if ((list = strdup(arg)) == NULL)
		err(1, "strdup");
	for (name = strtok_r(list, ",", &last); name != NULL;
	     name = strtok_r(NULL, ",", &last)) {
		exclude_test(name);
	}
	free(list);
}

static int
run_test_doit(struct test *t, struct quark_queue_attr *qa)
{
	int			r, before_nfd, after_nfd;;
	struct quark_queue_attr qa_copy;

	/*
	 * Check for FD leaks
	 */
	before_nfd = num_open_fd();
	if (qa == NULL)
		qa = NULL;
	else {
		qa_copy = *qa;
		qa = &qa_copy;
	}
	r = t->func(t, qa);
	after_nfd = num_open_fd();
	if (before_nfd != after_nfd) {
		fprintf(stderr,
		    "FDLEAK DETECTED! %d opened descriptors, expected %d\n",
		    after_nfd, before_nfd);
		dump_open_fd(stderr);
		if (r == 0)
			r = 1;
	}

	return (r);
}
/*
 * A test runs as a subprocess to avoid contamination.
 */
static int
run_test(struct progress *progress, struct test *t, struct quark_queue_attr *qa)
{
	pid_t		 child;
	int		 status, x, linepos, be, r, tracefd;
	int		 child_stderr[2];
	FILE		*child_stream;
	char		*child_buf;
	size_t		 child_buflen;
	char		 buf[4096];
	ssize_t		 n;

	progress_print(progress);

	/*
	 * Figure out if this is ebpf or kprobe
	 */
	be = backend_of_attr(qa);

	linepos = printf("%s", t->name);
	if (be != -1)
		linepos += printf(" @ %s", backend_name(be));

	while (++linepos < status_linelen)
		putchar('.');

	fflush(stdout);

	if (noforkflag) {
		r = run_test_doit(t, qa);
		if (r == 0) {
			x = color(GREEN);
			printf("ok\n");
			color(x);
			progress_add(progress, GREEN);
		} else {
			x = color(RED);
			printf("failed\n");
			color(x);
			progress_add(progress, RED);
		}
		fflush(stdout);

		return (r);
	}

	if (tflag) {
		tracefd = open("/sys/kernel/tracing/trace_pipe",
		    O_RDONLY | O_NONBLOCK);
		if (tracefd == -1)
			warn("can't open trace_pipe");
	} else
		tracefd = -1;

	/*
	 * Create a pipe to save the child stderr, so we don't get crappy
	 * interleaved output with the parent.
	 */
	if (pipe(child_stderr) == -1)
		err(1, "pipe");

	/*
	 * Fork child and point its stderr to the pipe
	 */
	if ((child = fork()) == -1)
		err(1, "fork");
	else if (child == 0) {
		dup2(child_stderr[1], STDERR_FILENO);
		close(child_stderr[1]);
		close(child_stderr[0]);

		exit(run_test_doit(t, qa));
	}
	close(child_stderr[1]);

	/*
	 * Open a write stream to save child's stderr output
	 */
	child_buf = NULL;
	child_buflen = 0;
	child_stream = open_memstream(&child_buf, &child_buflen);
	if (child_stream == NULL)
		err(1, "open_memstream");

	/*
	 * Drain the pipe until EOF, meaning the child exited
	 */
	for (;;) {
		fd_set		rfds;
		struct timeval	tv;
		int		nfds;

		spin();
		tv.tv_sec = 0;
		tv.tv_usec = 100000; /* 100ms */

		FD_ZERO(&rfds);
		FD_SET(child_stderr[0], &rfds);
		if (tracefd != -1)
			FD_SET(tracefd, &rfds);

		nfds = child_stderr[0] > tracefd ?
		    child_stderr[0] + 1 : tracefd + 1;
		r = select(nfds, &rfds, NULL, NULL, &tv);
		if (r == -1 && (errno == EINTR))
			continue;
		else if (r == -1)
			err(1, "select");
		else if (r == 0)
			continue;

		if (tracefd != -1 && FD_ISSET(tracefd, &rfds)) {
			n = qread(tracefd, buf, sizeof(buf));
			/*
			 * Tracepipe is a bit special, EOF is just a marker of
			 * "no current data to be read", so we basically ignore
			 * it.
			 */
			if (n == -1 && errno != EAGAIN)
				err(1, "read tracepipe");
			else if (n > 0) {
				/* n is positive, move to the stream */
				if (fwrite(buf, 1, n, child_stream) != (size_t)n)
					err(1, "fwrite child_stream");
				if (ferror(child_stream))
					err(1, "ferror child_stream");
				if (feof(child_stream))
					errx(1, "feof child_stream");
			}
		}

		if (FD_ISSET(child_stderr[0], &rfds)) {
			n = qread(child_stderr[0], buf, sizeof(buf));
			if (n == -1)
				err(1, "read child_stderr[0]");
			else if (n == 0) {
				close(child_stderr[0]);
				break;
			}
			/* n is positive, move to the stream */
			if (fwrite(buf, 1, n, child_stream) != (size_t)n)
				err(1, "fwrite child_stream 2");
			if (ferror(child_stream))
				err(1, "ferror child_stream 2");
			if (feof(child_stream))
				errx(1, "feof child_stream 2");
		}
	}

	if (tracefd != -1) {
		/*
		 * Make sure to drain until we got it all
		 */
		while ((n = qread(tracefd, buf, sizeof(buf))) > 0) {
			if (fwrite(buf, 1, n, child_stream) != (size_t)n)
				err(1, "fwrite child_stream 3");
			if (ferror(child_stream))
				err(1, "ferror child_stream 3");
			if (feof(child_stream))
				errx(1, "feof child_stream 3");
		}
		if (n == -1 && errno != EAGAIN)
			warn("read tracefd");
		close(tracefd);
		tracefd = -1;
	}

	/*
	 * We only get here when we get an EOF from the child pipe, so it
	 * must have exited.
	 */
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");

	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		x = color(GREEN);
		printf("ok\n");
		color(x);
	} else {
		x = color(RED);
		printf("failed\n");
		color(x);
	}
	fflush(stdout);
	if (WIFSIGNALED(status))
		fprintf(stderr, "exited with signal %d (%s)\n",
		    WTERMSIG(status), strsignal(WTERMSIG(status)));
	else if (WCOREDUMP(status))
		fprintf(stderr, "core dumped\n");

	/*
	 * Children exited, close the stream and print it out.
	 */
	fclose(child_stream);
	n = qwrite(STDERR_FILENO, child_buf, child_buflen);
	if (n == -1)
		err(1, "qwrite");
	free(child_buf);
	child_buf = NULL;
	child_buflen = 0;

	if (WIFEXITED(status)) {
		progress_add(progress, WEXITSTATUS(status) == 0 ? GREEN : RED);
		return (WEXITSTATUS(status));
	}

	progress_add(progress, RED);

	return (-1);
}

static int
run_tests(int argc, char *argv[])
{
	struct test		*t;
	int			 failed, i;
	struct quark_queue_attr	 bpf_attr;
	struct quark_queue_attr	 kprobe_attr;
	struct quark_queue_attr	 nova_attr;
	struct quark_queue_attr	*attr;
	struct progress		 progress;

	quark_queue_default_attr(&bpf_attr);
	bpf_attr.flags &= ~(QQ_EBPF | QQ_KPROBE | QQ_NOVA);
	bpf_attr.flags |= QQ_EBPF | QQ_ENTRY_LEADER;
	if (Rflag)
		bpf_attr.flags |= QQ_MNTNS_PATHS;
	bpf_attr.hold_time = 100;
	bpf_attr.max_env = 32768;

	quark_queue_default_attr(&kprobe_attr);
	kprobe_attr.flags &= ~(QQ_EBPF | QQ_KPROBE | QQ_NOVA);
	kprobe_attr.flags |= QQ_KPROBE | QQ_ENTRY_LEADER;
	kprobe_attr.hold_time = 100;
	kprobe_attr.max_env = 32768;

	quark_queue_default_attr(&nova_attr);
	nova_attr.flags &= ~(QQ_EBPF | QQ_KPROBE | QQ_NOVA);
	nova_attr.flags |= QQ_NOVA | QQ_ENTRY_LEADER;
	nova_attr.hold_time = 100;
	nova_attr.max_env = 32768;

	bzero(&progress, sizeof(progress));
	failed = 0;

	/*
	 * If argc != 0, only consider specified tests.
	 */
	if (argc != 0) {
		for (t = all_tests; t->name != NULL; t++)
			t->excluded = 1;
		for (i = 0; i < argc; i++)
			for (t = all_tests; t->name != NULL; t++)
				if (!strcmp(t->name, argv[i]))
					include_test(t->name);
	}

	/*
	 * Maybe exclude tests depending on the backend
	 */
	for (t = all_tests; t->name != NULL; t++) {
		if ((t->backend == QQ_EBPF && !bflag) ||
		    (t->backend == QQ_KPROBE && !kflag) ||
		    (t->backend == QQ_NOVA && !nflag))
			t->excluded = 1;
	}

	for (t = all_tests; t->name != NULL; t++) {
		if (t->excluded)
			continue;
		progress.total++;
	}

	if (progress.total == 0)
		errx(1, "nothing to run");

	hide_cursor();
	for (t = all_tests; t->name != NULL; t++) {
		if (t->excluded)
			continue;
		if (t->backend == QQ_EBPF)
			attr = &bpf_attr;
		else if (t->backend == QQ_KPROBE)
			attr = &kprobe_attr;
		else if (t->backend == QQ_NOVA)
			attr = &nova_attr;
		else
			attr = NULL;
		if (run_test(&progress, t, attr) != 0)
			failed++;
	}
	progress_print(&progress);
	show_cursor();

	return (failed);
}

/*
 * Size the status line so the longest "name @ backend" still gets a few
 * dots before ok/failed.
 */
static void
status_linelen_init(void)
{
	struct test	*t;
	int		 len;

	for (t = all_tests; t->name != NULL; t++) {
		len = strlen(t->name);
		if (t->backend != 0)
			len += strlen(" @ ") + strlen(backend_name(t->backend));
		len += 4;	/* at least three dots */
		if (len > status_linelen)
			status_linelen = len;
	}
}

static void
sigint_handler(int sig)
{
	show_cursor();
	raise(sig);
}

int
main(int argc, char *argv[])
{
	int			 ch, failed, x;
	struct sigaction	 sigact;

	/* Private exec target for the same-PID file-access image test. */
	if (argc == 3 && !strcmp(argv[1], "--file-access-read")) {
		file_access_open(argv[2], O_RDONLY);
		return (0);
	}

	fancy_tty = probe_fancy_tty();
	in_valgrind = getenv("VALGRIND") != NULL;
	status_linelen_init();

	if (argc == 2 &&
	    (!strcmp(argv[1], "--help") ||
	    !strcmp(argv[1], "-help") ||
	    !strcmp(argv[1], "help")))
		display_man();

	while ((ch = getopt(argc, argv, "1bhKklnRtvVx:")) != -1) {
		switch (ch) {
		case '1':
			noforkflag = 1;
			break;
		case 'b':
			bflag = 1;
			break;
		case 'h':
			if (isatty(STDOUT_FILENO))
				display_man();
			else
				usage();
			break;	/* NOTREACHED */
		case 'K':
			if (setenv("QUARK_BPF_KPROBE", "1", 1) == -1)
				err(1, "setenv");
			break;
		case 'k':
			kflag = 1;
			break;
		case 'l':
			display_tests();
			break;	/* NOTREACHED */
		case 'n':
			nflag = 1;
			break;
		case 'R':
			Rflag = 1;
			break;
		case 't':
			tflag = 1;
			break;
		case 'v':
			quark_verbose++;
			break;
		case 'V':
			display_version();
			break;	/* NOTREACHED */
		case 'x':
			exclude_tests(optarg);
			break;
		default:
			usage();
		}
	}

	if (tflag && noforkflag)
		usage();

	/*
	 * Run bpf and kprobe by default, don't run nova
	 */
	if (!bflag && !kflag && !nflag)
		bflag = kflag = 1;

	argc -= optind;
	argv += optind;

	bzero(&sigact, sizeof(sigact));
	sigact.sa_flags = SA_RESTART | SA_RESETHAND;
	sigact.sa_handler = &sigint_handler;
	if (sigaction(SIGINT, &sigact, NULL) == -1)
		warn("sigaction");

	failed = run_tests(argc, argv);

	x = failed == 0 ? color(GREEN) : color(RED);
	printf("%d failures\n", failed);
	color(x);

	return (failed);
}
