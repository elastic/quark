// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <sys/resource.h>

#include <ctype.h>		/* is_digit(3) */
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/libbpf.h>

#include "quark.h"

ssize_t
qread(int fd, void *buf, size_t count)
{
	ssize_t n;

again:
	n = read(fd, buf, count);
	if (n == -1) {
		if (errno == EINTR)
			goto again;
		return (-1);
	}

	return (n);
}

int
qwrite(int fd, const void *buf, size_t count)
{
	ssize_t n;
	const char *p;

	for (p = buf; count != 0; p += n, count -= n) {
	again:
		n = write(fd, p, count);
		if (n == -1) {
			if (errno == EINTR)
				goto again;
			return (-1);
		} else if (n == 0)
			return (errno = EPIPE, -1);
	}

	return (0);
}

/*
 * Safer readlinkat(2), guarantees termination and returns the number of bytes
 * placed in buf (excluding NUL) so caller can check truncation, like strlcpy().
 * If the return value is >= bufsiz, truncation occurred.
 */
ssize_t
qreadlinkat(int dfd, const char *pathname, char *buf, size_t bufsiz)
{
	ssize_t n;

	if (bufsiz < 2)
		return (errno = EINVAL, -1);
	if ((n = readlinkat(dfd, pathname, buf, bufsiz - 1)) == -1)
		return (-1);
	buf[n] = 0;
	if ((size_t)n == (bufsiz - 1))
		n++;

	return (n);
}

/*
 * Like closefrom but can keep one fd open
 */
int
qclosefrom(int lowfd, int keep)
{
	int	i;
	long	highfd;

	highfd = sysconf(_SC_OPEN_MAX);
	if (highfd < 0 || highfd > INT_MAX)
		highfd = INT_MAX;

	for (i = lowfd; i < (int)highfd; i++) {
		if (i != keep)
			(void)close(i);
	}

	return (0);
}

int
isnumber(const char *s)
{
	for (; *s != 0; s++) {
		if (!isdigit(*s))
			return (0);
	}

	return (1);
}

/*
 * Reads a "single-lined" file. Returns size of the line excluding NUL and
 * excluding \n, guarantees termination on >= 0, truncates silently.
 */
ssize_t
readlineat(int dfd, const char *pathname, char *buf, size_t bufsiz)
{
	int	fd;
	ssize_t n;

	fd = openat(dfd, pathname, O_RDONLY);
	if (fd == -1)
		return (-1);
	n = qread(fd, buf, bufsiz);
	close(fd);
	if (n == -1)
		return (-1);
	else if (n == 0) {
		buf[0] = 0;
		return (0);
	}
	buf[n - 1] = 0;

	return (n - 1);
}

/*
 * Like a strtoull but with proper detection.
 */
int
strtou64(u64 *dst, const char *v, int base)
{
	char	*p;
	u64	 u;

	errno = 0;
	u = strtoull(v, &p, base);
	if (*p != 0 || (u == ULLONG_MAX && errno != 0))
		return (-1);

	*dst = u;

	return (0);
}

char *
find_line(FILE *f, const char *needle)
{
	char		*line, *found;
	size_t		 line_len;
	ssize_t		 n;
	long		 old_pos;

	old_pos = ftell(f);
	if (old_pos == -1)
		return (NULL);
	if (fseek(f, 0, SEEK_SET) == -1)
		return (NULL);
	line = NULL;
	line_len = 0;
	found = NULL;
	while ((n = getline(&line, &line_len, f)) != -1) {
		if (line[n - 1] == '\n')
			line[n - 1] = 0;
		if (strncmp(line, needle, strlen(needle)))
			continue;
		found = strdup(line);
		break;
	}
	free(line);
	(void)fseek(f, old_pos, SEEK_SET);

	return (found);
}

char *
find_line_p(const char *path, const char *needle)
{
	FILE	*f;
	char	*line;

	if ((f = fopen(path, "r")) == NULL)
		return (NULL);
	line = find_line(f, needle);
	fclose(f);

	return (line);
}

/*
 * Returns file content with a NUL appended, doesn't do stat so it works on
 * /proc, if total is non-null, size of read bytes is filled, not including the
 * appended NUL.
 */
char *
load_file_nostat(int fd, size_t *total)
{
	ssize_t		n, bufsize, copied;
	char		*buf, *nbuf;

	buf = NULL;
	bufsize = 0;
	copied = 0;
	for (; ;) {
		if (bufsize - copied == 0) {
			bufsize = bufsize == 0 ? 4096 : bufsize * 2;
			/* Grow with one extra for NUL */
			nbuf = realloc(buf, bufsize + 1);
			if (nbuf == NULL) {
				free(buf);
				return (NULL);
			}
			buf = nbuf;
		}
		n = qread(fd, buf + copied, bufsize - copied);
		if (n == -1) {
			free(buf);
			return (NULL);
		} else if (n == 0) {
			/* We allocate an extra byte to guarantee NUL space */
			buf[copied] = 0;
			break;
		}
		copied += n;
	}

	/* Signal an empty file with NULL */
	if (copied == 0) {
		free(buf);
		buf = NULL;
	}
	if (total != NULL)
		*total = copied;

	return (buf);
}

char *
load_file_path_nostat(const char *path, size_t *total)
{
	int	 fd;
	char	*buf;

	if ((fd = open(path, O_RDONLY)) == -1)
		return (NULL);

	buf = load_file_nostat(fd, total);
	close(fd);

	return (buf);
}

int
ipv6_supported(void)
{
	int	fd;
	int	enabled = 0;

	if ((fd = socket(AF_INET6, SOCK_STREAM, 0)) != -1) {
		enabled = 1;
		close(fd);
	}

	return (enabled);
}

/*
 * The warnings that the calling thread logs between qlog_keep(1) and
 * qlog_keep(0), joined by "; ", at any verbosity. quark_queue_open() keeps
 * its warnings for quark_last_error().
 */
static __thread char	qlog_errbuf[512];
static __thread int	qlog_keeping;

/*
 * Start keeping the warnings of the calling thread, from an empty buffer, or
 * stop keeping the warnings.
 */
void
qlog_keep(int on)
{
	if (on)
		qlog_errbuf[0] = 0;
	qlog_keeping = on;
}

const char *
quark_last_error(void)
{
	return (qlog_errbuf);
}

/*
 * The reason of a failure is logged last, after the warnings that were not
 * fatal, so the oldest warnings make room for a new one. The cleanup paths of
 * the open must not warn: a warning after the reason can push the reason out.
 */
static void
qlog_append(int do_errno, int saved_errno, const char *fmt, va_list ap)
{
	char	 msg[sizeof(qlog_errbuf)], *next;
	size_t	 len;

	if (vsnprintf(msg, sizeof(msg), fmt, ap) < 0)
		return;
	if (do_errno) {
		len = strlen(msg);
		/* %m, as strerror() isn't thread safe on older glibc */
		errno = saved_errno;
		(void)snprintf(msg + len, sizeof(msg) - len, ": %m");
	}
	len = strlen(qlog_errbuf);
	while (len != 0 && len + 2 + strlen(msg) >= sizeof(qlog_errbuf)) {
		if ((next = strstr(qlog_errbuf, "; ")) == NULL) {
			len = 0;
			break;
		}
		next += 2;
		len -= next - qlog_errbuf;
		memmove(qlog_errbuf, next, len + 1);
	}
	qlog_errbuf[len] = 0;
	if (len != 0)
		strlcat(qlog_errbuf, "; ", sizeof(qlog_errbuf));
	strlcat(qlog_errbuf, msg, sizeof(qlog_errbuf));
}

void
qlog_func(int pri, int do_errno, const char *func, int lineno,
    const char *fmt, ...)
{
	va_list		 ap;
	char		*nfmt;
	int		 keep, saved_errno;

	keep = pri <= QUARK_VL_WARN && qlog_keeping;
	if (!keep && pri > quark_verbose)
		return;

	saved_errno = errno;

	if (keep) {
		va_start(ap, fmt);
		qlog_append(do_errno, saved_errno, fmt, ap);
		va_end(ap);
		errno = saved_errno;
		if (pri > quark_verbose)
			return;
	}

	va_start(ap, fmt);

	/* best effort in out of mem situations */
	if (asprintf(&nfmt, "%s:%d: %s", func, lineno, fmt) == -1) {
		fprintf(stderr, "%s: %s:%d: ",
		    program_invocation_short_name, func, lineno);
		vfprintf(stderr, fmt, ap);
		if (do_errno)
			fprintf(stderr, ": %s", strerror(saved_errno));
		fprintf(stderr, "\n");
	} else {
		if (do_errno) {
			errno = saved_errno;
			vwarn(nfmt, ap);
		} else
			vwarnx(nfmt, ap);
		free(nfmt);
	}

	va_end(ap);
	errno = saved_errno;
}

const char *
safe_basename(const char *path)
{
	const char	*p;

	p = strrchr(path, '/');

	if (p != NULL && p[1] != 0)
		return (p + 1);

	return (NULL);
}

/*
 * The distance between two clocks, hi minus lo, in nanoseconds.
 * hi MUST be ahead of lo (e.g. as for CLOCK_REALTIME and CLOCK_BOOTTIME,
 * CLOCK_BOOTTIME and CLOCK_MONOTONIC). The lo clock is read first so
 * that hi-lo can only increase even if the process gets preempted
 * between the clock reads. This allows to take the smallest of three
 * samples as the best one.
 * Returns zero on failure and also returns zero if hi is behind lo.
 */
u64
clock_diff(clockid_t hi, clockid_t lo)
{
	struct timespec	h, l;
	s64		best, diff;

	best = INT64_MAX;
	for (int i = 0; i < 3; i++) {
		if (clock_gettime(lo, &l) == -1 ||
		    clock_gettime(hi, &h) == -1)
			return (0);
		diff = (s64)TS_TO_NS(h) - (s64)TS_TO_NS(l);
		/* diff is guaranteed not to exceed INT64_MAX */
		if (diff < best)
			best = diff;
	}
	/* Should never happen except if we get passed lo ahead of hi */
	if (best <= 0)
		return (0);

	return ((u64)best);
}

/*
 * SipHash-2-4 with a 128 bit output, after the reference implementation of
 * Aumasson and Bernstein. Only used to make ids: the key, the boot id, isn't
 * secret.
 */
#define SIP_ROTL(_x, _b)	(((_x) << (_b)) | ((_x) >> (64 - (_b))))
#define SIP_ROUND(_v) do {						\
	_v[0] += _v[1]; _v[1] = SIP_ROTL(_v[1], 13); _v[1] ^= _v[0];	\
	_v[0] = SIP_ROTL(_v[0], 32);					\
	_v[2] += _v[3]; _v[3] = SIP_ROTL(_v[3], 16); _v[3] ^= _v[2];	\
	_v[0] += _v[3]; _v[3] = SIP_ROTL(_v[3], 21); _v[3] ^= _v[0];	\
	_v[2] += _v[1]; _v[1] = SIP_ROTL(_v[1], 17); _v[1] ^= _v[2];	\
	_v[2] = SIP_ROTL(_v[2], 32);					\
} while (0)

void
siphash128(const u8 key[16], const void *msg, size_t len, u8 out[16])
{
	const u8	*p = msg;
	u64		 v[4], k0, k1, m;
	size_t		 i;

	memcpy(&k0, key, 8);
	memcpy(&k1, key + 8, 8);
	k0 = le64toh(k0);
	k1 = le64toh(k1);
	v[0] = 0x736f6d6570736575ULL ^ k0;
	v[1] = 0x646f72616e646f6dULL ^ k1 ^ 0xee;
	v[2] = 0x6c7967656e657261ULL ^ k0;
	v[3] = 0x7465646279746573ULL ^ k1;

	for (; len - (p - (const u8 *)msg) >= 8; p += 8) {
		memcpy(&m, p, 8);
		m = le64toh(m);
		v[3] ^= m;
		SIP_ROUND(v);
		SIP_ROUND(v);
		v[0] ^= m;
	}
	/* The last word has the tail and the length in its top byte */
	m = (u64)len << 56;
	for (i = 0; p + i < (const u8 *)msg + len; i++)
		m |= (u64)p[i] << (8 * i);
	v[3] ^= m;
	SIP_ROUND(v);
	SIP_ROUND(v);
	v[0] ^= m;

	v[2] ^= 0xee;
	for (i = 0; i < 4; i++)
		SIP_ROUND(v);
	m = htole64(v[0] ^ v[1] ^ v[2] ^ v[3]);
	memcpy(out, &m, 8);
	v[1] ^= 0xdd;
	for (i = 0; i < 4; i++)
		SIP_ROUND(v);
	m = htole64(v[0] ^ v[1] ^ v[2] ^ v[3]);
	memcpy(out + 8, &m, 8);
}

/*
 * Map libbpf logs into quark_verbose.
 * fmt has a newline, we have to prepend program_invocatin_short_name, so we
 * can't use vwarn, as it prepends itself and adds a newline.
 */
static int
libbpf_print_fn(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	int	 pri;
	char	*nfmt;

	if (level == LIBBPF_WARN || level == LIBBPF_INFO)
		pri = QUARK_VL_WARN;
	else if (level == LIBBPF_DEBUG)
		pri = QUARK_VL_DEBUG;
	else
		pri = QUARK_VL_WARN; /* fallback in case they add something new */

	if (pri > quark_verbose)
		return (0);

	/* best effort in out of mem situations */
	if (asprintf(&nfmt, "%s: %s", program_invocation_short_name, fmt) == -1)
		vfprintf(stderr, fmt, ap);
	else {
		vfprintf(stderr, nfmt, ap);
		free(nfmt);
	}

	return (0);
}

void
setup_libbpf_logs(void)
{
	libbpf_set_print(libbpf_print_fn);
}
