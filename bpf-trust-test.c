// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2026 Elastic NV */

#include <linux/version.h>
#include <assert.h>
#include <err.h>
#include "quark.h"
#include "quark-test.h"

/* Keep the CentOS 7 build working with headers older than userfaultfd. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 3, 0)
#include <linux/bpf.h>
#include <linux/userfaultfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Pass the child's userfaultfd and faulting address to the queue consumer. */
static void
send_fault(int socket, int fd, u64 address)
{
	char control[CMSG_SPACE(sizeof(fd))] = {0};
	struct iovec iov = { &address, sizeof(address) };
	struct msghdr message = {0};
	struct cmsghdr *cmsg;

	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);
	cmsg = CMSG_FIRSTHDR(&message);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
	assert(sendmsg(socket, &message, 0) == sizeof(address));
}

static int
receive_fault(int socket, u64 *address)
{
	char control[CMSG_SPACE(sizeof(int))] = {0};
	struct iovec iov = { address, sizeof(*address) };
	struct msghdr message = {0};
	struct cmsghdr *cmsg;
	int fd;

	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);
	assert(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == sizeof(*address));
	assert(!(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC)));
	cmsg = CMSG_FIRSTHDR(&message);
	assert(cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS);
	assert(cmsg->cmsg_len == CMSG_LEN(sizeof(fd)));
	memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	return (fd);
}

static void
faulting_load(int socket, size_t pagesize)
{
	struct uffdio_api api = { .api = UFFD_API };
	struct uffdio_register registration = {0};
	union bpf_attr attr = {0};
	void *page;
	int uffd, fd;
	char ready;

	assert(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
	uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
	assert(uffd >= 0 && ioctl(uffd, UFFDIO_API, &api) == 0);
	page = mmap(NULL, pagesize, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(page != MAP_FAILED);
	registration.range.start = (u64)(uintptr_t)page;
	registration.range.len = pagesize;
	registration.mode = UFFDIO_REGISTER_MODE_MISSING;
	assert(ioctl(uffd, UFFDIO_REGISTER, &registration) == 0);
	send_fault(socket, uffd, registration.range.start);
	assert(qread(socket, &ready, 1) == 1);
	attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	attr.insn_cnt = 2;
	attr.insns = (u64)(uintptr_t)page;
	attr.license = (u64)(uintptr_t)"GPL";
	/* The instruction copy faults after the operation-entry trust snapshot. */
	fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	assert(fd >= 0);
	close(fd);
	close(uffd);
	close(socket);
	_exit(0);
}

int
t_bpf_trust_change(const struct test *t, struct quark_queue_attr *qa)
{
	const struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	struct quark_queue qq;
	struct uffd_msg fault;
	struct uffdio_copy copy = {0};
	struct pollfd pollfd;
	struct timespec start, now;
	const struct quark_event *event;
	void *page;
	size_t pagesize = (size_t)sysconf(_SC_PAGESIZE);
	u64 address;
	pid_t child;
	int sockets[2], uffd, status, trusted, seen;

	if (getenv("VALGRIND") != NULL) {
		warnx("skipping userfaultfd fixture under valgrind");
		return (0);
	}
	uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
	if (uffd == -1 && (errno == ENOSYS || errno == EPERM)) {
		warnx("userfaultfd unavailable; skipping trust-change test");
		return (0);
	}
	assert(uffd >= 0);
	close(uffd);
	page = mmap(NULL, pagesize, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(page != MAP_FAILED);
	memcpy(page, insns, sizeof(insns));
	qa->flags |= QQ_BPF;
	qa->hold_time = 10;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	for (trusted = 0; trusted < 2; trusted++) {
		assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0);
		assert((child = fork()) != -1);
		if (child == 0) {
			close(sockets[0]);
			faulting_load(sockets[1], pagesize);
		}
		close(sockets[1]);
		uffd = receive_fault(sockets[0], &address);
		assert(quark_queue_trusted_pid_reset(&qq) == 0);
		if (trusted)
			assert(quark_queue_trusted_pid_add(&qq, (u32)child) == 0);
		assert(qwrite(sockets[0], "x", 1) == 0);
		pollfd = (struct pollfd){ .fd = uffd, .events = POLLIN };
		assert(poll(&pollfd, 1, 5000) == 1 && (pollfd.revents & POLLIN));
		assert(qread(uffd, &fault, sizeof(fault)) == sizeof(fault));
		assert(fault.event == UFFD_EVENT_PAGEFAULT);
		assert(fault.arg.pagefault.address >= address &&
		    fault.arg.pagefault.address < address + pagesize);
		/* Change trust while the LOAD call is stopped inside the kernel. */
		if (trusted)
			assert(quark_queue_trusted_pid_reset(&qq) == 0);
		else
			assert(quark_queue_trusted_pid_add(&qq, (u32)child) == 0);
		copy.src = (u64)(uintptr_t)page;
		copy.dst = address;
		copy.len = pagesize;
		assert(ioctl(uffd, UFFDIO_COPY, &copy) == 0);
		assert(waitpid(child, &status, 0) == child);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		close(uffd);
		close(sockets[0]);
		seen = 0;
		assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
		for (;;) {
			assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
			if (TS_TO_NS(now) - TS_TO_NS(start) >= NS_PER_S / 2)
				break;
			event = quark_queue_get_event(&qq);
			if (event == NULL) {
				assert(quark_queue_block(&qq) == 0);
				continue;
			}
			if ((event->events & QUARK_EV_BPF) && event->bpf.tgid == (u32)child) {
				assert(event->bpf.cmd == BPF_PROG_LOAD && event->bpf.ret >= 0);
				seen++;
			}
		}
		assert(seen == (trusted ? 0 : 1));
	}
	quark_queue_close(&qq);
	assert(munmap(page, pagesize) == 0);
	return (0);
}
#else
int
t_bpf_trust_change(const struct test *t, struct quark_queue_attr *qa)
{
	warnx("userfaultfd headers unavailable; skipping trust-change test");
	return (0);
}
#endif
