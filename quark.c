// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>

#include <netpacket/packet.h>

#include <netinet/ether.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <arpa/inet.h>

#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <poll.h>
#include <pwd.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include <bpf/libbpf.h>

/* libbpf names types from 1.0 on, an older SYSLIB one gets numbers */
#if LIBBPF_MAJOR_VERSION >= 1
#define bpf_prog_type_name(_t)		libbpf_bpf_prog_type_str(_t)
#define bpf_attach_type_name(_t)	libbpf_bpf_attach_type_str(_t)
#else
#define bpf_prog_type_name(_t)		((const char *)NULL)
#define bpf_attach_type_name(_t)	((const char *)NULL)
#endif

#include "quark.h"
#include "file_access.h"
#include "rule_fields.h"

#define AGE(_ts, _now) 		((_ts) > (_now) ? 0 : (_now) - (_ts))

static int	raw_event_by_time_cmp(struct raw_event *, struct raw_event *);
static int	raw_event_by_pidtime_cmp(struct raw_event *, struct raw_event *);
static int	process_by_pid_cmp(struct quark_process *, struct quark_process *);
static int	socket_by_src_dst_cmp(struct quark_socket *, struct quark_socket *);
static int	container_by_id_cmp(struct quark_container *, struct quark_container *);
static int	pod_by_uid_cmp(struct quark_pod *, struct quark_pod *);
static int	label_node_cmp(struct label_node *, struct label_node *);
static int	quark_passwd_cmp(struct quark_passwd *, struct quark_passwd *);
static int	quark_group_cmp(struct quark_group *, struct quark_group *);

static void	process_cache_delete(struct quark_queue *, struct quark_process *);
static int	process_collect(struct quark_queue *, struct quark_process *);
static void	socket_cache_delete(struct quark_queue *, struct quark_socket *);
static int	pod_delete(struct quark_queue *, struct quark_pod *);
static void	container_delete(struct quark_queue *, struct quark_container *);
static int	sproc_stat(struct quark_process *, int);

/* For debugging */
int	quark_verbose;

RB_PROTOTYPE(process_by_pid, quark_process,
    entry_by_pid, process_by_pid_cmp);
RB_GENERATE(process_by_pid, quark_process,
    entry_by_pid, process_by_pid_cmp);

RB_PROTOTYPE(socket_by_src_dst, quark_socket,
    entry_by_src_dst, socket_by_src_dst_cmp);
RB_GENERATE(socket_by_src_dst, quark_socket,
    entry_by_src_dst, socket_by_src_dst_cmp);

RB_PROTOTYPE(raw_event_by_time, raw_event,
    entry_by_time, raw_event_by_time_cmp);
RB_GENERATE(raw_event_by_time, raw_event,
    entry_by_time, raw_event_by_time_cmp);

RB_PROTOTYPE(raw_event_by_pidtime, raw_event,
    entry_by_pidtime, raw_event_by_pidtime_cmp);
RB_GENERATE(raw_event_by_pidtime, raw_event,
    entry_by_pidtime, raw_event_by_pidtime_cmp);

RB_PROTOTYPE(container_by_id, quark_container,
    entry_qkube, container_by_id_cmp);
RB_GENERATE(container_by_id, quark_container,
    entry_qkube, container_by_id_cmp);
RB_PROTOTYPE(pod_containers, quark_container,
    entry_pod, container_by_id_cmp);
RB_GENERATE(pod_containers, quark_container,
    entry_pod, container_by_id_cmp);

RB_PROTOTYPE(pod_by_uid, quark_pod, entry_by_uid, pod_by_uid_cmp);
RB_GENERATE(pod_by_uid, quark_pod, entry_by_uid, pod_by_uid_cmp);

RB_PROTOTYPE(label_tree, label_node, entry, label_node_cmp);
RB_GENERATE(label_tree, label_node, entry, label_node_cmp);

RB_PROTOTYPE(passwd_by_uid, quark_passwd, entry, quark_passwd_cmp);
RB_GENERATE(passwd_by_uid, quark_passwd, entry, quark_passwd_cmp);

RB_PROTOTYPE(group_by_gid, quark_group, entry, quark_group_cmp);
RB_GENERATE(group_by_gid, quark_group, entry, quark_group_cmp);

/*
 * hz is shared by every queue in the process, set once by quark_init().
 * Access only through the atomic helpers below.
 */
struct quark {
	unsigned int	hz;
} quark;

static inline unsigned int
quark_hz(void)
{
	return (__atomic_load_n(&quark.hz, __ATOMIC_RELAXED));
}

static inline void
quark_hz_set(unsigned int hz)
{
	__atomic_store_n(&quark.hz, hz, __ATOMIC_RELAXED);
}

/*
 * The boottime epoch: the wallclock time of boot in nanoseconds since
 * the Unix epoch. Adding it to a time-since-boot yields wallclock.
 * It is the distance between CLOCK_REALTIME and CLOCK_BOOTTIME, the same
 * value the kernel exports as btime in /proc/stat, in nanoseconds.
 *
 * Sampling costs a few clock reads, which execute in nanoseconds (VDSO).
 * However, on kernels before 5.3 one of the clock reads (CLOCK_BOOTTIME)
 * is a syscall, so it is throttled to once per BOOTTIME_RESAMPLE_NS:
 * the common path is a CLOCK_MONOTONIC_COARSE read and an atomic load,
 * both cheap enough to call per event as they resolve in nanoseconds.
 *
 * A sample is only adopted when it strays more than BOOTTIME_HYSTERESIS_NS
 * from the previously adopted one: only an actual clock step moves the
 * epoch that much and anything below is sampling noise that would jitter
 * conversions from call to call. This gives callers a stable value they may
 * cache while converting a batch of events. Can be called from any thread
 * without synchronization.
 */
#define BOOTTIME_RESAMPLE_NS	MS_TO_NS(10)
#define BOOTTIME_HYSTERESIS_NS	MS_TO_NS(10)

u64
quark_get_boottime(void)
{
	static u64	adopted, sampled;
	struct timespec	ts;
	u64		old, new, now;

	old = __atomic_load_n(&adopted, __ATOMIC_RELAXED);
	if (clock_gettime(CLOCK_MONOTONIC_COARSE, &ts) == -1)
		/* Should never happen */
		return (old);
	now = TS_TO_NS(ts);
	/* Check if enough time has passed from previous sampling */
	if (old != 0 &&
		now - __atomic_load_n(&sampled, __ATOMIC_RELAXED) <
	    BOOTTIME_RESAMPLE_NS)
		return (old);
	__atomic_store_n(&sampled, now, __ATOMIC_RELAXED);

	if ((new = clock_diff(CLOCK_REALTIME, CLOCK_BOOTTIME)) == 0)
		/* Should never happen */
		return (old);
	/*
	 * Concurrent callers converge on a single value: store only happens
	 * if adopted still holds the snapshot this thread compared against (old).
	 * If anyone else got there first, no store takes place and we return
	 * the updated -by another thread- value (first concurrent writer wins).
	 */
	if (llabs((s64)(new - old)) > (s64)BOOTTIME_HYSTERESIS_NS &&
	    __atomic_compare_exchange_n(&adopted, &old, new, 0,
	    __ATOMIC_RELAXED, __ATOMIC_RELAXED))
		old = new;

	return (old);
}

struct raw_event *
raw_event_alloc(int type)
{
	struct raw_event *raw;

	if ((raw = calloc(1, sizeof(*raw))) == NULL)
		return (NULL);

	raw->type = type;
	TAILQ_INIT(&raw->agg_queue);

	switch (raw->type) {
	case RAW_WAKE_UP_NEW_TASK: /* FALLTHROUGH */
	case RAW_EXIT_THREAD:	   /* FALLTHROUGH */
	case RAW_ID_CHANGE:	   /* FALLTHROUGH */
	case RAW_GETPID:
		raw->task.exit_code = -1;
		break;
	case RAW_EXEC:		/* nada */
	case RAW_EXEC_CONNECTOR:/* nada */
	case RAW_COMM:		/* nada */
	case RAW_SOCK_CONN:	/* nada */
	case RAW_PACKET:	/* caller allocates */
	case RAW_FILE:		/* caller allocates */
	case RAW_PTRACE:	/* nada */
	case RAW_MPROTECT:	/* nada */
	case RAW_BPF:		/* nada */
	case RAW_MODULE_LOAD:	/* caller allocates */
	case RAW_SHM:		/* caller allocates */
	case RAW_TTY:		/* caller allocates */
	case RAW_FILE_ACCESS:	/* caller allocates */
		break;
	default:
		qwarnx("unhandled raw_type %d", raw->type);
		free(raw);
		return (NULL);
	}

	return (raw);
}

void
raw_event_free(struct raw_event *raw)
{
	struct raw_event	*aux;
	struct raw_task		*task;

	task = NULL;
	switch (raw->type) {
	case RAW_WAKE_UP_NEW_TASK: /* FALLTHROUGH */
	case RAW_EXIT_THREAD:	   /* FALLTHROUGH */
	case RAW_ID_CHANGE:	   /* FALLTHROUGH */
	case RAW_GETPID:
		task = &raw->task;
		break;
	case RAW_EXEC:
		free(raw->exec.filename);
		free(raw->exec.ext.args);
		task = &raw->exec.ext.task;
		break;
	case RAW_EXEC_CONNECTOR:
		free(raw->exec_connector.args);
		task = &raw->exec_connector.task;
		break;
	case RAW_COMM:		/* nada */
	case RAW_SOCK_CONN:	/* nada */
	case RAW_PTRACE:	/* nada */
		break;
	case RAW_MPROTECT:
		free(raw->mprotect.quark_mprotect.path);
		break;
	case RAW_BPF:		/* nada */
		break;
	case RAW_PACKET:
		free(raw->packet.quark_packet);
		break;
	case RAW_FILE:
		free(raw->file.quark_file);
		break;
	case RAW_MODULE_LOAD: {
		struct quark_module_load *qml;

		qml = raw->module_load.quark_module_load;
		if (qml == NULL)
			break;
		free(qml->name);
		free(qml->version);
		free(qml->src_version);
		free(qml);
		break;
	}
	case RAW_SHM:
		if (raw->shm.quark_shm != NULL) {
			free(raw->shm.quark_shm->path);
			free(raw->shm.quark_shm);
		}
		break;
	case RAW_TTY:
		free(raw->tty.quark_tty);
		break;
	case RAW_FILE_ACCESS:
		free(raw->file_access.quark_file_access);
		break;
	default:
		qwarnx("unhandled raw_type %d", raw->type);
		break;
	}

	if (task != NULL) {
		free(task->cwd);
		free(task->cgroup);
		free(task->env);
	}

	while ((aux = TAILQ_FIRST(&raw->agg_queue)) != NULL) {
		TAILQ_REMOVE(&raw->agg_queue, aux, agg_entry);
		raw_event_free(aux);
	}

	free(raw);
}

static int
raw_event_by_time_cmp(struct raw_event *a, struct raw_event *b)
{
	if (a->time < b->time)
		return (-1);
	else
		return (a->time > b->time);
}

static int
raw_event_by_pidtime_cmp(struct raw_event *a, struct raw_event *b)
{
	if (a->pid < b->pid)
		return (-1);
	else if (a->pid > b->pid)
		return (1);

	if (a->time < b->time)
		return (-1);
	else
		return (a->time > b->time);
}

static inline u64
now64(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_BOOTTIME, &ts) == -1)
		return (0);

	return (TS_TO_NS(ts));
}

static inline u64
raw_event_age(struct raw_event *raw, u64 now)
{
	return AGE(raw->time, now);
}

/*
 * Target age is the duration in ns of how long should we hold the event in the
 * tree before processing it. It's a function of the number of items in the tree
 * and its maximum capacity:
 * from [0; 10%]    -> 1000ms
 * from [90%; 100%] -> 0ms
 * from (10%; 90%)  -> linear from 1000ms -> 100ms
 */
static u64
raw_event_target_age(struct quark_queue *qq)
{
	int	v;

	if (qq->length < (qq->max_length / 10))
		v = qq->hold_time;
	else if (qq->length < ((qq->max_length / 10) * 9)) {
		if (qq->max_length > qq->hold_time)
			v = qq->hold_time -
			    (qq->length / (qq->max_length / qq->hold_time)) + 1;
		else
			v = qq->hold_time -
			    (qq->length * (qq->hold_time / qq->max_length)) + 1;

		if (unlikely(v < 0))
			v = 0;
	} else
		v = 0;

	return ((u64)MS_TO_NS(v));
}

static inline int
raw_event_expired(struct quark_queue *qq, struct raw_event *raw, u64 now)
{
	u64	target;

	target = raw_event_target_age(qq);
	return (raw_event_age(raw, now) >= target);
}

/*
 * Insert without a colision, cheat on the timestamp in case we do. NOTE: since
 * we bump "time" here, we shouldn't copy "time" before it sits in the tree.
 */
int
raw_event_insert(struct quark_queue *qq, struct raw_event *raw)
{
	struct raw_event	*col, *exec, *conn;
	int			 attempts = 1000;

	/*
	 * Link it first by time
	 */
	do {
		col = RB_INSERT(raw_event_by_time, &qq->raw_event_by_time, raw);
		if (likely(col == NULL))
			break;

		/*
		 * We managed to get a collision on the TSC, this happens!
		 * We just bump time by one until we can insert it.
		 */
		raw->time++;
	} while (--attempts > 0);

	if (unlikely(col != NULL)) {
		qwarnx("raw_event_by_time consecutive collisions, "
		    "this is a bug, dropping event");

		return (-1);
	}

	/*
	 * Link it in the combined tree, we accept no collisions here as the
	 * above case already saves us, but trust nothing.
	 */
	col = RB_INSERT(raw_event_by_pidtime, &qq->raw_event_by_pidtime, raw);
	if (unlikely(col != NULL)) {
		qwarnx("collision on pidtime tree, this is a bug, "
		    "dropping event");
		RB_REMOVE(raw_event_by_time, &qq->raw_event_by_time, raw);

		return (-1);
	}

	/*
	 * KPROBE reports an exec as two events: a RAW_EXEC, which has only
	 * the filename, followed by a RAW_EXEC_CONNECTOR, which has the task
	 * and so the start time of the process. The start time is how we
	 * tell apart two processes that had the same pid so we copy it from
	 * the connector into its exec.
	 *
	 * The kernel emits the two back to back but we don't always read them in
	 * that order: each CPU has its own ring, and if the process changes
	 * CPU between the two events, the connector can be read first. We look for
	 * the pair on either insertion order.
	 */
	exec = conn = raw;
	if (raw->type == RAW_EXEC_CONNECTOR)
		exec = RB_PREV(raw_event_by_pidtime, &qq->raw_event_by_pidtime,
		    raw);
	else if (raw->type == RAW_EXEC)
		conn = RB_NEXT(raw_event_by_pidtime, &qq->raw_event_by_pidtime,
		    raw);
	if (exec != NULL && conn != NULL && exec->pid == conn->pid &&
	    exec->type == RAW_EXEC && conn->type == RAW_EXEC_CONNECTOR &&
	    (exec->exec.flags & RAW_EXEC_F_EXT) == 0)
		exec->exec.start_boottime = conn->exec_connector.task.start_boottime;

	/* if (qq->min == NULL || raw_event_by_time_cmp(raw, qq->min) == -1) */
	/* 	qq->min = raw; */
	qq->length++;
	qq->stats.insertions++;

	return (0);
}

static void
raw_event_remove(struct quark_queue *qq, struct raw_event *raw)
{
	RB_REMOVE(raw_event_by_time, &qq->raw_event_by_time, raw);
	RB_REMOVE(raw_event_by_pidtime, &qq->raw_event_by_pidtime, raw);
	/* if (qq->min == raw) qq->min = NULL */
	qq->length--;
	qq->stats.removals++;
}

static int
tty_type(int major, int minor)
{
	if (major >= 136 && major <= 143)
		return (QUARK_TTY_PTS);

	if (major == 4) {
		if (minor <= 63)
			return (QUARK_TTY_CONSOLE);
		else if (minor <= 255)
			return (QUARK_TTY_TTY);
	}

	return (QUARK_TTY_UNKNOWN);
}

static void
event_storage_clear(struct quark_queue *qq)
{
	qq->event_storage.events = 0;
	qq->event_storage.time = 0;
	qq->event_storage.tags = 0;
	qq->event_storage.process = NULL;
	qq->event_storage.socket = NULL;
	free(qq->event_storage.packet);
	qq->event_storage.packet = NULL;
	free(qq->event_storage.file);
	qq->event_storage.file = NULL;
	bzero(&qq->event_storage.ptrace, sizeof(qq->event_storage.ptrace));
	free(qq->event_storage.mprotect.path);
	bzero(&qq->event_storage.mprotect, sizeof(qq->event_storage.mprotect));
	bzero(&qq->event_storage.bpf, sizeof(qq->event_storage.bpf));
	if (qq->event_storage.module_load != NULL) {
		free(qq->event_storage.module_load->name);
		free(qq->event_storage.module_load->version);
		free(qq->event_storage.module_load->src_version);
		free(qq->event_storage.module_load);
		qq->event_storage.module_load = NULL;
	}
	if (qq->event_storage.shm != NULL) {
		free(qq->event_storage.shm->path);
		free(qq->event_storage.shm);
		qq->event_storage.shm = NULL;
	}

	if (qq->event_storage.tty != NULL) {
		struct quark_tty *current;
		struct quark_tty *next = qq->event_storage.tty->next;
		while (next != NULL) {
			current = next;
			next = current->next;
			free(current);
		}
	}
	free(qq->event_storage.tty);
	qq->event_storage.tty = NULL;
	free(qq->event_storage.file_access);
	qq->event_storage.file_access = NULL;
	qq->event_storage.id_change = 0;
}

/* Exited processes have their own queue, see gc_collect() */
static struct gc_queue *
gc_queue(struct quark_queue *qq, enum gc_type type)
{
	return (type == GC_PROCESS ? &qq->process_gc : &qq->event_gc);
}

static void
gc_mark(struct quark_queue *qq, struct gc_link *gc, enum gc_type type)
{
	/* Already marked, bail */
	if (gc->gc_time)
		return;

	gc->gc_time = now64();
	gc->gc_type = type;
	TAILQ_INSERT_TAIL(gc_queue(qq, type), gc, gc_entry);
}

static void
gc_unlink(struct quark_queue *qq, struct gc_link *gc)
{
	if (gc->gc_time) {
		TAILQ_REMOVE(gc_queue(qq, gc->gc_type), gc, gc_entry);
		gc->gc_time = 0;
	}
}

static int
gc_collect(struct quark_queue *qq)
{
	struct gc_link		*gc;
	struct quark_process	*qp;
	struct raw_event	*min;
	u64			 now;
	int			 n;

	now = now64();
	min = RB_MIN(raw_event_by_time, &qq->raw_event_by_time);
	n = 0;
	/*
	 * With QQ_RELATIONS, an exited process isn't freed while events from
	 * before its exit are still queued: one of them, as the fork of a
	 * child, might still have to find it by pid. The queue is in exit
	 * order, so the processes that exited after it wait too. Sockets, pods
	 * and containers are in another queue and don't wait.
	 */
	while ((gc = TAILQ_FIRST(&qq->process_gc)) != NULL) {
		qp = (struct quark_process *)gc;
		if (AGE(gc->gc_time, now) < qq->cache_grace_time ||
		    (min != NULL && min->time <= qp->gc_until))
			break;
		/* A retained process is counted later, when it's freed */
		n += process_collect(qq, qp);
	}
	while ((gc = TAILQ_FIRST(&qq->event_gc)) != NULL) {
		if (AGE(gc->gc_time, now) < qq->cache_grace_time)
			break;
		switch (gc->gc_type) {
		case GC_SOCKET:
			socket_cache_delete(qq, (struct quark_socket *)gc);
			break;
		case GC_POD:
			/* Containers freed with the pod count as collected too */
			n += pod_delete(qq, (struct quark_pod *)gc);
			break;
		case GC_CONTAINER:
			container_delete(qq, (struct quark_container *)gc);
			break;
		default:
			qwarnx("invalid gc_type %d, will leak", gc->gc_type);
			gc_unlink(qq, gc);
		}
		n++;
	}

	qq->stats.garbage_collections += n;

	return (n);
}

static void
process_free(struct quark_process *qp)
{
	free(qp->exe);
	free(qp->cwd);
	free(qp->cmdline);
	free(qp->cgroup);
	free(qp->container_id);
	free(qp->env);
	free(qp);
}

static struct quark_process *
process_cache_get(struct quark_queue *qq, int pid, int alloc)
{
	struct quark_process	 key;
	struct quark_process	*qp;

	key.pid = pid;
	qp = RB_FIND(process_by_pid, &qq->process_by_pid, &key);
	if (qp != NULL)
		return (qp);

	if (!alloc) {
		errno = ESRCH;
		return (NULL);
	}

	qp = calloc(1, sizeof(*qp));
	if (qp == NULL)
		return (NULL);
	qp->pid = pid;
	if (RB_INSERT(process_by_pid, &qq->process_by_pid, qp) != NULL) {
		qwarnx("collision, this is a bug");
		process_free(qp);
		return (NULL);
	}

	return (qp);
}

static void
process_cache_inherit(struct quark_queue *qq, struct quark_process *qp, int ppid)
{
	struct quark_process	*parent;

	if ((parent = process_cache_get(qq, ppid, 0)) == NULL)
		return;

	/* Poison tag always propagates down */
	qp->poison_tag = parent->poison_tag;

	/* Ignore QUARK_F_PROC? as we always have it all on fork */

	strlcpy(qp->comm, parent->comm, sizeof(qp->comm));
	if (parent->exe != NULL) {
		free(qp->exe);
		qp->exe = strdup(parent->exe);
	}
	/* Do we really want CMDLINE? */
	if (parent->cmdline != NULL) {
		free(qp->cmdline);
		qp->cmdline_len = 0;
		qp->cmdline = malloc(parent->cmdline_len);
		if (qp->cmdline != NULL) {
			memcpy(qp->cmdline, parent->cmdline, parent->cmdline_len);
			qp->cmdline_len = parent->cmdline_len;
		}
	}
}

static void
process_unlink_container(struct quark_process *qp)
{
	if (qp->container == NULL)
		return;
	TAILQ_REMOVE(&qp->container->processes, qp, entry_container);
	qp->container = NULL;
}

/*
 * Queue an exited process to be freed after its grace time. With QQ_RELATIONS
 * it also waits for the events queued before its exit, see gc_collect().
 */
static void
process_gc_mark(struct quark_queue *qq, struct quark_process *qp)
{
	qp->gc_until = (qq->flags & QQ_RELATIONS) ? qp->exit_time_event : 0;
	gc_mark(qq, &qp->gc, GC_PROCESS);
}

/*
 * Drop a pointer to qp. The last one frees qp at once if it's retained, even if
 * queued events might still need it. One case: a setsid aggregated into an
 * earlier event of its process drops the old session leader before the fork of
 * a child from before the setsid is processed, the child then has it unknown.
 */
static void
process_unref(struct quark_queue *qq, struct quark_process *qp)
{
	if (--qp->refcnt != 0 || !qp->retained)
		return;
	qq->stats.garbage_collections++;
	process_cache_delete(qq, qp);
}

/*
 * Point the relation rel of qp to target and keep the reference counts. A
 * process can be its own leader, a pointer to itself isn't counted, as it would
 * keep the process from ever being freed.
 */
static void
process_relate(struct quark_queue *qq, struct quark_process *qp,
    struct quark_process **rel, struct quark_process *target)
{
	struct quark_process	*old;

	if ((old = *rel) == target)
		return;
	if (target != NULL && target != qp)
		target->refcnt++;
	*rel = target;
	if (old != NULL && old != qp)
		process_unref(qq, old);
}

static void
process_unrelate(struct quark_queue *qq, struct quark_process *qp)
{
	process_relate(qq, qp, &qp->parent, NULL);
	process_relate(qq, qp, &qp->group_leader, NULL);
	process_relate(qq, qp, &qp->session_leader, NULL);
	process_relate(qq, qp, &qp->entry_leader, NULL);
}

/*
 * Find the leader of a group or session id for qp. A new process, or one still
 * in the same group or session, takes the leader of its parent if the parent
 * has the same id, as a leader that exited might no longer be found by pid. A
 * process that moved to another group looks the leader up by pid: the group of
 * the parent with that id might be gone and the id reused.
 */
static struct quark_process *
process_leader(struct quark_queue *qq, struct quark_process *qp, u32 id,
    u32 cur_id, u32 parent_id, struct quark_process *parent_leader)
{
	if (id == qp->pid)
		return (qp);
	if (id == parent_id && parent_leader != NULL &&
	    (cur_id == 0 || cur_id == id))
		return (parent_leader);

	return (process_cache_get(qq, id, 0));
}

/*
 * Set the parent, group and session ids of qp. With QQ_RELATIONS, also point to
 * the processes they name, again only when an id changed or the process wasn't
 * found before.
 */
static void
process_set_ids(struct quark_queue *qq, struct quark_process *qp,
    u32 ppid, u32 pgid, u32 sid)
{
	struct quark_process	*parent;

	if ((qq->flags & QQ_RELATIONS) == 0) {
		qp->proc_ppid = ppid;
		qp->proc_pgid = pgid;
		qp->proc_sid = sid;
		return;
	}
	if (qp->parent == NULL || qp->proc_ppid != ppid) {
		parent = process_cache_get(qq, ppid, 0);
		/*
		 * A parent not found before, looked up again by the same ppid,
		 * might have exited and its pid been reused since. A parent
		 * always started before its child, so a process that started
		 * after the child isn't the parent. Allow 10 ms for start times
		 * read from /proc, which are rounded down to a clock tick of at
		 * most that. A new ppid isn't checked, the kernel reports the
		 * parent as of this event, and on older kernels, as 3.10, the
		 * kprobe start times are in seconds and don't compare with the
		 * ones from /proc.
		 */
		if (parent != NULL && ppid == qp->proc_ppid &&
		    qp->proc_time_boot != 0 &&
		    parent->proc_time_boot > qp->proc_time_boot + MS_TO_NS(10))
			parent = NULL;
		process_relate(qq, qp, &qp->parent, parent);
	}
	parent = qp->parent;
	if (qp->group_leader == NULL || qp->proc_pgid != pgid)
		process_relate(qq, qp, &qp->group_leader,
		    process_leader(qq, qp, pgid, qp->proc_pgid,
		    parent != NULL ? parent->proc_pgid : 0,
		    parent != NULL ? parent->group_leader : NULL));
	if (qp->session_leader == NULL || qp->proc_sid != sid)
		process_relate(qq, qp, &qp->session_leader,
		    process_leader(qq, qp, sid, qp->proc_sid,
		    parent != NULL ? parent->proc_sid : 0,
		    parent != NULL ? parent->session_leader : NULL));
	qp->proc_ppid = ppid;
	qp->proc_pgid = pgid;
	qp->proc_sid = sid;
}

static void
process_cache_delete(struct quark_queue *qq, struct quark_process *qp)
{
	struct gc_link	*gc;

	gc = &qp->gc;
	/* Not in the tree if another process took its pid, or if retained */
	if (RB_FIND(process_by_pid, &qq->process_by_pid, qp) == qp)
		RB_REMOVE(process_by_pid, &qq->process_by_pid, qp);
	process_unlink_container(qp);
	gc_unlink(qq, gc);
	process_unrelate(qq, qp);
	if (qp->retained)
		qq->stats.retained_processes--;
	process_free(qp);
}

/*
 * Keep an exited process past its grace time, as other processes still point to
 * it, until the last pointer goes. It leaves the pid tree, so lookups and
 * events by pid no longer find it. Its env is freed, nothing reads the env of a
 * related process.
 */
static void
process_retain(struct quark_queue *qq, struct quark_process *qp)
{
	if (RB_FIND(process_by_pid, &qq->process_by_pid, qp) == qp)
		RB_REMOVE(process_by_pid, &qq->process_by_pid, qp);
	gc_unlink(qq, &qp->gc);
	qp->retained = 1;
	qq->stats.retained_processes++;
	free(qp->env);
	qp->env = NULL;
	qp->env_len = 0;
}

/*
 * Free an exited process at the end of its grace time. If other processes still
 * point to it, retain it instead, until the last pointer goes. A retained
 * process drops its own pointers, nothing reads them, so it never keeps other
 * processes in memory. Queue close calls it for every process. Returns 1 if
 * freed.
 */
static int
process_collect(struct quark_queue *qq, struct quark_process *qp)
{
	if (qp->refcnt == 0) {
		process_cache_delete(qq, qp);
		return (1);
	}
	process_retain(qq, qp);
	process_unrelate(qq, qp);

	return (0);
}

static int
process_by_pid_cmp(struct quark_process *a, struct quark_process *b)
{
	if (a->pid < b->pid)
		return (-1);
	else if (a->pid > b->pid)
		return (1);

	return (0);
}

/*
 * entity_id is a short id for a process. It is the same whether we learned
 * about the process from an event or from /proc, and is globally unique, if
 * the system boot id can be parsed. It is a hash of the pid and start time,
 * keyed with the boot id, see entity_key_init(). /proc only has the start time
 * in clock ticks (usually 1/100 of a second), while events have nanoseconds,
 * so we round down to ticks the same way the kernel does for /proc.
 */
static void
process_entity_id(struct quark_queue *qq, struct quark_process *qp)
{
	u32		pid32_le;
	u64		ticks_le;
	u8		msg[sizeof(pid32_le) + sizeof(ticks_le)], digest[16];
	unsigned int	hz;

	/* No proc_time_boot, bail */
	if ((qp->flags & QUARK_F_PROC) == 0)
		return;
	/* Already computed, bail */
	if (qp->proc_entity_id[0] != 0)
		return;
	/* No hz to divide by, bail */
	if ((hz = quark_hz()) == 0)
		return;

	pid32_le = htole32(qp->pid);
	ticks_le = htole64(qp->proc_time_boot / (NS_PER_S / hz));

	memcpy(msg, &pid32_le, sizeof(pid32_le));
	memcpy(msg + sizeof(pid32_le), &ticks_le, sizeof(ticks_le));
	siphash128(qq->entity_key, msg, sizeof(msg), digest);
	if (qb64_ntop(digest, 12, qp->proc_entity_id,
	    sizeof(qp->proc_entity_id)) == -1)
		qp->proc_entity_id[0] = 0;
}

/*
 * Parses the boot id into the 16 byte key that process_entity_id() hashes with.
 * The boot id is a random UUID the kernel makes on each boot, read from
 * /proc/sys/kernel/random/boot_id. Using it as the key makes ids differ across
 * hosts and boots. If it can't be read or parsed the key is zero, and ids
 * are only unique within this host and boot.
 */
static void
entity_key_init(struct quark_queue *qq)
{
	const char	*p;
	unsigned int	 byte;
	size_t		 n;

	n = 0;
	for (p = qq->sysinfo.boot_id; p != NULL && *p != 0; p += 2) {
		if (*p == '-')
			p++;
		if (n == sizeof(qq->entity_key) ||
		    !isxdigit((unsigned char)p[0]) ||
		    !isxdigit((unsigned char)p[1]) ||
		    sscanf(p, "%2x", &byte) != 1)
			break;
		qq->entity_key[n++] = byte;
	}
	if (n != sizeof(qq->entity_key) || *p != 0) {
		qwarnx("no boot id, entity_id is only unique within this boot");
		bzero(qq->entity_key, sizeof(qq->entity_key));
	}
}

/*
 * Socket stuff
 */

static struct quark_socket *
socket_cache_lookup(struct quark_queue *qq,
    struct quark_sockaddr *local, struct quark_sockaddr *remote)
{
	struct quark_socket	 key;
	struct quark_socket	*qsk;

	if ((local->af != AF_INET && local->af != AF_INET6) ||
	    (remote->af != AF_INET && remote->af != AF_INET6) ||
	    (local->af != remote->af))
		return (errno = EINVAL, NULL);

	key.local = *local;
	key.remote = *remote;
	qsk = RB_FIND(socket_by_src_dst, &qq->socket_by_src_dst, &key);
	if (qsk == NULL)
		errno = ESRCH;

	return (qsk);
}

static struct quark_socket *
socket_alloc_and_insert(struct quark_queue *qq, struct quark_sockaddr *local,
    struct quark_sockaddr *remote, enum sock_conn conn, u64 received, u64 sent,
    u32 pid_origin, u64 est_time)
{
	struct quark_socket *qsk, *col;

	qsk = calloc(1, sizeof(*qsk));
	if (qsk == NULL)
		return (NULL);
	qsk->local = *local;
	qsk->remote = *remote;
	qsk->pid_origin = qsk->pid_last_use = pid_origin;
	qsk->established_time = est_time;
	qsk->conn_origin = conn;
	qsk->bytes_received = received;
	qsk->bytes_sent = sent;

	col = RB_INSERT(socket_by_src_dst, &qq->socket_by_src_dst, qsk);
	if (col) {
		qwarnx("socket collision, this is a bug");
		free(qsk);
		qsk = NULL;
	}

	return (qsk);
}

static void
socket_cache_delete(struct quark_queue *qq, struct quark_socket *qsk)
{
	RB_REMOVE(socket_by_src_dst, &qq->socket_by_src_dst, qsk);
	gc_unlink(qq, &qsk->gc);
	free(qsk);
}

static int
socket_by_src_dst_cmp(struct quark_socket *a, struct quark_socket *b)
{
	size_t	cmplen;
	int	r;

	if (a->remote.port < b->remote.port)
		return (-1);
	else if (a->remote.port > b->remote.port)
		return (1);

	if (a->local.port < b->local.port)
		return (-1);
	else if (a->local.port > b->local.port)
		return (1);

	if (a->remote.af < b->remote.af)
		return (-1);
	else if (a->remote.af > b->remote.af)
		return (1);

	if (a->local.af < b->local.af)
		return (-1);
	else if (a->local.af > b->local.af)
		return (1);

	cmplen = a->remote.af == AF_INET ? 4 : 16;
	r = memcmp(&a->remote.u, &b->remote.u, cmplen);
	if (r != 0)
		return (r);

	cmplen = a->local.af == AF_INET ? 4 : 16;
	r = memcmp(&a->local.u, &b->local.u, cmplen);

	return (r);
}

const struct quark_socket *
quark_socket_lookup(struct quark_queue *qq,
    struct quark_sockaddr *local, struct quark_sockaddr *remote)
{
	return (socket_cache_lookup(qq, local, remote));
}

void
quark_socket_iter_init(struct quark_socket_iter *qi, struct quark_queue *qq)
{
	qi->qq = qq;
	qi->qsk = RB_MIN(socket_by_src_dst, &qq->socket_by_src_dst);
}

const struct quark_socket *
quark_socket_iter_next(struct quark_socket_iter *qi)
{
	const struct quark_socket	*qsk;

	qsk = qi->qsk;
	if (qi->qsk != NULL)
		qi->qsk = RB_NEXT(socket_by_src_dst,
		    &qi->qq->socket_by_src_dst, qi->qsk);

	return (qsk);
}

/*
 * Kubernetes things
 */
static struct label_node *
label_lookup(struct label_tree *labels, char *key_string)
{
	struct label_node	key, *k;

	key.key = key_string;
	k = RB_FIND(label_tree, labels, &key);
	if (k == NULL)
		errno = ESRCH;

	return (k);
}

static void
label_delete(struct label_tree *labels, struct label_node *node)
{
	RB_REMOVE(label_tree, labels, node);
	free(node->key);
	free(node->value);
	free(node);
}

static int
label_node_cmp(struct label_node *a, struct label_node *b)
{
	return (strcmp(a->key, b->key));
}

static int
container_by_id_cmp(struct quark_container *a, struct quark_container *b)
{
	return (strcmp(a->container_id, b->container_id));
}

/*
 * Container ids come with a "<runtime>://" prefix from kubernetes. We only
 * keep the bare id and remember the runtime. Returns the bare id and sets
 * *runtime to a static string, "unknown" if there is no prefix or its scheme
 * isn't known. Any "<scheme>://" prefix is stripped.
 */
static const char *
container_id_split(const char *id, const char **runtime)
{
	static const struct {
		const char	*scheme;
		size_t		 len;
		const char	*runtime;
	} schemes[] = {
		{ "docker://",		9,	"docker" },
		{ "cri-o://",		8,	"cri-o" },
		{ "containerd://",	13,	"containerd" },
	};
	const char	*sep;
	size_t		 i;

	*runtime = "unknown";
	if ((sep = strstr(id, "://")) == NULL)
		return (id);
	for (i = 0; i < nitems(schemes); i++) {
		if (!strncmp(id, schemes[i].scheme, schemes[i].len)) {
			*runtime = schemes[i].runtime;
			break;
		}
	}
	do {
		id = sep+3;
	} while ((sep = strstr(id, "://")) != NULL);
	
	return id;
}

static void
container_delete(struct quark_queue *qq, struct quark_container *container)
{
	struct quark_pod	*pod   = container->pod;
	struct quark_process	*qp;

	if (container->linked_by_id) {
		container_by_id_RB_REMOVE(&qq->container_by_id, container);
		container->linked_by_id = 0;
	}
	if (container->linked_by_pod) {
		pod_containers_RB_REMOVE(&pod->containers, container);
		container->linked_by_pod = 0;
	}
	gc_unlink(qq, &container->gc);
	while ((qp = TAILQ_FIRST(&container->processes)) != NULL)
		process_unlink_container(qp);

	free(container->container_id);
	free(container->name);
	free(container->image);
	free(container->image_id);
	free(container->image_name);
	free(container->image_full_name);
	free(container->image_tag);
	free(container->image_hash);
	free(container);
}

static struct quark_container *
container_lookup(struct quark_queue *qq, const char *container_id)
{
	struct quark_container	 key, *k;
	const char		*runtime;

	key.container_id = (char *)container_id_split(container_id, &runtime);
	k = RB_FIND(container_by_id, &qq->container_by_id, &key);
	if (k == NULL)
		errno = ESRCH;

	return (k);
}

static int
pod_by_uid_cmp(struct quark_pod *a, struct quark_pod *b)
{
	return (strcmp(a->uid, b->uid));
}

static struct quark_pod *
pod_lookup_by_uid(struct quark_queue *qq, char *uid)
{
	struct quark_pod	 key, *k;

	key.uid = uid;
	k = RB_FIND(pod_by_uid, &qq->pod_by_uid, &key);
	if (k == NULL)
		errno = ESRCH;

	return (k);
}

static int
pod_insert(struct quark_queue *qq, struct quark_pod *pod)
{
	struct quark_pod	*col;

	if (pod->linked) {
		qwarnx("pod already linked!");
		return (-1);
	}

	col = RB_INSERT(pod_by_uid, &qq->pod_by_uid, pod);
	if (unlikely(col != NULL))
		return (errno = EEXIST, -1);

	pod->linked = 1;

	return (0);
}

/*
 * Free a pod and every container still attached to it. Returns the number of
 * containers freed.
 */
static int
pod_delete(struct quark_queue *qq, struct quark_pod *pod)
{
	struct quark_container	*container;
	struct label_node	*node;
	int			 n;

	if (pod->linked) {
		RB_REMOVE(pod_by_uid, &qq->pod_by_uid, pod);
		pod->linked = 0;
	}
	gc_unlink(qq, &pod->gc);

	while ((node = RB_ROOT(&pod->labels)) != NULL)
		label_delete(&pod->labels, node);
	/*
	 * Now we have to tear down every container from this pod.
	 * Must keep in mind that a container can already be in the gc queue, in
	 * that case we will "steal" it and delete ourselves here with
	 * everything else.
	 */
	n = 0;
	while ((container = RB_ROOT(&pod->containers)) != NULL) {
		if (container->pod != pod) {
			qwarnx("BUG: corrupted pod<>container, leaking data");
			return (n);
		}
		container_delete(qq, container);
		n++;
	}

	free(pod->name);
	free(pod->ns);
	free(pod->uid);
	free(pod->phase);
	free(pod);

	return (n);
}

static void
debug_json(cJSON *json)
{
	char *debug;

	debug = cJSON_Print(json);
	fprintf(stderr, "printing cJSON\n%s\n", debug);
	free(debug);
}

/*
 * Split the image name and tag from the image, and the hash from the image
 * id. A container with a part from quark_container_set_image() keeps its
 * parts and gets only the hash. On error the container is unchanged.
 */
static int
demux_image(struct quark_container *container)
{
	const char	*tag, *tag_base, *hash;
	char		*name_copy = NULL, *tag_copy = NULL, *hash_copy = NULL;
	/*
	 * "image": "registry.k8s.io/e2e-test-images/agnhost:2.39",
	 *                                 image_name^       ^tag
	 * "imageID": "docker-pullable://registry.k8s.io/e2e-test-images/agnhost@sha256:7e8bdd271312fd25fc5ff5a8f04727be84044eb3d7d8d03611972a6752e2e11e",
	 */
	if (container->image_name == NULL &&
	    container->image_full_name == NULL &&
	    container->image_tag == NULL &&
	    (tag_base = safe_basename(container->image)) != NULL &&
	    (tag = strchr(tag_base, ':')) != NULL &&
	    tag[1] != 0) {
		name_copy = strndup(tag_base, tag - tag_base);
		if (name_copy == NULL)
			goto fail;
		tag++;		/* skip : */
		tag_copy = strdup(tag);
		if (tag_copy == NULL)
			goto fail;
	}

	if ((hash = safe_basename(container->image_id)) != NULL &&
	    (hash = strchr(hash, '@')) != NULL &&
	    hash[1] != 0) {
		hash++;		/* skip @ */
		hash_copy = strdup(hash);
		if (hash_copy == NULL)
			goto fail;
	}

	if (name_copy != NULL) {
		container->image_name = name_copy;
		container->image_tag = tag_copy;
	}
	if (hash_copy != NULL) {
		free(container->image_hash);
		container->image_hash = hash_copy;
	}

	return (0);
fail:
	free(name_copy);
	free(tag_copy);

	return (errno = ENOMEM, -1);
}

/*
 * Look up spec.containers[name].securityContext.privileged. Returns QUARK_PRIV_UNKNOWN if the
 * container isn't in the spec, an absent field is the kubernetes default: false.
 */
static int
spec_privileged(cJSON *containers, const char *name)
{
#define GET cJSON_GetObjectItemCaseSensitive
	cJSON	*c, *n;

	cJSON_ArrayForEach(c, containers) {
		n = GET(c, "name");
		if (!cJSON_IsString(n) || strcmp(n->valuestring, name))
			continue;
		return (cJSON_IsTrue(GET(GET(c, "securityContext"),
		    "privileged")) ? QUARK_PRIV_YES : QUARK_PRIV_NO);
	}

	return (QUARK_PRIV_UNKNOWN);
#undef GET
}

static int
kube_handle_container(struct quark_queue *qq, struct quark_pod *pod,
    cJSON *containers, cJSON *container_json)
{
#define GET cJSON_GetObjectItemCaseSensitive
	cJSON			*name, *image, *imageID, *state;
	cJSON			*waiting, *running, *terminated;
	cJSON			*containerID;
	struct quark_container	*container;

	name	    = GET(container_json, "name");
	image	    = GET(container_json, "image");
	imageID     = GET(container_json, "imageID");
	state	    = GET(container_json, "state");
	waiting	    = GET(state, "waiting");
	running	    = GET(state, "running");
	terminated  = GET(state, "terminated");
	containerID = GET(container_json, "containerID");

	/*
	 * When we're waiting there's no containerID yet, so suppress it
	 */
	if (waiting != NULL && containerID == NULL)
		return (0);
	if (!cJSON_IsString(name)) {
		qwarnx("bad container name, ignoring");
		return (-1);
	}
	if (!cJSON_IsString(image)) {
		qwarnx("bad image name, ignoring");
		return (-1);
	}
	if (!cJSON_IsString(imageID)) {
		qwarnx("bad imageID, ignoring");
		return (-1);
	}
	if (!cJSON_IsObject(state)) {
		qwarnx("bad container state, ignoring");
		return (-1);
	}
	if (!cJSON_IsString(containerID)) {
		qwarnx("bad containerID, ignoring");
		return (-1);
	}
	if (waiting == NULL && running == NULL && terminated == NULL) {
		qwarnx("unknown container state, ignoring");
		return (-1);
	}
	/*
	 * The container may already exist: from an earlier update of this
	 * pod, or created by a library user through quark_container_create(3)
	 * before any pod is seen. We call quark_container_get() to return
	 * the existing object and attach it to the pod, if it has none.
	 * This means that both potential write paths (kube-talker and API user)
	 * end up sharing one container. We only update what the earlier writer
	 * left unset (first writer wins for set fields), and never delete
	 * an object that another writer may already have processes linked to.
	 */
	container = quark_container_get(qq, containerID->valuestring,
	    pod != NULL ? pod->uid : NULL);
	if (container == NULL) {
		if (errno == EEXIST)
			qwarnx("container %s already belongs to another pod",
			    containerID->valuestring);
		return (-1);
	}
	if (container->name == NULL &&
	    (container->name = strdup(name->valuestring)) == NULL)
		return (-1);
	if (container->image == NULL &&
	    (container->image = strdup(image->valuestring)) == NULL)
		return (-1);
	if (container->privileged == QUARK_PRIV_UNKNOWN)
		container->privileged = spec_privileged(containers,
		    name->valuestring);
	if (container->image_id == NULL) {
		container->image_id = strdup(imageID->valuestring);
		if (container->image_id == NULL)
			return (-1);
		/*
		 * Roll back on failure so that the next pod update can retry
		 * the full image demux instead of leaving it half done.
		 * demux_image() changes nothing on failure.
		 */
		if (demux_image(container) == -1) {
			free(container->image_id);
			container->image_id = NULL;
			return (-1);
		}
	}

	return (0);
#undef GET
}

int
kube_handle_pod(struct quark_queue *qq, cJSON *json)
{
#define GET cJSON_GetObjectItemCaseSensitive
	struct quark_pod	*pod;
	cJSON			*metadata, *name, *namespace, *uid, *labels;
	cJSON			*spec, *containers, *status, *phase;
	cJSON			*deletionTimestamp, *containerStatuses, *label;
	cJSON			*container_json, *podIPs, *ipobj, *ip;
	char			*tmp;
	int			 ip_found;
	struct label_node	*node, *node_aux;

	metadata	  = GET(json, "metadata");
	name		  = GET(metadata, "name");
	namespace	  = GET(metadata, "namespace");
	uid		  = GET(metadata, "uid");
	deletionTimestamp = GET(metadata, "deletionTimestamp");
	labels		  = GET(metadata, "labels");
	spec		  = GET(json, "spec");
	containers	  = GET(spec, "containers");
	status		  = GET(json, "status");
	phase		  = GET(status, "phase");
	containerStatuses = GET(status, "containerStatuses");
	podIPs		  = GET(status, "podIPs");

	if (!cJSON_IsObject(metadata)) {
		qwarnx("bad metadata");
		return (-1);
	}
	if (!cJSON_IsString(name)) {
		qwarnx("bad name");
		return (-1);
	}
	if (!cJSON_IsString(namespace)) {
		qwarnx("bad namespace");
		return (-1);
	}
	if (!cJSON_IsString(uid)) {
		qwarnx("bad uid");
		return (-1);
	}
	if (!cJSON_IsObject(spec)) {
		qwarnx("bad spec");
		return (-1);
	}
	if (!cJSON_IsArray(containers)) {
		qwarnx("bad containers");
		return (-1);
	}
	if (!cJSON_IsObject(status)) {
		qwarnx("bad status");
		return (-1);
	}
	if (!cJSON_IsString(phase)) {
		qwarnx("bad phase");
		return (-1);
	}

	pod = pod_lookup_by_uid(qq, uid->valuestring);

	/*
	 * Check for a deletion, these may happen without a filled
	 * containerStatuses.
	 */
	if (deletionTimestamp != NULL) {
		if (!cJSON_IsString(deletionTimestamp)) {
			qwarnx("bad deletionTimestamp");
			return (-1);
		}
		/* Still hasn't Succeeded, bail */
		if (strcmp(phase->valuestring, "Succeeded"))
			return (0);
		/*
		 * Idempotent, an already removed or unknown pod is fine.
		 */
		(void)quark_pod_remove(qq, uid->valuestring);

		return (0);
	}

	/*
	 * Updates and creation need containerStatuses, that's where
	 * containerID is.
	 */
	if (containerStatuses == NULL)
		return (0);
	if (!cJSON_IsArray(containerStatuses)) {
		qwarnx("bad containerStatuses");
		return (-1);
	}

	if (pod == NULL) {
		if (0)
			debug_json(json);
		pod = quark_pod_create(qq, uid->valuestring,
		    name->valuestring, namespace->valuestring, NULL);
		if (pod == NULL)
			return (-1);
	}

	/*
	 * The pod may have been created by a library user through
	 * quark_pod_create(3) with name or namespace unset. Fill in only
	 * what is missing, as kube_handle_container() does for containers.
	 * On failure the field stays unset and the next update retries.
	 */
	if (pod->name == NULL)
		pod->name = strdup(name->valuestring);
	if (pod->ns == NULL)
		pod->ns = strdup(namespace->valuestring);

	/* Mutable data */
	if ((tmp = strdup(phase->valuestring)) != NULL) {
		free(pod->phase);
		pod->phase = tmp;
	}

	/*
	 * Build addresses, the specification says there is at most only one ip
	 * for each address family, so consider only the first two we find.
	 */
	ip_found = 0;
	cJSON_ArrayForEach(ipobj, podIPs) {
		struct quark_sockaddr qsk;

		if (ip_found == 2)
			break;
		ip = GET(ipobj, "ip");
		if (!cJSON_IsString(ip))
			continue;
		bzero(&qsk, sizeof(qsk));
		if (inet_pton(AF_INET, ip->valuestring, &qsk.u) == 1) {
			qsk.af = AF_INET;
			pod->addr4 = qsk;
			strlcpy(pod->addr4_a, ip->valuestring, sizeof(pod->addr4_a));
			ip_found++;
			continue;
		}
		bzero(&qsk, sizeof(qsk));
		if (inet_pton(AF_INET6, ip->valuestring, &qsk.u) == 1) {
			qsk.af = AF_INET6;
			pod->addr6 = qsk;
			strlcpy(pod->addr6_a, ip->valuestring, sizeof(pod->addr6_a));
			ip_found++;
			continue;
		}
	}

	/*
	 * Build labels, old labels start as unseen, and, as we loop mark the
	 * seen ones, possibly update its value and add new ones, in the end,
	 * loop again, prune all unseen ones and unmark seen.
	 */
	cJSON_ArrayForEach(label, labels) {
		char	*k, *v;

		if (!cJSON_IsString(label)) {
			qwarnx("bad label");
			continue;
		}
		k = label->string;
		v = label->valuestring;

		node = label_lookup(&pod->labels, k);
		if (node != NULL) {
			node->seen = 1;
			if (!strcmp(node->value, v))
				continue;
			if ((tmp = strdup(v)) == NULL)
				continue;
			free(node->value);
			node->value = tmp;
		} else {
			if ((node = calloc(1, sizeof(*node))) == NULL)
				continue;
			node->seen = 1;
			if ((node->key = strdup(k)) == NULL) {
				free(node);
				continue;
			}
			if ((node->value = strdup(v)) == NULL) {
				free(node->key);
				free(node);
				continue;
			}
			/* Impossible, we just looked up */
			if (RB_INSERT(label_tree, &pod->labels, node) != NULL) {
				free(node->key);
				free(node->value);
				free(node);
				continue;
			}
		}
	}
	RB_FOREACH_SAFE(node, label_tree, &pod->labels, node_aux) {
		if (node->seen) {
			node->seen = 0;
			continue;
		}
		label_delete(&pod->labels, node);
	}

	/*
	 * Build containers
	 */
	cJSON_ArrayForEach(container_json, containerStatuses) {
		if (kube_handle_container(qq, pod, containers, container_json) == -1)
			qwarnx("kube_handle_containers failed");
	}

	return (0);
#undef GET
}

/*
 * gce://elastic-security-dev/us-east1-b/gke-demo-quark-cluster-default-pool-725cecaa-05m5"
 *  ^provider   ^project
 */
static void
parse_provider_id(struct quark_kube_node *node, const char *provider_id)
{
	const char	*sep, *project_end;

	if ((sep = strstr(provider_id, "://")) == NULL)
		return;
	node->provider = strndup(provider_id, sep - provider_id);
	if (node->provider && !strcmp(node->provider, "gce"))
		node->provider[2] = 'p';
	sep += 3;
	if ((project_end = strchr(sep, '/')) == NULL)
		return;
	node->project = strndup(sep, project_end - sep);
}

static int
kube_handle_node(struct quark_queue *qq, cJSON *json)
{
#define GET cJSON_GetObjectItemCaseSensitive
	struct quark_kube_node	*node = &qq->qkube->node;
	cJSON			*metadata, *name, *uid;
	cJSON			*labels, *zone, *region;	/* optionals */
	cJSON			*spec, *providerID;		/* optionals */

	metadata = GET(json, "metadata");
	name	 = GET(metadata, "name");
	uid	 = GET(metadata, "uid");
	labels	 = GET(metadata, "labels");
	spec	 = GET(json, "spec");

	if (!cJSON_IsObject(metadata)) {
		qwarnx("bad metadata");
		return (-1);
	}
	if (!cJSON_IsString(name)) {
		qwarnx("bad name");
		return (-1);
	}
	if (!cJSON_IsString(uid)) {
		qwarnx("bad uid");
		return (-1);
	}

	/*
	 * Ignore updates
	 */
	if (node->name != NULL)
		return (0);

	/*
	 * First message
	 */
	node->name = strdup(name->valuestring);
	node->uid = strdup(uid->valuestring);
	if (node->name == NULL || node->uid == NULL) {
		free(node->name);
		free(node->uid);
		node->name = NULL;
		node->uid = NULL;
		return (-1);
	}

	/*
	 * Optional values
	 */
	zone = GET(labels, "topology.kubernetes.io/zone");
	/* try old zone key */
	if (!cJSON_IsString(zone))
		zone = GET(labels, "failure-domain.beta.kubernetes.io/zone");
	region = GET(labels, "topology.kubernetes.io/region");
	/* try old region key */
	if (!cJSON_IsString(region))
		region = GET(labels, "failure-domain.beta.kubernetes.io/region");
	/* finally commit */
	if (cJSON_IsString(zone))
		node->zone = strdup(zone->valuestring);
	if (cJSON_IsString(region))
		node->region = strdup(region->valuestring);
	/* Fetch provider and project from providerID */
	providerID = GET(spec, "providerID");
	if (cJSON_IsString(providerID))
		parse_provider_id(node, providerID->valuestring);

	return (0);
#undef GET
}

/*
 * There is only a single gcpmeta event
 */
static int
kube_handle_gcpmeta(struct quark_queue *qq, cJSON *json)
{
#define GET cJSON_GetObjectItemCaseSensitive
	struct quark_kube_node	*node = &qq->qkube->node;
	cJSON			*instance, *attributes;
	cJSON			*cluster_name, *cluster_uid;
	cJSON			*project, *numericProjectId;

	instance	 = GET(json, "instance");
	attributes	 = GET(instance, "attributes");
	cluster_name	 = GET(attributes, "cluster-name");
	cluster_uid	 = GET(attributes, "cluster-uid");
	project		 = GET(json, "project");
	numericProjectId = GET(project, "numericProjectId");

	if (cJSON_IsString(cluster_name))
		node->cluster_name = strdup(cluster_name->valuestring);
	if (cJSON_IsString(cluster_uid))
		node->cluster_uid = strdup(cluster_uid->valuestring);
	if (cJSON_IsNumber(numericProjectId)) {
		char buf[32];

		snprintf(buf, sizeof(buf), "%lld",
		    (s64)numericProjectId->valuedouble);
		node->project_id = strdup(buf);
	}

	return (0);
#undef GET
}

static int
kube_handle_cluster_version(struct quark_queue *qq, cJSON *json)
{
#define GET cJSON_GetObjectItemCaseSensitive
	struct quark_kube_node	*node = &qq->qkube->node;
	cJSON			*version;

	version	= GET(json, "version");

	if (cJSON_IsString(version))
		node->cluster_version = strdup(version->valuestring);

	return (0);
#undef GET
}

static void
kube_stop(struct quark_queue *qq)
{
	struct quark_kube	*qkube = qq->qkube;

	if (qkube == NULL || qkube->fd == -1)
		return;

	if (epoll_ctl(qq->epollfd, EPOLL_CTL_DEL, qkube->fd, NULL) == -1)
		qwarn("can't unregister qkube->fd");

	/* We don't close, the user does */
	qkube->fd = -1;
}

/*
 * Returns 0 if there's nothing else to parse, 1 otherwise
 */
static int
kube_parse_events(struct quark_queue *qq)
{
#define GET cJSON_GetObjectItemCaseSensitive
	struct quark_kube	*qkube = qq->qkube;
	size_t			 left_toread;
	char			*ev;
	u32			 ev_len;
	cJSON			*json, *kind;

	left_toread = qkube->buf_w - qkube->buf_r;
	/* In the middle of the 4byte len */
	if (left_toread < sizeof(ev_len))
		return (0);
	memcpy(&ev_len, qkube->buf + qkube->buf_r, sizeof(ev_len));
	if (ev_len > (qkube->buf_len - sizeof(ev_len))) {
		qwarnx("BUG: kube msg too long, got %d, maximum is %ld, "
		    "kubernetes events will stop",
		    ev_len, qkube->buf_len - sizeof(ev_len));

		kube_stop(qq);
		return (0);
	}
	/* Partial event */
	if (left_toread < (sizeof(ev_len) + ev_len)) {
		/*
		 * If this is a partial event and we're not in the beginning,
		 * move to the beginning
		 */
		if (qkube->buf_r != 0) {
			memmove(qkube->buf, qkube->buf + qkube->buf_r, left_toread);
			qkube->buf_r = 0;
			qkube->buf_w = left_toread;
		}

		return (0);
	}
	/* Consume event */
	ev = qkube->buf + qkube->buf_r + sizeof(ev_len);
	qkube->buf_r += sizeof(ev_len) + ev_len;

	/* Caught up, rewind */
	if (qkube->buf_r == qkube->buf_w)
		qkube->buf_r = qkube->buf_w = 0;

	if ((json = cJSON_ParseWithLength(ev, ev_len)) == NULL) {
		qwarnx("can't create json of event (len=%d)", ev_len);
		return (1);
	}
	kind = GET(json, "kind");
	if (!cJSON_IsString(kind))
		qwarnx("invalid object kind");
	else if (!strcmp("Pod", kind->valuestring))
		kube_handle_pod(qq, json);
	else if (!strcmp("Node", kind->valuestring))
		kube_handle_node(qq, json);
	else if (!strcmp("GcpMeta", kind->valuestring))
		kube_handle_gcpmeta(qq, json);
	else if (!strcmp("ClusterVersion", kind->valuestring))
		kube_handle_cluster_version(qq, json);
	else
		qwarnx("unhandled object kind %s", kind->valuestring);

	cJSON_Delete(json);

	return (1);
#undef GET
}

static void
kube_read_events(struct quark_queue *qq)
{
	struct quark_kube	*qkube = qq->qkube;
	ssize_t			 n;
	size_t			 left_towrite;

	if (qkube->fd == -1)
		return;

	/*
	 * If we didn't get EPOLLIN, check if it's time to do a read anyway, we
	 * basically only call epoll_wait() in quark_queue_block(), but on a system
	 * that is uber busy and never blocks, we would never see EPOLLIN, so
	 * make sure we try reading at least every 10ms, enough for not
	 * hammering with one syscall per event.
	 */
	if (!qkube->try_read) {
		if ((now64() - qkube->last_read) >= (u64)MS_TO_NS(10))
			qkube->try_read = 1;
		else
			return;
	}

	left_towrite = qkube->buf_len - qkube->buf_w;
	if (left_towrite == 0) {
		qwarnx("BUG: no more space in buffer, kubernetes events will stop");
		kube_stop(qq);
		return;
	}
	n = qread(qkube->fd, qkube->buf + qkube->buf_w, left_towrite);
	qkube->last_read = now64();
	qkube->try_read = 0;
	if (n == -1) {
		if (errno == EAGAIN)
			return;
		qwarn("unexpected error reading kube pipe, kubernetes events will stop");
		kube_stop(qq);
		return;
	} else if (n == 0) {
		qwarnx("unexpected EOF from kubefd pipe, kubernetes events will stop");
		kube_stop(qq);
		return;
	}
	qkube->buf_w += n;

	while (kube_parse_events(qq)) {
		;		/* NADA */
	}
}

/*
 * Container scopes of the systemd cgroup driver, <prefix><id>.scope, where
 * <id> is the container ID in lowercase hex:
 * docker-<id>.scope
 * crio-<id>.scope|libpod-<id>.scope
 * cri-containerd-<id>.scope
 * containerd-<id>.scope
 * The hex ID keeps out host units that share a prefix, like the conmon
 * monitor in crio-conmon-<id>.scope or libpod-conmon-<id>.scope, and
 * services like crio-wipe.service.
 */
struct container_scope {
	const char	*prefix;
	size_t		 prefix_len;
};

static const struct container_scope container_scopes[] = {
	{ "docker-",		7 },
	{ "crio-",		5 },
	{ "libpod-",		7 },
	{ "cri-containerd-",	15 },
	{ "containerd-",	11 },
};

#define CONTAINER_SCOPE_SUFFIX		".scope"
#define CONTAINER_SCOPE_SUFFIX_LEN	(sizeof(CONTAINER_SCOPE_SUFFIX) - 1)

/*
 * The container scope that a cgroup component of len bytes names, or NULL.
 * The ID is name + prefix_len, len - prefix_len - CONTAINER_SCOPE_SUFFIX_LEN
 * bytes long.
 */
static const struct container_scope *
container_scope_lookup(const char *name, size_t len)
{
	const struct container_scope	*cs;
	const char			*id;
	size_t				 i, j, id_len;

	if (len <= CONTAINER_SCOPE_SUFFIX_LEN ||
	    strncmp(name + len - CONTAINER_SCOPE_SUFFIX_LEN,
	    CONTAINER_SCOPE_SUFFIX, CONTAINER_SCOPE_SUFFIX_LEN))
		return (NULL);

	for (i = 0; i < nitems(container_scopes); i++) {
		cs = &container_scopes[i];
		if (len <= cs->prefix_len + CONTAINER_SCOPE_SUFFIX_LEN ||
		    strncmp(name, cs->prefix, cs->prefix_len))
			continue;
		id = name + cs->prefix_len;
		id_len = len - cs->prefix_len - CONTAINER_SCOPE_SUFFIX_LEN;
		for (j = 0; j < id_len; j++) {
			if (!((id[j] >= '0' && id[j] <= '9') ||
			    (id[j] >= 'a' && id[j] <= 'f')))
				break;
		}
		if (j == id_len)
			return (cs);
	}

	return (NULL);
}

/*
 * Build the container_id from a cgroup
 * cgroup is what we get from the kernel, like docker-<id>.scope.
 * container_id is the bare hex <id>, without any runtime prefix.
 * Returns 0 if container_id is filled, -1 otherwise.
 * Keep this function non static so we can test it.
 */
int
parse_container_cgroup(const char *cgroup, char *container_id, size_t container_id_len)
{
	const char			*name;
	const struct container_scope	*cs;
	size_t				 len, id_len;
	int				 r;

	if ((name = safe_basename(cgroup)) == NULL)
		return (-1);

	/* Atm we only accept the systemd format, see container_scopes */
	len = strlen(name);
	if ((cs = container_scope_lookup(name, len)) == NULL)
		return (-1);
	id_len = len - cs->prefix_len - CONTAINER_SCOPE_SUFFIX_LEN;

	r = snprintf(container_id, container_id_len, "%.*s",
	    (int)id_len, name + cs->prefix_len);
	if (r < 0 || r >= (int)container_id_len)
		return (-1);

	return (0);
}

/*
 * Return 1 when the cgroup is positively a host cgroup, 0 otherwise. A
 * host cgroup is an absolute path under a root of the systemd host
 * layout, /init.scope, /system.slice or /user.slice, with no ..
 * component and no component that names a container at any depth. So
 * these are not host:
 *   /                                     the root, or our own cgroup
 *                                         in a private cgroup namespace
 *   /../system.slice/foo.service          relative to a cgroup namespace
 *   /system.slice/docker-<id>.scope/init  nested in a container
 *   /kubepods/burstable/pod<uid>/<id>     cgroupfs driver
 *   /machine.slice/...                    VMs and systemd-nspawn
 * Keep this function non static so we can test it.
 */
int
cgroup_is_host(const char *cgroup)
{
	static const char	*roots[] = {
		"init.scope", "system.slice", "user.slice"
	};
	const char		*p;
	size_t			 i, len, n;

	if (cgroup == NULL || *cgroup != '/')
		return (0);
	for (p = cgroup, n = 0; *p != 0; p += len) {
		if (*p == '/') {
			len = 1;
			continue;
		}
		len = strcspn(p, "/");
		if (n++ == 0) {
			for (i = 0; i < nitems(roots); i++) {
				if (len == strlen(roots[i]) &&
				    !strncmp(p, roots[i], len))
					break;
			}
			if (i == nitems(roots))
				return (0);
		}
		if (len == 2 && !strncmp(p, "..", 2))
			return (0);
		if (container_scope_lookup(p, len) != NULL)
			return (0);
	}

	return (n > 0);
}

/*
 * Return the cached container ID. Parse the cgroup if necessary.
 * A NULL result with container_id_parsed set means that the cgroup
 * is not a container cgroup.
 */
const char *
process_container_id(struct quark_process *qp)
{
	char	cid[NAME_MAX];

	if (qp->container_id_parsed)
		return (qp->container_id);
	if (qp->cgroup == NULL)
		return (NULL);

	if (parse_container_cgroup(qp->cgroup, cid, sizeof(cid)) == -1) {
		qp->container_id_parsed = 1;
		return (NULL);
	}

	/*
	 * If strdup fails, leave container_id_parsed unset so the next call
	 * retries instead of treating this as a non-container cgroup.
	 */
	qp->container_id = strdup(cid);
	if (qp->container_id == NULL)
		return (NULL);

	qp->container_id_parsed = 1;
	return (qp->container_id);
}

#define EXE_DELETED	" (deleted)"

/*
 * The file name of the executable, its last component, or NULL without an
 * executable, as for a kernel thread. Unlike comm it is never cut short.
 * The kernel ends the path in /proc/<pid>/exe with " (deleted)" when the
 * file was removed, the name drops one such suffix if text is left before
 * it: "/usr/sbin/sshd (deleted)" gives sshd. The name points into qp->exe,
 * or into buf without the suffix. A name that doesn't fit in size bytes
 * keeps the suffix, with NAME_MAX + 1 bytes every file name fits.
 */
const char *
process_name(const struct quark_process *qp, char *buf, size_t size)
{
	const char	*name;
	size_t		 len, keep;

	if (qp->exe == NULL)
		return (NULL);
	if ((name = strrchr(qp->exe, '/')) != NULL)
		name++;
	else
		name = qp->exe;
	if (*name == 0)
		return (NULL);
	len = strlen(name);
	if (len <= strlen(EXE_DELETED))
		return (name);
	keep = len - strlen(EXE_DELETED);
	if (strcmp(name + keep, EXE_DELETED) || keep >= size)
		return (name);
	memcpy(buf, name, keep);
	buf[keep] = 0;

	return (buf);
}

/*
 * Reset the data derived from qp->cgroup. link_container_data() relinks
 * the container lazily.
 */
static void
process_forget_container(struct quark_process *qp)
{
	process_unlink_container(qp);
	free(qp->container_id);
	qp->container_id = NULL;
	qp->container_id_parsed = 0;
	qp->host_scope = QUARK_RULE_SCOPE_INVALID;
}

/*
 * Take ownership of *cgroup. Keep the cached data if the value did
 * not change, otherwise drop it.
 * The container is a function of the cgroup path only, so an unchanged
 * path keeps a correct link, and a changed one, like a reused PID now
 * owned by a host process, must not keep a stale one.
 */
void
process_set_cgroup(struct quark_process *qp, char **cgroup)
{
	if (*cgroup == NULL)
		return;

	if (qp->cgroup != NULL && !strcmp(qp->cgroup, *cgroup)) {
		free(*cgroup);
		*cgroup = NULL;
		return;
	}

	free(qp->cgroup);
	qp->cgroup = *cgroup;
	*cgroup = NULL;

	process_forget_container(qp);
}

void
link_container_data(struct quark_queue *qq, struct quark_process *qp)
{
	struct quark_container	*container;
	const char		*container_id;

	if (qp == NULL)
		return;
	if (qp->container != NULL)
		return;
	/* Do not parse the cgroup if no container metadata exists. */
	if (RB_EMPTY(&qq->container_by_id))
		return;

	container_id = process_container_id(qp);
	if (container_id == NULL)
		return;
	if ((container = container_lookup(qq, container_id)) == NULL)
		return;

	qp->container = container;
	TAILQ_INSERT_TAIL(&container->processes, qp, entry_container);
}

/*
 * Reads data from kubefd for 2 seconds in order to prime kubernetes metadata,
 * we then enrich them into all our running processes.
 */
static int
kube_prime(struct quark_queue *qq)
{
	struct pollfd		 pfd;
	int			 r;
	u64			 deadline;
	struct quark_kube	*qkube = qq->qkube;

	if (qkube == NULL || qkube->fd == -1)
		return (errno = EINVAL, -1);

	bzero(&pfd, sizeof(pfd));
	pfd.fd = qkube->fd;
	pfd.events = POLLIN;

	qwarnx("priming kube events...");
	deadline = now64() + (u64)MS_TO_NS(3000);
	do {
		if ((r = poll(&pfd, 1, 25)) == -1) {
			qwarn("poll");
			return (-1);
		}
		if (r == 0)
			continue;
		qkube->try_read = 1;
		kube_read_events(qq);
		/*
		 * If read_kube_events failed at any point, fd is -1, so bail.
		 */
		if (qkube->fd == -1)
			break;
	} while (now64() < deadline);

	/*
	 * We must have received at least the node information.
	 */
	if (qkube->node.name == NULL) {
		errno = EREMOTEIO;
		qwarn("no node received by quark-kube-talker");
		return (-1);
	}

	return (0);
}

static const char *
event_flag_str(u64 flag)
{
	switch (flag) {
	case QUARK_F_PROC:
		return "PROC";
	case QUARK_F_EXIT:
		return "EXIT";
	default:
		return "?";
	}
}

static const char *
event_type_str(u64 event)
{
	switch (event) {
	case QUARK_EV_FORK:
		return "FORK";
	case QUARK_EV_EXEC:
		return "EXEC";
	case QUARK_EV_EXIT:
		return "EXIT";
	case QUARK_EV_ID_CHANGE:
		return "ID_CHANGE";
	case QUARK_EV_SETPROCTITLE:
		return "SETPROCTITLE";
	case QUARK_EV_SOCK_CONN_ESTABLISHED:
		return "SOCK_CONN_ESTABLISHED";
	case QUARK_EV_SOCK_CONN_CLOSED:
		return "SOCK_CONN_CLOSED";
	case QUARK_EV_PACKET:
		return "PACKET";
	case QUARK_EV_BYPASS:
		return "BYPASS";
	case QUARK_EV_FILE:
		return "FILE";
	case QUARK_EV_PTRACE:
		return "PTRACE";
	case QUARK_EV_MODULE_LOAD:
		return "MODULE_LOAD";
	case QUARK_EV_SHM:
		return "SHM";
	case QUARK_EV_TTY:
		return "TTY";
	case QUARK_EV_GETPID:
		return "GETPID";
	case QUARK_EV_MPROTECT:
		return "MPROTECT";
	case QUARK_EV_BPF:
		return "BPF";
	case QUARK_EV_FILE_ACCESS:
		return "FILE_ACCESS";
	default:
		return "?";
	}
}

static int
events_type_str(u64 events, char *buf, size_t len)
{
	int	i, n;
	u64	ev;

	if (len == 0)
		return (-1);

	for (i = 0, n = 0, *buf = 0; i < 64; i++) {
		ev = (u64)1 << i;
		if ((events & ev) == 0)
			continue;
		if (n > 0)
			if (strlcat(buf, "+", len) >= len)
				return (-1);
		if (strlcat(buf, event_type_str(ev), len) >= len)
			return (-1);
		n++;
	}

	return (0);
}

/*
 * Returns -1 if the entry leader is unknown, 1 if it's inherited from the
 * parent, 0 otherwise.
 */
static int
entry_leader_eval(struct quark_queue *qq, struct quark_process *qp)
{
	struct quark_process	*parent;
	const char		*basename, *p_basename;
	char			 buf[NAME_MAX + 1], p_buf[NAME_MAX + 1];
	int			 tty;
	int			 is_ses_leader;

	/*
	 * Init
	 */
	if (qp->pid == 1) {
		qp->proc_entry_leader_type = QUARK_ELT_INIT;
		qp->proc_entry_leader = 1;

		return (0);
	}

	is_ses_leader = qp->pid == qp->proc_sid;

	/*
	 * All kthreads are QUARK_ELT_KTHREAD;
	 */
	if (qp->pid == 2 || qp->proc_ppid == 2) {
		qp->proc_entry_leader_type = QUARK_ELT_KTHREAD;
		qp->proc_entry_leader = is_ses_leader ? qp->pid : 2;

		return (0);
	}

	tty = tty_type(qp->proc_tty_major, qp->proc_tty_minor);

	/* Without the " (deleted)" of a removed executable read from /proc */
	if ((basename = process_name(qp, buf, sizeof(buf))) == NULL)
		basename = "";

	/*
	 * CONSOLE only considers the login process, keep the same behaviour
	 * from other elastic products.
	 */
	if (is_ses_leader) {
		if (tty == QUARK_TTY_TTY) {
			qp->proc_entry_leader_type = QUARK_ELT_TERM;
			qp->proc_entry_leader = qp->pid;

			return (0);
		}

		if (tty == QUARK_TTY_CONSOLE && !strcmp(basename, "login")) {
			qp->proc_entry_leader_type = QUARK_ELT_TERM;
			qp->proc_entry_leader = qp->pid;

			return (0);
		}
	}

	/*
	 * Fetch the parent
	 */
	if (qq->flags & QQ_RELATIONS)
		parent = qp->parent;
	else
		parent = process_cache_get(qq, qp->proc_ppid, 0);
	if (parent == NULL || parent->proc_entry_leader_type == QUARK_ELT_UNKNOWN)
		return (-1);

	/*
	 * Since we didn't hit anything, inherit from parent. Non leaders are
	 * done.
	 */
	qp->proc_entry_leader_type = parent->proc_entry_leader_type;
	qp->proc_entry_leader = parent->proc_entry_leader;
	if (!is_ses_leader)
		return (1);

#define STARTS_WITH(_x, _y) (!strncmp(_x, _y, strlen(_y)))
	/*
	 * Filter these out, keep same behaviour of other elastic products.
	 */
	if (STARTS_WITH(basename, "runc") ||
	    STARTS_WITH(basename, "containerd-shim") ||
	    STARTS_WITH(basename, "calico-node") ||
	    STARTS_WITH(basename, "check-status") ||
	    STARTS_WITH(basename, "pause") ||
	    STARTS_WITH(basename, "conmon"))
		return (1);

	if ((p_basename = process_name(parent, p_buf, sizeof(p_buf))) == NULL)
		p_basename = "";

	/*
	 * SSM.
	 */
	if (tty == QUARK_TTY_PTS &&
	    !strcmp(p_basename, "ssm-session-worker")) {
		qp->proc_entry_leader_type = QUARK_ELT_SSM;
		qp->proc_entry_leader = qp->pid;

		return (0);
	}

	/*
	 * SSHD. If we're a direct descendant of sshd, but we're not sshd
	 * ourselves: we're an entry group leader for sshd.
	 */
	if (!strcmp(p_basename, "sshd") && strcmp(basename, "sshd")) {
		qp->proc_entry_leader_type = QUARK_ELT_SSHD;
		qp->proc_entry_leader = qp->pid;

		return (0);
	}

	/*
	 * Container. Similar dance to sshd but more names, cloud-defend ignores
	 * basename here.
	 */
	if (STARTS_WITH(p_basename, "containerd-shim") ||
	    STARTS_WITH(p_basename, "runc") ||
	    STARTS_WITH(p_basename, "conmon")) {
		qp->proc_entry_leader_type = QUARK_ELT_CONTAINER;
		qp->proc_entry_leader = qp->pid;

		return (0);
	}
#undef STARTS_WITH

	if (qp->proc_entry_leader_type == QUARK_ELT_UNKNOWN)
		qwarnx("%d (%s) is UNKNOWN (tty=%d)",
		    qp->pid, qp->exe ? qp->exe : "null", tty);

	return (1);
}

/*
 * Find the entry leader of qp, and with QQ_RELATIONS point to it. An inherited
 * one is taken from the pointer of the parent, not by pid, as the leader might
 * have exited and its pid been reused, even by qp itself. A retained parent has
 * dropped its pointers, then qp keeps the one it has if it's for the same pid.
 */
static int
entry_leader_compute(struct quark_queue *qq, struct quark_process *qp)
{
	struct quark_process	*leader;
	int			 r;

	if ((qq->flags & QQ_ENTRY_LEADER) == 0)
		return (0);

	if ((r = entry_leader_eval(qq, qp)) == -1)
		return (-1);
	if ((qq->flags & QQ_RELATIONS) == 0)
		return (0);
	if (r == 1) {
		leader = qp->parent->entry_leader;
		if (leader == NULL && qp->entry_leader != NULL &&
		    qp->entry_leader->pid == qp->proc_entry_leader)
			leader = qp->entry_leader;
	} else if (qp->proc_entry_leader == qp->pid)
		leader = qp;
	else
		leader = process_cache_get(qq, qp->proc_entry_leader, 0);
	process_relate(qq, qp, &qp->entry_leader, leader);

	return (0);
}

struct proc_node {
	u32			pid;
	TAILQ_ENTRY(proc_node)	entry;
};

TAILQ_HEAD(proc_node_list, proc_node);

static int
entry_leader_build_walklist(struct quark_queue *qq, struct proc_node_list *list)
{
	struct proc_node	*node, *new_node;
	struct quark_process	*qp;

	TAILQ_INIT(list);

	/*
	 * Look for the root nodes, this is init(pid = 1) and kthread(pid = 2),
	 * but maybe there's something else in the future or in the past so
	 * don't hardcode.
	 */

	RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
		if (qp->proc_ppid != 0)
			continue;

		new_node = calloc(1, sizeof(*new_node));
		if (new_node == NULL)
			goto fail;
		new_node->pid = qp->pid;
		TAILQ_INSERT_TAIL(list, new_node, entry);
	}

	/*
	 * Now do the "recursion"
	 */
	TAILQ_FOREACH(node, list, entry) {
		RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
			if (qp->proc_ppid != node->pid)
				continue;

			new_node = calloc(1, sizeof(*new_node));
			if (new_node == NULL)
				goto fail;
			new_node->pid = qp->pid;
			TAILQ_INSERT_TAIL(list, new_node, entry);
		}
	}

	return (0);

fail:
	while ((node = TAILQ_FIRST(list)) != NULL) {
		TAILQ_REMOVE(list, node, entry);
		free(node);
	}

	return (-1);
}

static int
entry_leaders_build(struct quark_queue *qq)
{
	struct quark_process	*qp;
	struct proc_node	*node;
	struct proc_node_list	 list;

	if ((qq->flags & QQ_ENTRY_LEADER) == 0)
		return (0);

	if (entry_leader_build_walklist(qq, &list) == -1)
		return (-1);

	while ((node = TAILQ_FIRST(&list)) != NULL) {
		qp = process_cache_get(qq, node->pid, 0);
		if (qp == NULL)
			goto fail;
		if (entry_leader_compute(qq, qp) == -1)
			qwarnx("unknown entry_leader for pid %d", qp->pid);
		TAILQ_REMOVE(&list, node, entry);
		free(node);
	}

	return (0);

fail:
	while ((node = TAILQ_FIRST(&list)) != NULL) {
		TAILQ_REMOVE(&list, node, entry);
		free(node);
	}

	return (-1);
}

static const char *
privileged_str(int privileged)
{
	switch (privileged) {
	case QUARK_PRIV_UNKNOWN:
		return "unknown";
	case QUARK_PRIV_NO:
		return "false";
	case QUARK_PRIV_YES:
		return "true";
	default:
		return "?";
	}
}

static const char *
entry_leader_type_str(u32 entry_leader_type)
{
	switch (entry_leader_type) {
	case QUARK_ELT_UNKNOWN:
		return "UNKNOWN";
	case QUARK_ELT_INIT:
		return "INIT";
	case QUARK_ELT_KTHREAD:
		return "KTHREAD";
	case QUARK_ELT_SSHD:
		return "SSHD";
	case QUARK_ELT_SSM:
		return "SSM";
	case QUARK_ELT_CONTAINER:
		return "CONTAINER";
	case QUARK_ELT_TERM:
		return "TERM";
	case QUARK_ELT_CONSOLE:
		return "CONSOLE";
	default:
		return "?";
	}
}

static void
file_op_mask_str(u32 op_mask, char *buf, size_t len)
{
	int		 op, first;
	const char	*s;

	*buf = 0;
	first = 1;
	while ((op = ffs(op_mask)) != 0) {
		op = (1U << (op - 1));
		switch (op) {
		case QUARK_FILE_OP_CREATE:
			s = "CREATE";
			break;
		case QUARK_FILE_OP_REMOVE:
			s = "REMOVE";
			break;
		case QUARK_FILE_OP_MOVE:
			s = "MOVE";
			break;
		case QUARK_FILE_OP_MODIFY:
			s = "MODIFY";
			break;
		case QUARK_FILE_OP_LINK:
			s = "LINK";
			break;
		default:
			s = "INVALID";
			break;
		}
		if (!first)
			(void)strlcat(buf, "|", len);
		first = 0;
		(void)strlcat(buf, s, len);
		op_mask &= ~op;
	}
}

static void
file_change_mask_str(u32 change_mask, char *buf, size_t len)
{
	int		 ch, first;
	const char	*s;

	*buf = 0;
	first = 1;
	while ((ch = ffs(change_mask)) != 0) {
		ch = (1U << (ch - 1));
		switch (ch) {
		case QUARK_FILE_CH_CONTENT:
			s = "CONTENT";
			break;
		case QUARK_FILE_CH_PERMS:
			s = "PERMS";
			break;
		case QUARK_FILE_CH_OWNER:
			s = "OWNER";
			break;
		case QUARK_FILE_CH_XATTRS:
			s = "XATTRS";
			break;
		case QUARK_FILE_CH_OPEN_WRITE:
			s = "OPEN_WRITE";
			break;
		default:
			s = "INVALID";
			break;
		}
		if (!first)
			(void)strlcat(buf, "|", len);
		first = 0;
		(void)strlcat(buf, s, len);
		change_mask &= ~ch;
	}
}

static void
module_taints_str(u64 taints, char *buf, size_t len)
{
	/* One letter per taint bit, see struct taint_flag in kernel/panic.c */
	const char	*tnts = "PFSRMBUDAWCIOELKXTN";
	size_t		 i, n;

	*buf = 0;
	for (i = 0, n = 0; tnts[i] != 0 && n + 1 < len; i++) {
		if (taints & ((u64)1 << i))
			buf[n++] = tnts[i];
	}
	buf[n] = 0;
}

static void
mprotect_prot_str(u64 prot, char *buf, size_t len)
{
	size_t	n;

	*buf = 0;
	n = 0;
	if (prot & PROT_READ) {
		if (n + 1 < len)
			buf[n++] = 'R';
	}
	if (prot & PROT_WRITE) {
		if (n + 1 < len)
			buf[n++] = 'W';
	}
	if (prot & PROT_EXEC) {
		if (n + 1 < len)
			buf[n++] = 'X';
	}
	buf[n] = 0;
}

static const char *
bpf_cmd_str(u32 cmd)
{
	return (cmd == BPF_PROG_LOAD ? "PROG_LOAD" : "?");
}

static const char *
bpf_type_str(const struct quark_bpf *bpf, char *buf, size_t len)
{
	const char *s;

	if (!(bpf->valid & (QUARK_BPF_VALID_ATTR | QUARK_BPF_VALID_OBJECT)))
		return (NULL);
	s = bpf_prog_type_name(bpf->type);
	if (s == NULL) {
		(void)snprintf(buf, len, "%u", bpf->type);
		s = buf;
	}
	return (s);
}

static void
file_access_flags_str(u32 open_flags, char *buf, size_t len)
{
	size_t	i, n;

	for (i = 0, n = 0; i < nitems(file_access_flags) && n + 1 < len; i++) {
		if (file_access_has_flag(open_flags, file_access_flags[i].flag))
			buf[n++] = file_access_flags[i].letter;
	}
	buf[n] = 0;
}

#define P(...)						\
	do {						\
		if (fprintf(f, __VA_ARGS__) < 0)	\
			return (-1);			\
	} while(0)

#define PF(_flag, ...)						\
	do {							\
		if (fprintf(f, "  %.4s\t", _flag) < 0)		\
			return (-1);				\
		P(__VA_ARGS__);					\
	} while(0)						\

int
quark_event_dump(const struct quark_event *qev, FILE *f)
{
	const char			*fl;
	char				 buf[1024];
	const struct quark_process	*qp;
	const struct quark_socket	*qsk;
	const struct quark_packet	*packet;
	const struct quark_file		*file;
	const struct quark_pod		*pod;
	const struct quark_container	*container;
	const struct quark_ptrace	*ptrace;
	const struct quark_module_load	*qml;
	const struct quark_mprotect	*mprotect;
	const struct quark_bpf		*bpf;
	const char			*bs;
	char				 bbuf[16];
	char				 prev_prot[4], req_prot[4];
	char				 effective_prot[4];
	int				 pid;

	if (qev->events == QUARK_EV_BYPASS) {
		P("*");
		fflush(f);

		return (0);
	}

	qp = qev->process;
	qsk = qev->socket;
	packet = qev->packet;
	file = qev->file;

	pid = qp != NULL ? qp->pid : 0;
	if (qp == NULL && qev->file_access != NULL)
		pid = qev->file_access->pid;
	events_type_str(qev->events, buf, sizeof(buf));
	P("->%d", pid);
	if (qev->events)
		P(" (%s)", buf);
	P("\n");

	if (qev->tags != 0) {
		const char	*sep, *name;
		u64		 tag;

		fl = "TAGS";
		PF(fl, "tags=[ ");
		for (tag = 1, sep = ""; tag != 0; tag <<= 1) {
			if (!(qev->tags & tag))
				continue;
			name = quark_tag_name(tag);
			P("%s%s", sep, name != NULL ? name : "?");
			sep = ", ";
		}
		P(" ]\n");
	}

	if (qev->events & (QUARK_EV_SOCK_CONN_ESTABLISHED|QUARK_EV_SOCK_CONN_CLOSED)) {
		char local[INET6_ADDRSTRLEN], remote[INET6_ADDRSTRLEN];
		fl = "SOCK";

		if (qsk == NULL)
			return (-1);

		if (inet_ntop(qsk->local.af, &qsk->local.u,
		    local, sizeof(local)) == NULL)
			strlcpy(local, "bad address", sizeof(local));

		if (inet_ntop(qsk->remote.af, &qsk->remote.u,
		    remote, sizeof(remote)) == NULL)
			strlcpy(remote, "bad address", sizeof(remote));

		PF(fl, "local=%s:%d remote=%s:%d received=%llu sent=%llu\n",
		    local, ntohs(qsk->local.port),
		    remote, ntohs(qsk->remote.port),
		    qsk->bytes_received, qsk->bytes_sent);
	}

	if (qev->events & QUARK_EV_PACKET) {
		fl = "PKT";

		if (packet == NULL)
			return (-1);

		PF(fl, "origin=%s, len=%zd/%zd\n",
		    packet->origin == QUARK_PACKET_ORIGIN_DNS ? "dns" : "?",
		    packet->cap_len, packet->orig_len);
		sshbuf_dump_data(packet->data, packet->cap_len, f);
	}

	if (qev->events & QUARK_EV_FILE) {
		fl = "FILE";

		if (file == NULL)
			return (-1);

		file_op_mask_str(file->op_mask, buf, sizeof(buf));
		PF(fl, "op=%s\n", buf);
		if (file->change_mask != 0) {
			file_change_mask_str(file->change_mask, buf,
			    sizeof(buf));
			PF(fl, "change=%s\n", buf);
		}
		if (file->path != NULL)
			PF(fl, "path=%s\n", file->path);
		if (file->old_path != NULL)
			PF(fl, "old_path=%s\n", file->old_path);
		if (file->sym_target != NULL)
			PF(fl, "sym_target=%s\n",
			    file->sym_target);
		PF(fl, "mode=0%o uid=%d gid=%d size=%llu inode=%llu\n",
		    file->mode, file->uid, file->gid, file->size, file->inode);
		PF(fl, "atime=%llu mtime=%llu ctime=%llu\n",
		    file->atime, file->mtime, file->ctime);
	}

	if (qev->events & QUARK_EV_FILE_ACCESS) {
		const struct quark_file_access	*qfa;

		fl = "FACC";

		if ((qfa = qev->file_access) == NULL)
			return (-1);

		file_access_flags_str(qfa->open_flags, buf, sizeof(buf));
		PF(fl, "access=%s open_flags=0%o\n", buf, qfa->open_flags);
		PF(fl, "path=%s\n", qfa->path);
		if (qfa->sym_target != NULL)
			PF(fl, "sym_target=%s\n", qfa->sym_target);
		PF(fl, "mode=0%o uid=%u gid=%u size=%llu inode=%llu "
		    "fmode=0x%x\n", qfa->mode, qfa->uid, qfa->gid,
		    qfa->size, qfa->inode, qfa->fmode);
	}

	if (qev->events & QUARK_EV_PTRACE) {
		fl = "PTRACE";

		ptrace = &qev->ptrace;

		PF(fl, "pid=%d request=0x%llx addr=0x%llx data=0x%llx\n",
		    ptrace->child_pid, ptrace->request,
		    ptrace->addr, ptrace->data);
	}

	if (qev->events & QUARK_EV_MODULE_LOAD) {
		fl = "MODULE";

		qml = qev->module_load;
		if (qml == NULL)
			return (-1);

		module_taints_str(qml->taints, buf, sizeof(buf));
		PF(fl, "name=%s version=%s srcversion=%s taints=0x%llx (%s)\n",
		    qml->name, qml->version, qml->src_version,
		    qml->taints, buf);
	}

	if (qev->events & QUARK_EV_MPROTECT) {
		fl = "MPRO";

		mprotect = &qev->mprotect;
		mprotect_prot_str(mprotect->prev_prot, prev_prot,
		    sizeof(prev_prot));
		mprotect_prot_str(mprotect->req_prot, req_prot,
		    sizeof(req_prot));
		mprotect_prot_str(mprotect->effective_prot, effective_prot,
		    sizeof(effective_prot));
		PF(fl, "attempt vma=[0x%llx,0x%llx) "
		    "prev=0x%llx (%s) req=0x%llx (%s) effective=0x%llx (%s) "
		    "file_backed=%u inode=%llu dev=%u:%u\n",
		    mprotect->vma_start, mprotect->vma_end,
		    mprotect->prev_prot, prev_prot,
		    mprotect->req_prot, req_prot,
		    mprotect->effective_prot, effective_prot,
		    mprotect->file_backed, mprotect->inode,
		    mprotect->dev_major, mprotect->dev_minor);
		if (mprotect->path != NULL)
			PF(fl, "path=%s\n", mprotect->path);
	}

	if (qev->events & QUARK_EV_BPF) {
		fl = "BPF";

		bpf = &qev->bpf;
		PF(fl, "cmd=%s(%u) ret=%lld tgid=%u tid=%u valid=0x%x",
		    bpf_cmd_str(bpf->cmd), bpf->cmd, (long long)bpf->ret,
		    bpf->tgid, bpf->tid, bpf->valid);
		if (bpf->valid & QUARK_BPF_VALID_OBJECT)
			P(" prog=%u", bpf->id);
		if ((bs = bpf_type_str(bpf, bbuf, sizeof(bbuf))) != NULL)
			P(" type=%s", bs);
		if (bpf->valid & QUARK_BPF_VALID_ATTR) {
			if (bpf->name[0])
				P(" name=%s", bpf->name);
			if (bpf->insn_cnt)
				P(" insns=%u", bpf->insn_cnt);
			if (bpf->attach_type) {
				bs = bpf_attach_type_name(bpf->attach_type);
				if (bs != NULL)
					P(" attach_type=%s", bs);
				else
					P(" attach_type=%u", bpf->attach_type);
			}
			if (bpf->flags)
				P(" flags=0x%x", bpf->flags);
		}
		P("\n");
	}

	if (qp == NULL)
		return (-1);

	if (qp->comm[0] != 0) {
		fl = "COMM";
		PF(fl, "comm=%s\n", qp->comm);
	}
	if (qp->cmdline != NULL) {
		struct quark_cmdline_iter	 qcmdi;
		const char			*arg;
		int				 first = 1;

		fl = "CMDLINE";

		PF(fl, "cmdline=");
		P("[ ");

		quark_cmdline_iter_init(&qcmdi, qp->cmdline, qp->cmdline_len);
		while ((arg = quark_cmdline_iter_next(&qcmdi)) != NULL) {
			if (!first)
				P(", ");
			P("%s", arg);
			first = 0;
		}

		P(" ]\n");
	}
	if (qp->flags & QUARK_F_PROC) {
		fl = event_flag_str(QUARK_F_PROC);
		PF(fl, "ppid=%d\n", qp->proc_ppid);
		PF(fl, "uid=%d gid=%d suid=%d sgid=%d "
		    "euid=%d egid=%d pgid=%d sid=%d\n",
		    qp->proc_uid, qp->proc_gid, qp->proc_suid,
		    qp->proc_sgid, qp->proc_euid, qp->proc_egid,
		    qp->proc_pgid, qp->proc_sid);
		PF(fl, "cap_inheritable=0x%llx cap_permitted=0x%llx "
		    "cap_effective=0x%llx\n",
		    qp->proc_cap_inheritable,
		    qp->proc_cap_permitted, qp->proc_cap_effective);
		PF(fl, "cap_bset=0x%llx cap_ambient=0x%llx\n",
		    qp->proc_cap_bset, qp->proc_cap_ambient);
		PF(fl, "time_boot=%llu tty_major=%d tty_minor=%d\n",
		    qp->proc_time_boot,
		    qp->proc_tty_major, qp->proc_tty_minor);
		PF(fl, "uts_inonum=%u ipc_inonum=%u\n",
		    qp->proc_uts_inonum, qp->proc_ipc_inonum);
		PF(fl, "mnt_inonum=%u net_inonum=%u\n",
		    qp->proc_mnt_inonum, qp->proc_net_inonum);
		PF(fl, "entity_id=%s, entry_leader_type=%s entry_leader=%d\n",
		    qp->proc_entity_id,
		    entry_leader_type_str(qp->proc_entry_leader_type),
		    qp->proc_entry_leader);
	}
	if (qp->cwd != NULL) {
		fl = "CWD";
		PF(fl, "cwd=%s\n", qp->cwd);
	}
	if (qp->exe != NULL) {
		fl = "EXE";
		PF(fl, "exe=%s\n", qp->exe);
	}
	if (qp->env != NULL) {
		fl = "ENV";
		PF(fl, "env_len=%zd\n", qp->env_len);
	}
	if (qp->cgroup != NULL) {
		fl = "CGRP";
		PF(fl, "cgroup=%s\n", qp->cgroup);
	}
	if (qp->flags & QUARK_F_EXIT) {
		fl = event_flag_str(QUARK_F_EXIT);
		PF(fl, "exit_code=%d exit_time=%llu\n",
		    qp->exit_code, qp->exit_time_event);
	}
	if (qp->container != NULL) {
		container = qp->container;
		pod = container->pod;

		if (pod != NULL) {
			int			 first = 1;
			struct label_node	*node;

			fl = "POD";
			PF(fl, "name=%s namespace=%s\n",
			    pod->name != NULL ? pod->name : "<unknown>",
			    pod->ns != NULL ? pod->ns : "<unknown>");
			PF(fl, "uid=%s phase=%s\n",
			    pod->uid, pod->phase != NULL ? pod->phase : "<unknown>");
			PF(fl, "labels=");
			P("[ ");

			/* cast to deconstify */
			RB_FOREACH(node, label_tree, (struct label_tree *)&pod->labels) {
				if (!first)
					P(", ");
				P("%s=%s", node->key, node->value);
				first = 0;
			}

			P(" ]\n");
		}
		if (container != NULL) {
			fl = "CONT";
			PF(fl, "name=%s image=%s\n",
			    container->name != NULL ? container->name : "<unknown>",
			    container->image != NULL ? container->image : "<unknown>");
			PF(fl, "container_id=%s\n", container->container_id);
			PF(fl, "privileged=%s\n",
			    privileged_str(container->privileged));
			PF(fl, "runtime=%s\n", container->runtime);
		}
	}

	fflush(f);

	return (0);
}
#undef PF
#undef P

/*
 * 1 if the controlling terminal of the process is a pseudo terminal, major
 * 136 to 143, or a virtual console, major 4 minor 0 to 63, or a serial
 * line, major 4 minor 64 to 255. 0 if not or without a terminal, -1 without
 * QUARK_F_PROC. ECS process.interactive and the rule field use it.
 */
int
quark_process_interactive(const struct quark_process *qp)
{
	if (qp == NULL || !(qp->flags & QUARK_F_PROC))
		return (-1);
	if (qp->proc_tty_major >= 136 && qp->proc_tty_major <= 143)
		return (1);
	if (qp->proc_tty_major == 4 && qp->proc_tty_minor <= 255)
		return (1);

	return (0);
}

/* User facing version of process_cache_lookup() */
const struct quark_process *
quark_process_lookup(struct quark_queue *qq, int pid)
{
	struct quark_process *qp;

	qp = process_cache_get(qq, pid, 0);
	if (qp != NULL)
		link_container_data(qq, qp);

	return (qp);
}

/*
 * Get or create a pod by uid. Returns the existing pod if already present,
 * otherwise allocates and inserts a minimal pod (uid set, containers/labels
 * initialized). Caller fills in remaining fields (name, ns, phase, etc.).
 */
struct quark_pod *
quark_pod_get(struct quark_queue *qq, const char *uid)
{
	struct quark_pod	*pod;

	pod = pod_lookup_by_uid(qq, (char *)uid);
	if (pod != NULL)
		return (pod);

	pod = calloc(1, sizeof(*pod));
	if (pod == NULL)
		return (NULL);
	RB_INIT(&pod->containers);
	RB_INIT(&pod->labels);
	pod->uid = strdup(uid);
	if (pod->uid == NULL) {
		free(pod);
		return (NULL);
	}
	if (pod_insert(qq, pod) == -1) {
		free(pod->uid);
		free(pod);
		return (NULL);
	}

	return (pod);
}

const struct quark_pod *
quark_pod_lookup(struct quark_queue *qq, const char *uid)
{
	return (pod_lookup_by_uid(qq, (char *)uid));
}

/*
 * Get or create a container by container_id, bare or with a "<runtime>://"
 * prefix as in quark_container_create(). If pod_uid is non-NULL the
 * container is linked to that pod (which must already exist). Returns the
 * existing container if already present, otherwise allocates and inserts one.
 * An existing container without a pod is attached to the requested pod;
 * requesting a different pod for an attached container fails with EEXIST.
 * An existing container with an unknown runtime takes the runtime of the
 * prefix and a known runtime is never changed.
 * Caller fills in remaining fields (name, image, etc.).
 */
struct quark_container *
quark_container_get(struct quark_queue *qq, const char *container_id,
    const char *pod_uid)
{
	struct quark_container	*container, *col;
	struct quark_pod	*pod = NULL;

	if (pod_uid != NULL) {
		pod = pod_lookup_by_uid(qq, (char *)pod_uid);
		if (pod == NULL)
			return (NULL);
	}

	container = container_lookup(qq, container_id);
	if (container != NULL) {
		if (!strcmp(container->runtime, "unknown"))
			(void)container_id_split(container_id,
			    &container->runtime);
		if (pod != NULL && container->pod != pod) {
			if (container->pod != NULL)
				return (errno = EEXIST, NULL);
			col = pod_containers_RB_INSERT(&pod->containers, container);
			if (unlikely(col != NULL))
				return (errno = EEXIST, NULL);
			container->pod = pod;
			container->linked_by_pod = 1;
		}
		return (container);
	}

	container = calloc(1, sizeof(*container));
	if (container == NULL)
		return (NULL);
	TAILQ_INIT(&container->processes);
	container->container_id = strdup(container_id_split(container_id,
	    &container->runtime));
	if (container->container_id == NULL) {
		free(container);
		return (NULL);
	}

	col = container_by_id_RB_INSERT(&qq->container_by_id, container);
	if (unlikely(col != NULL)) {
		container_delete(qq, container);
		return (errno = EEXIST, NULL);
	}
	container->linked_by_id = 1;

	if (pod != NULL) {
		container->pod = pod;
		col = pod_containers_RB_INSERT(&pod->containers, container);
		if (unlikely(col != NULL)) {
			container_delete(qq, container);
			return (errno = EEXIST, NULL);
		}
		container->linked_by_pod = 1;
	}

	return (container);
}

const struct quark_container *
quark_container_lookup(struct quark_queue *qq, const char *container_id)
{
	return (container_lookup(qq, container_id));
}

/*
 * Create a pod by uid. Fails with EEXIST if the uid is already present. A pod
 * scheduled for removal by quark_pod_remove() stays present until the grace
 * time ends, so creating the same uid within that window also fails with
 * EEXIST. Pod uids are unique per pod instance, so this only happens on
 * out-of-order or duplicated input.
 */
struct quark_pod *
quark_pod_create(struct quark_queue *qq, const char *uid,
    const char *name, const char *ns, const char *phase)
{
	struct quark_pod	*pod;

	if (pod_lookup_by_uid(qq, (char *)uid) != NULL)
		return (errno = EEXIST, NULL);

	pod = calloc(1, sizeof(*pod));
	if (pod == NULL)
		return (NULL);
	RB_INIT(&pod->containers);
	RB_INIT(&pod->labels);
	pod->uid = strdup(uid);
	if (pod->uid == NULL)
		goto fail;
	if (name != NULL && (pod->name = strdup(name)) == NULL)
		goto fail;
	if (ns != NULL && (pod->ns = strdup(ns)) == NULL)
		goto fail;
	if (phase != NULL && (pod->phase = strdup(phase)) == NULL)
		goto fail;
	if (pod_insert(qq, pod) == -1)
		goto fail;

	return (pod);
fail:
	free(pod->uid);
	free(pod->name);
	free(pod->ns);
	free(pod->phase);
	free(pod);
	return (NULL);
}

/*
 * Create a container by container_id. The id is the bare hex id, a
 * "<runtime>://" prefix as in "containerd://<id>" is accepted, stripped and
 * kept as the container's runtime. If pod_uid is non-NULL the container is
 * linked to that pod, which must already exist. Fails with EEXIST if the
 * container_id is already present. A container scheduled for removal by
 * quark_container_remove() or by its pod's removal stays present until the
 * grace time ends, so creating the same container_id within that window also
 * fails with EEXIST. Container ids are unique per container instance, so this
 * only happens on out-of-order or duplicated input. The image is the raw
 * image, the container has no parts of it, see
 * quark_container_create_with_image().
 */
struct quark_container *
quark_container_create(struct quark_queue *qq, const char *container_id,
    const char *pod_uid, const char *name, const char *image)
{
	struct quark_container_image	ci;

	bzero(&ci, sizeof(ci));
	ci.raw = image;

	return (quark_container_create_with_image(qq, container_id, pod_uid,
	    name, &ci));
}

/*
 * Replace the image of a container and its parts with copies of the strings
 * of image, a NULL image or member clears the value. The four values change
 * together: on error the container keeps all of them. Returns -1 with errno
 * set.
 */
static int
container_set_image(struct quark_container *container,
    const struct quark_container_image *image)
{
	struct quark_container_image	 none;
	char				*raw, *name, *full_name, *tag;

	if (image == NULL) {
		bzero(&none, sizeof(none));
		image = &none;
	}
	raw = name = full_name = tag = NULL;
	if ((image->raw != NULL && (raw = strdup(image->raw)) == NULL) ||
	    (image->name != NULL && (name = strdup(image->name)) == NULL) ||
	    (image->full_name != NULL &&
	    (full_name = strdup(image->full_name)) == NULL) ||
	    (image->tag != NULL && (tag = strdup(image->tag)) == NULL)) {
		free(raw);
		free(name);
		free(full_name);
		free(tag);
		return (errno = ENOMEM, -1);
	}
	free(container->image);
	free(container->image_name);
	free(container->image_full_name);
	free(container->image_tag);
	container->image = raw;
	container->image_name = name;
	container->image_full_name = full_name;
	container->image_tag = tag;

	return (0);
}

/*
 * As quark_container_create(), with the image and its parts, see
 * quark_container_image{}. A NULL image is no image. The strings are copied.
 */
struct quark_container *
quark_container_create_with_image(struct quark_queue *qq,
    const char *container_id, const char *pod_uid, const char *name,
    const struct quark_container_image *image)
{
	struct quark_container	*container, *col;
	struct quark_pod	*pod = NULL;

	if (pod_uid != NULL) {
		pod = pod_lookup_by_uid(qq, (char *)pod_uid);
		if (pod == NULL)
			return (NULL);
	}

	if (container_lookup(qq, container_id) != NULL)
		return (errno = EEXIST, NULL);

	container = calloc(1, sizeof(*container));
	if (container == NULL)
		return (NULL);
	TAILQ_INIT(&container->processes);
	container->container_id = strdup(container_id_split(container_id,
	    &container->runtime));
	if (container->container_id == NULL)
		goto fail;
	if (name != NULL && (container->name = strdup(name)) == NULL)
		goto fail;
	if (container_set_image(container, image) == -1)
		goto fail;

	col = container_by_id_RB_INSERT(&qq->container_by_id, container);
	if (unlikely(col != NULL)) {
		errno = EEXIST;
		goto fail;
	}
	container->linked_by_id = 1;

	if (pod != NULL) {
		container->pod = pod;
		col = pod_containers_RB_INSERT(&pod->containers, container);
		if (unlikely(col != NULL)) {
			errno = EEXIST;
			goto fail;
		}
		container->linked_by_pod = 1;
	}

	return (container);
fail:
	if (container->linked_by_id)
		container_delete(qq, container);
	else {
		free(container->container_id);
		free(container->name);
		free(container->image);
		free(container->image_name);
		free(container->image_full_name);
		free(container->image_tag);
		free(container);
	}
	return (NULL);
}

/*
 * Replace the image of a container and its parts, see
 * quark_container_image{}. The four values change together: a NULL member
 * clears its value, a NULL image clears all four, and on error the
 * container keeps all of them. The strings are copied. A container
 * scheduled for removal is still present and takes the image. Returns 0, or
 * -1 with errno set to ESRCH if the container is absent, ENOMEM if a copy
 * fails.
 */
int
quark_container_set_image(struct quark_queue *qq, const char *container_id,
    const struct quark_container_image *image)
{
	struct quark_container	*container;

	if ((container = container_lookup(qq, container_id)) == NULL)
		return (-1);

	return (container_set_image(container, image));
}

/*
 * Schedule a pod and all its containers for removal after the grace time.
 * Lookups keep succeeding until then. Removal is final: no later call unmarks
 * the pod, and a repeated call does not extend the grace time. Returns 0 if
 * the pod exists, -1 with errno set to ESRCH otherwise.
 */
int
quark_pod_remove(struct quark_queue *qq, const char *uid)
{
	struct quark_pod *pod;

	pod = pod_lookup_by_uid(qq, (char *)uid);
	if (pod == NULL)
		return (-1);
	gc_mark(qq, &pod->gc, GC_POD);

	return (0);
}

/*
 * Schedule a container for removal after the grace time, independently of its
 * pod. Lookups keep succeeding until then. Removal is final: no later call
 * unmarks the container, and a repeated call does not extend the grace time.
 * Returns 0 if the container exists, -1 with errno set to ESRCH otherwise.
 */
int
quark_container_remove(struct quark_queue *qq, const char *container_id)
{
	struct quark_container *container;

	container = container_lookup(qq, (char *)container_id);
	if (container == NULL)
		return (-1);
	gc_mark(qq, &container->gc, GC_CONTAINER);

	return (0);
}

void
quark_process_iter_init(struct quark_process_iter *qi, struct quark_queue *qq)
{
	qi->qq = qq;
	qi->qp = RB_MIN(process_by_pid, &qq->process_by_pid);
}

const struct quark_process *
quark_process_iter_next(struct quark_process_iter *qi)
{
	struct quark_process *qp;

	qp = qi->qp;
	if (qi->qp != NULL)
		qi->qp = RB_NEXT(process_by_pid, &qi->qq->process_by_pid,
		    qi->qp);
	if (qp != NULL)
		link_container_data(qi->qq, qp);

	return (qp);
}

void
quark_cmdline_iter_init(struct quark_cmdline_iter *qcmdi,
    const char *cmdline, size_t cmdline_len)
{
	qcmdi->cmdline = cmdline;
	qcmdi->cmdline_len = cmdline_len;
	qcmdi->off = 0;
}

const char *
quark_cmdline_iter_next(struct quark_cmdline_iter *qcmdi)
{
	const char	*p, *arg;

	if (qcmdi->off >= qcmdi->cmdline_len)
		return (NULL);

	p = memchr(qcmdi->cmdline + qcmdi->off, 0,
	    qcmdi->cmdline_len - qcmdi->off);
	/* Technically impossible, but be paranoid */
	if (p == NULL)
		return (NULL);
	arg = qcmdi->cmdline + qcmdi->off;

	/* Point past NUL */
	qcmdi->off = p - qcmdi->cmdline + 1;

	return (arg);
}

/* The start time of the process of a raw event, 0 if unknown */
static u64
raw_event_start(const struct raw_event *src)
{
	switch (src->type) {
	case RAW_WAKE_UP_NEW_TASK:
	case RAW_EXIT_THREAD:
	case RAW_ID_CHANGE:
	case RAW_GETPID:
		return (src->task.start_boottime);
	case RAW_EXEC_CONNECTOR:
		return (src->exec_connector.task.start_boottime);
	case RAW_EXEC:
		return ((src->exec.flags & RAW_EXEC_F_EXT) ?
		    src->exec.ext.task.start_boottime : src->exec.start_boottime);
	default:
		return (0);
	}
}

/*
 * Compares the start times of two processes with the same pid, to tell if they
 * are one process or two. Returns > 0 if b started later than a, < 0 if
 * earlier, and 0 if they are the same process or we can't tell, as when a start
 * time is 0. Start times are compared in clock ticks (usually 1/100 of a
 * second), as that is all /proc has for a process we found there, while events
 * have nanoseconds.
 */
static int
start_boottime_cmp(u64 a, u64 b)
{
	u64		tick_ns;
	unsigned int	hz;

	if (a == 0 || b == 0 || (hz = quark_hz()) == 0)
		return (0);
	tick_ns = NS_PER_S / hz;
	a /= tick_ns;
	b /= tick_ns;

	return (b > a ? 1 : b < a ? -1 : 0);
}

static void
raw_event_process1(struct quark_queue *qq, struct raw_event *src,
    struct quark_event *dst)
{
	struct quark_process	*qp;
	struct raw_task		*raw_task;
	char			*comm;
	char			*exe;
	char			*args;
	size_t			 args_len;
	int			 reparent;

	qp	 = (struct quark_process *)dst->process;
	raw_task = NULL;
	comm	 = NULL;
	exe	 = NULL;
	args	 = NULL;
	args_len = 0;

	switch (src->type) {
	case RAW_WAKE_UP_NEW_TASK:
		dst->events |= QUARK_EV_FORK;
		raw_task = &src->task;
		/*
		 * kprobe also reports a new thread as a fork, with opid equal
		 * to pid. That's the same process, it has nothing to inherit.
		 */
		if (src->opid != src->pid)
			process_cache_inherit(qq, qp, raw_task->ppid);
		break;
	case RAW_EXEC:
		dst->events |= QUARK_EV_EXEC;
		exe = src->exec.filename;
		src->exec.filename = NULL;
		if (src->exec.flags & RAW_EXEC_F_EXT) {
			raw_task = &src->exec.ext.task;
			args = src->exec.ext.args;
			args_len = src->exec.ext.args_len;
			src->exec.ext.args = NULL;
			src->exec.ext.args_len = 0;
		}
		break;
	case RAW_EXIT_THREAD:
		dst->events |= QUARK_EV_EXIT;
		raw_task = &src->task;
		qp->flags |= QUARK_F_EXIT;
		qp->exit_code = raw_task->exit_code;
		if (src->task.exit_time_event)
			qp->exit_time_event = raw_task->exit_time_event;
		break;
	case RAW_COMM:
		dst->events |= QUARK_EV_SETPROCTITLE;
		comm = src->comm.comm;
		break;
	case RAW_EXEC_CONNECTOR:
		dst->events |= QUARK_EV_EXEC;
		/* The kprobe exec has no task, but its connector does */
		raw_task = &src->exec_connector.task;
		args = src->exec_connector.args;
		args_len = src->exec_connector.args_len;
		src->exec_connector.args = NULL;
		src->exec_connector.args_len = 0;
		break;
	case RAW_ID_CHANGE:
		dst->events |= QUARK_EV_ID_CHANGE;
		raw_task = &src->task;
		dst->id_change |= raw_task->id_change;
		break;
	case RAW_GETPID:
		dst->events |= QUARK_EV_GETPID;
		raw_task = &src->task;
		break;
	default:
		qwarnx("unhandled raw_event type %d", src->type);
		return;
	};

	if (raw_task != NULL) {
		/*
		 * With QQ_RELATIONS the parent is only set when the process is
		 * first seen, forks or execs. When a parent exits the kernel
		 * moves its children to a reaper, but a child keeps pointing to
		 * its original parent until it execs. kprobe also reports a new
		 * thread as a fork, with opid equal to pid, that one doesn't
		 * change the parent. The group and session follow every event:
		 * setpgid has no event, and kprobe has none for setsid either.
		 */
		reparent = (qq->flags & QQ_RELATIONS) == 0 ||
		    (qp->flags & QUARK_F_PROC) == 0 ||
		    (src->type == RAW_WAKE_UP_NEW_TASK &&
		    src->opid != src->pid) || src->type == RAW_EXEC ||
		    src->type == RAW_EXEC_CONNECTOR;
		qp->flags |= QUARK_F_PROC;

		qp->proc_cap_inheritable = raw_task->cap_inheritable;
		qp->proc_cap_permitted = raw_task->cap_permitted;
		qp->proc_cap_effective = raw_task->cap_effective;
		qp->proc_cap_bset = raw_task->cap_bset;
		qp->proc_cap_ambient = raw_task->cap_ambient;
		/*
		 * Never change proc_time_boot after set, if we get
		 * proc_time_boot from /proc it has less precision, so the
		 * values would differ after an exec/exit. It makes more sense
		 * for this to be immutable than to "upgrade" to the higher
		 * precision one.
		 */
		if (qp->proc_time_boot == 0)
			qp->proc_time_boot = raw_task->start_boottime;
		qp->proc_uid = raw_task->uid;
		qp->proc_gid = raw_task->gid;
		qp->proc_suid = raw_task->suid;
		qp->proc_sgid = raw_task->sgid;
		qp->proc_euid = raw_task->euid;
		qp->proc_egid = raw_task->egid;
		qp->proc_tty_major = raw_task->tty_major;
		qp->proc_tty_minor = raw_task->tty_minor;
		qp->proc_uts_inonum = raw_task->uts_inonum;
		qp->proc_ipc_inonum = raw_task->ipc_inonum;
		qp->proc_mnt_inonum = raw_task->mnt_inonum;
		qp->proc_net_inonum = raw_task->net_inonum;
		/* Also retries relations that weren't found before */
		process_set_ids(qq, qp,
		    reparent ? raw_task->ppid : qp->proc_ppid,
		    raw_task->pgid, raw_task->sid);

		process_set_cgroup(qp, &raw_task->cgroup);
		if (raw_task->env != NULL) {
			free(qp->env);
			qp->env = raw_task->env;
			qp->env_len = raw_task->env_len;
			raw_task->env = NULL;
			raw_task->env_len = 0;
		}
		/*
		 * Fetch cwd only if not an exit, an exit doesn't have a cwd.
		 */
		if (src->type != RAW_EXIT_THREAD && raw_task->cwd != NULL) {
			free(qp->cwd);
			qp->cwd = raw_task->cwd;
			raw_task->cwd = NULL;
		}

		/* Depends on QUARK_F_PROC, idempotent */
		process_entity_id(qq, qp);

		comm = raw_task->comm;
	}
	if (comm != NULL) {
		strlcpy(qp->comm, comm, sizeof(qp->comm));
		comm = NULL;
	}
	if (exe != NULL) {
		free(qp->exe);
		qp->exe = exe;
		exe = NULL;
	}
	if (args != NULL && args_len > 0) {
		free(qp->cmdline);
		qp->cmdline = args;
		qp->cmdline_len = args_len;
		/* if args != NULL, args_len is > 0 */
		qp->cmdline[qp->cmdline_len - 1] = 0; /* paranoia */
		args = NULL;
		args_len = 0;
	}
	if (src->type == RAW_WAKE_UP_NEW_TASK ||
	    src->type == RAW_EXEC ||
	    src->type == RAW_EXEC_CONNECTOR) {
		if (entry_leader_compute(qq, qp) == -1)
			qwarnx("unknown entry_leader for pid %d", qp->pid);
	}
	/*
	 * Only the exit of the main thread, tid equal to pid, ends a process:
	 * kprobe with QQ_THREAD_EVENTS also reports the exits of other threads,
	 * EBPF leaves tid at 0. Queuing it twice is harmless, gc_mark() checks
	 * gc_time.
	 */
	if (src->type == RAW_EXIT_THREAD &&
	    (src->tid == 0 || src->tid == src->pid))
		process_gc_mark(qq, qp);
}

static struct quark_event *
raw_event_process(struct quark_queue *qq, struct raw_event *src)
{
	struct quark_event	*dst;
	struct raw_event	*agg;
	struct quark_process	*qp;
	u64			 start;
	int			 start_cmp;

	dst = &qq->event_storage;

	if ((qp = process_cache_get(qq, src->pid, 1)) == NULL)
		return (NULL);
	/*
	 * A comm, or a kprobe exec that lost its connector, has no start time.
	 * Use the first start time among the events aggregated to src.
	 */
	start = raw_event_start(src);
	for (agg = TAILQ_FIRST(&src->agg_queue); start == 0 && agg != NULL;
	    agg = TAILQ_NEXT(agg, agg_entry))
		start = raw_event_start(agg);
	start_cmp = start_boottime_cmp(qp->proc_time_boot, start);
	/*
	 * The event is of a process that started before the one we have for
	 * this pid, so it is of an older process that has since exited and
	 * given its pid away. This happens when the pid is reused while the
	 * queue opens: we found the new process in /proc, but events of the
	 * old one were still on their way. Drop the event, keep what we have.
	 */
	if (start_cmp < 0) {
		qq->stats.stale_process_events++;
		return (NULL);
	}
	/*
	 * A fork for a pid whose process exited means a new process took the
	 * pid. The old one leaves the pid tree but is queued to be freed, as
	 * others might still point to it, and the fork gets a new process.
	 * kprobe also reports a new thread as a fork, with opid equal to pid,
	 * of a process that might have QUARK_F_EXIT from the exit of another
	 * thread, that's not a new process. Any event with a later start time
	 * than the process we have is also of a new process on a reused pid,
	 * and we missed the exit of the old one.
	 */
	if ((src->type == RAW_WAKE_UP_NEW_TASK &&
	    (qp->flags & QUARK_F_EXIT) && src->opid != src->pid) ||
	    start_cmp > 0) {
		RB_REMOVE(process_by_pid, &qq->process_by_pid, qp);
		process_unlink_container(qp);
		/*
		 * The exit we saw might have been of another thread, which
		 * doesn't queue the process, queue it now or it's never freed.
		 */
		gc_mark(qq, &qp->gc, GC_PROCESS);
		if ((qp = process_cache_get(qq, src->pid, 1)) == NULL)
			return (NULL);
	}
	dst->process = qp;

	raw_event_process1(qq, src, dst);

	TAILQ_FOREACH(agg, &src->agg_queue, agg_entry) {
		raw_event_process1(qq, agg, dst);
	}

	return (dst);
}

/*
 * /proc parsing
 */

struct sproc_socket {
	RB_ENTRY(sproc_socket)	entry_by_inode;
	uint64_t		inode;
	struct quark_socket	socket;
};

static int
sproc_socket_by_inode_cmp(struct sproc_socket *a, struct sproc_socket *b)
{
	if (a->inode < b->inode)
		return (-1);
	else if (a->inode > b->inode)
		return (1);

	return (0);
}

RB_HEAD(sproc_socket_by_inode, sproc_socket);

RB_PROTOTYPE(sproc_socket_by_inode, sproc_socket,
    entry_by_inode, sproc_socket_by_inode_cmp);
RB_GENERATE(sproc_socket_by_inode, sproc_socket,
    entry_by_inode, sproc_socket_by_inode_cmp);

static int
sproc_status_line(struct quark_process *qp, const char *k, const char *v)
{
	const char		*errstr;

	if (*v == 0)
		return (0);

	if (!strcmp(k, "Pid")) {
		qp->pid = strtonum(v, 0, UINT32_MAX, &errstr);
		if (errstr != NULL)
			return (-1);
	} else if (!strcmp(k, "PPid")) {
		qp->proc_ppid = strtonum(v, 0, UINT32_MAX, &errstr);
		if (errstr != NULL)
			return (-1);
	} else if (!strcmp(k, "Uid")) {
		if (sscanf(v, "%d %d %d\n",
		    &qp->proc_uid, &qp->proc_euid, &qp->proc_suid) != 3)
			return (-1);
	} else if (!strcmp(k, "Gid")) {
		if (sscanf(v, "%d %d %d\n",
		    &qp->proc_gid, &qp->proc_egid, &qp->proc_sgid) != 3)
			return (-1);
	} else if (!strcmp(k, "CapInh")) {
		if (strtou64(&qp->proc_cap_inheritable, v, 16) == -1)
			return (-1);
	} else if (!strcmp(k, "CapPrm")) {
		if (strtou64(&qp->proc_cap_permitted, v, 16) == -1)
			return (-1);
	} else if (!strcmp(k, "CapEff")) {
		if (strtou64(&qp->proc_cap_effective, v, 16) == -1)
			return (-1);
	} else if (!strcmp(k, "CapBnd")) {
		if (strtou64(&qp->proc_cap_bset, v, 16) == -1)
			return (-1);
	} else if (!strcmp(k, "CapAmb")) {
		if (strtou64(&qp->proc_cap_ambient, v, 16) == -1)
			return (-1);
	}

	return (0);
}

static int
sproc_stat(struct quark_process *qp, int dfd)
{
	int			 fd, r, ret;
	char			*buf, *p;
	u32			 pgid, sid, tty;
	u64			 hz;
	unsigned long long	 starttime;

	buf = NULL;
	ret = -1;

	if ((fd = openat(dfd, "stat", O_RDONLY)) == -1) {
		qwarn("open stat");
		return (-1);
	}
	buf = load_file_nostat(fd, NULL);
	if (buf == NULL)
		goto cleanup;

	/*
	 * comm might have spaces, newlines and whatnot, procfs is nice enough
	 * to put parenthesis around them.
	 */
	p = strrchr(buf, ')');
	if (p == NULL)
		goto cleanup;
	p++;			/* Skip over ") " */
	while (isspace(*p))
		p++;
	starttime = 0;
	r = sscanf(p,
	    "%*s "		/* (3) state */
	    "%*s "		/* (4) ppid */
	    "%d "		/* (5) pgrp */
	    "%d "		/* (6) session */
	    "%d "		/* (7) tty_nr */
	    "%*s "		/* (8) tpgid */
	    "%*s "		/* (9) flags */
	    "%*s "		/* (10) minflt */
	    "%*s "		/* (11) cminflt */
	    "%*s "		/* (12) majflt */
	    "%*s "		/* (13) cmajflt */
	    "%*s "		/* (14) utime */
	    "%*s "		/* (15) stime */
	    "%*s "		/* (16) cutime */
	    "%*s "		/* (17) cstime */
	    "%*s "		/* (18) priority */
	    "%*s "		/* (19) nice */
	    "%*s "		/* (20) num_threads */
	    "%*s "		/* (21) itrealvalue */
	    "%llu ",		/* (22) starttime */
				/* ... */
	    &pgid,
	    &sid,
	    &tty,
	    &starttime);

	if (r == 4) {
		qp->proc_pgid = pgid;
		qp->proc_sid = sid;
		/* See proc(5) */
		qp->proc_tty_major = (tty >> 8) & 0xff;
		qp->proc_tty_minor = ((tty >> 12) & 0xfff00) | (tty & 0xff);
		hz = quark_hz();
		qp->proc_time_boot =
		    ((starttime / hz) * NS_PER_S) +
		    (((starttime % hz) * NS_PER_S) / hz);

		ret = 0;
	}

cleanup:
	free(buf);
	close(fd);

	return (ret);
}

static int
sproc_status(struct quark_process *qp, int dfd)
{
	int			 fd, ret;
	FILE			*f;
	ssize_t			 n;
	size_t			 line_len;
	char			*line, *k, *v;

	if ((fd = openat(dfd, "status", O_RDONLY)) == -1) {
		qwarn("open status");
		return (-1);
	}
	f = fdopen(fd, "r");
	if (f == NULL) {
		close(fd);
		return (-1);
	}

	ret = 0;
	line_len = 0;
	line = NULL;
	while ((n = getline(&line, &line_len, f)) != -1) {
		/* k:\tv\n = 5 */
		if (n < 5 || line[n - 1] != '\n') {
			qwarnx("bad line");
			ret = -1;
			break;
		}
		line[n - 1] = 0;
		k = line;
		v = strstr(line, ":\t");
		if (v == NULL) {
			qwarnx("no `:\\t` found");
			ret = -1;
			break;
		}
		*v = 0;
		v += 2;
		if (sproc_status_line(qp, k, v) == -1) {
			qwarnx("can't handle %s", k);
			ret = -1;
			break;
		}
	}
	free(line);
	fclose(f);

	return (ret);

}

static int
sproc_cmdline(struct quark_process *qp, int dfd)
{
	int	 fd;

	if ((fd = openat(dfd, "cmdline", O_RDONLY)) == -1) {
		qwarn("open cmdline");
		return (-1);
	}
	qp->cmdline_len = 0;
	qp->cmdline = load_file_nostat(fd, &qp->cmdline_len);
	close(fd);
	if (qp->cmdline == NULL)
		return (-1);
	/* if cmdline != NULL, cmdline_len > 0 */
	qp->cmdline[qp->cmdline_len - 1] = 0;

	return (0);
}

static int
sproc_cgroup(struct quark_process *qp, int dfd)
{
	int	 fd;
	size_t	 len;
	char	*cgroup, *new_cgroup, *tail, *p;

	cgroup = NULL;
	if ((fd = openat(dfd, "cgroup", O_RDONLY)) == -1) {
		qwarn("open cgroup");
		return (-1);
	}
	cgroup = load_file_nostat(fd, &len);
	close(fd);
	if (cgroup == NULL)
		return (-1);
	/*
	 * If v2 or hybrid mode we can get the unified cgroup
	 * If v1 fall back to the pids cgroup (to match the bpf probe)
	 */
	if ((p = strstr(cgroup, "0::")) != NULL)		/* v2/hybrid */
		p += 3;
	else if ((p = strstr(cgroup, ":pids:")) != NULL)	/* v1 */
		p += 6;
	else
		goto bad;

	if ((tail = strchr(p, '\n')) == NULL)
		goto bad;
	*tail = 0;

	new_cgroup = strdup(p);
	if (new_cgroup == NULL)
		goto bad;
	process_set_cgroup(qp, &new_cgroup);
	free(cgroup);

	return (0);

bad:
	free(cgroup);

	return (-1);
}

static int
sproc_env(struct quark_queue *qq, struct quark_process *qp, int dfd)
{
	int	 fd, ret;
	char	*buf, *env;
	size_t	 buf_len, env_len;

	ret = -1;
	env = NULL;

	if (qp->pid == 2 || qp->proc_ppid == 2)
		return (-1);
	if (qq->max_env == 0)
		return (-1);
	if ((fd = openat(dfd, "environ", O_RDONLY)) == -1) {
		qwarn("open environ pid %d", qp->pid);
		return (-1);
	}
	buf = load_file_nostat(fd, &buf_len);
	if (buf == NULL || buf_len == 0)
		goto cleanup;
	env_len = buf_len > qq->max_env ? qq->max_env : buf_len;
	if ((env = malloc(env_len)) == NULL)
		goto cleanup;
	memcpy(env, buf, env_len);
	env[env_len - 1] = 0;

	qp->env = env;
	qp->env_len = env_len;
	env = NULL;
	ret = 0;
cleanup:
	free(env);
	free(buf);
	close(fd);

	return (ret);
}

/*
 * Note that defunct processes can return ENOENT on the actual link
 */
static int
sproc_namespace(struct quark_process *qp, const char *path, u32 *dst, int dfd)
{
	const char	*errstr;
	char		 buf[512], *start, *end;
	ssize_t		 n;
	u32		 v;

	/* 0 is an invalid inode, so good enough for the error case */
	*dst = 0;
	n = qreadlinkat(dfd, path, buf, sizeof(buf));
	if (n == -1)
		return (-1);
	else if (n >= (ssize_t)sizeof(buf))
		return (errno = ENAMETOOLONG, -1);
	if ((start = strchr(buf, '[')) == NULL)
		return (errno = EINVAL, -1);
	if ((end = strchr(buf, ']')) == NULL)
		return (errno = EINVAL, -1);
	start++;
	*end = 0;

	v = strtonum(start, 0, UINT32_MAX, &errstr);
	if (errstr != NULL)
		return (errno = EINVAL, -1);
	*dst = v;

	return (0);
}

static int
sproc_pid_sockets(struct quark_queue *qq,
    struct sproc_socket_by_inode *by_inode, int pid, int dfd)
{
	DIR		*dir;
	struct dirent	*d;
	int		 fdfd;

	if ((fdfd = openat(dfd, "fd", O_RDONLY)) == -1) {
		qwarn("open fd");
		return (-1);
	}
	dir = fdopendir(fdfd);
	if (dir == NULL) {
		close(fdfd);
		qwarn("fdopendir fdfd");
		return (-1);
	}

	while ((d = readdir(dir)) != NULL) {
		char			 buf[256];
		ssize_t			 n;
		u_long			 inode	= 0;
		const char		*needle = "socket:[";
		struct sproc_socket	*ss, ss_key;
		struct quark_socket	*qsk;

		if (d->d_type != DT_LNK)
			continue;
		n = qreadlinkat(fdfd, d->d_name, buf, sizeof(buf));
		if (n == -1)
			qwarn("qreadlinkat %s", d->d_name);
		if (n <= 0)
			continue;
		if (strncmp(buf, needle, strlen(needle)))
			continue;
		if (sscanf(buf, "socket:[%lu]", &inode) != 1) {
			qwarnx("sscanf can't get inode");
			continue;
		}

		bzero(&ss_key, sizeof(ss_key));
		ss_key.inode = inode;
		ss = RB_FIND(sproc_socket_by_inode, by_inode, &ss_key);
		/*
		 * We're only interested in TCP sockets, we end up finding
		 * AF_UNIX and SOCK_DGRAM here as well, so it's normal to have
		 * many misses.
		 */
		if (ss == NULL)
			continue;

		/*
		 * Another process already references the same socket. Maybe it
		 * accept(2)ed and forked.
		 */
		qsk = socket_cache_lookup(qq, &ss->socket.local, &ss->socket.remote);
		if (qsk != NULL)
			continue;

		qsk = socket_alloc_and_insert(qq, &ss->socket.local,
		    &ss->socket.remote, SOCK_CONN_SCRAPE, 0, 0, pid, now64());
		if (qsk == NULL) {
			qwarn("socket_alloc");
			continue;
		}

		qdebugx("pid %d fd %s -> %s (inode=%lu, ss=%p)", pid,
		    d->d_name, buf, inode, ss);
	}

	/* closedir() closes the backing `fdfd` */
	closedir(dir);

	return (0);
}

static int
sproc_pid(struct quark_queue *qq, struct sproc_socket_by_inode *by_inode,
    int pid, int dfd)
{
	struct quark_process	*qp;
	char			 path[PATH_MAX];

	/*
	 * This allocates and inserts it into the cache in case it's not already
	 * there, if say, sproc_status() fails, process will be largely empty,
	 * still we know there was a process there somewhere.
	 */
	qp = process_cache_get(qq, pid, 1);
	if (qp == NULL)
		return (-1);

	if (sproc_status(qp, dfd) == 0 && sproc_stat(qp, dfd) == 0)
		qp->flags |= QUARK_F_PROC;
	/* Fail silently, inonum is set to zero */
	sproc_namespace(qp, "ns/uts", &qp->proc_uts_inonum, dfd);
	sproc_namespace(qp, "ns/ipc", &qp->proc_ipc_inonum, dfd);
	sproc_namespace(qp, "ns/mnt", &qp->proc_mnt_inonum, dfd);
	sproc_namespace(qp, "ns/net", &qp->proc_net_inonum, dfd);
	process_entity_id(qq, qp);

	/* comm */
	if (readlineat(dfd, "comm", qp->comm, sizeof(qp->comm)) < 1)
		qp->comm[0] = 0;
	/* filename */
	if (qreadlinkat(dfd, "exe", path, sizeof(path)) > 0)
		qp->exe = strdup(path);
	/* cmdline */
	sproc_cmdline(qp, dfd);
	/* cwd */
	if (qreadlinkat(dfd, "cwd", path, sizeof(path)) > 0)
		qp->cwd = strdup(path);
	/* cgroup */
	sproc_cgroup(qp, dfd);
	/* env */
	sproc_env(qq, qp, dfd);
	/* if by_inode != NULL we are doing network, QQ_SOCK_CONN is set */
	if (by_inode != NULL)
		return (sproc_pid_sockets(qq, by_inode, pid, dfd));

	return (0);
}

static int
sproc_net_tcp_line(struct quark_queue *qq, const char *line, int af,
    struct sproc_socket_by_inode *by_inode)
{
	u_int	local_addr4, remote_addr4;
	u_int	local_addr6[4], remote_addr6[4];
	u_int	local_port, remote_port;
	u_long	inode;
	u_int	state;
	int	r;

	if (af != AF_INET && af != AF_INET6)
		return (-1);

	if (af == AF_INET) {
		r = sscanf(line,
		    "%*s "	/* sl */
		    "%x:%x "	/* local_address */
		    "%x:%x "	/* remote_address */
		    "%x "	/* st */
		    "%*s "	/* tx_queue+rx_queue */
		    "%*s "	/* tr+tm->when */
		    "%*s "	/* retnsmt */
		    "%*s "	/* uid */
		    "%*s "	/* timeout */
		    "%lu "	/* inode */
		    "%*s ",	/* ignored */
		    &local_addr4, &local_port,
		    &remote_addr4, &remote_port,
		    &state,
		    &inode);

		if (r != 6) {
			qwarnx("unexpected sscanf %d", r);
			return (-1);
		}
	}

	if (af == AF_INET6) {
		r = sscanf(line,
		    "%*s "			/* sl */
		    "%08x%08x%08x%08x:%x"	/* local_address */
		    "%08x%08x%08x%08x:%x"	/* remote_address */
		    "%x "			/* st */
		    "%*s "			/* tx_queue+rx_queue */
		    "%*s "			/* tr+tm->when */
		    "%*s "			/* retnsmt */
		    "%*s "			/* uid */
		    "%*s "			/* timeout */
		    "%lu "			/* inode */
		    "%*s ",			/* ignored */
		    &local_addr6[0], &local_addr6[1],
		    &local_addr6[2], &local_addr6[3], &local_port,
		    &remote_addr6[0], &remote_addr6[1],
		    &remote_addr6[2], &remote_addr6[3], &remote_port,
		    &state,
		    &inode);

		if (r != 12) {
			qwarnx("unexpected sscanf %d", r);
			return (-1);
		}
	}

	/*
	 * We're tracking the active side, the stack goes to ESTABLISHED when it
	 * receives the SYN/ACK. We go to TCP_CLOSE_WAIT when we get the FIN but
	 * didn't close().
	 */
	if (state != TCP_ESTABLISHED && state != TCP_CLOSE_WAIT)
		return (0);

	/*
	 * Inodes might be zero, in this case this is deemed an unnamed socket,
	 * in kernel, a named socket is one where sock->socket != NULL. An
	 * unnamed socket doesn't have a process attached to it anymore/yet.
	 */
	if (inode > 0) {
		struct sproc_socket	*ss, *col;

		if ((ss = calloc(1, sizeof(*ss))) == NULL)
			return (-1);
		ss->inode = (u64)inode;

		ss->socket.local.port = htons(local_port);
		ss->socket.remote.port = htons(remote_port);

		if (af == AF_INET) {
			ss->socket.local.af = AF_INET;
			ss->socket.local.u.addr4 = local_addr4;

			ss->socket.remote.af = AF_INET;
			ss->socket.remote.u.addr4 = remote_addr4;
		}

		if (af == AF_INET6) {
			ss->socket.local.af = AF_INET6;
			memcpy(ss->socket.local.u.addr6, local_addr6, 16);

			ss->socket.remote.af = AF_INET6;
			memcpy(ss->socket.remote.u.addr6, remote_addr6, 16);
		}

		col = RB_INSERT(sproc_socket_by_inode, by_inode, ss);
		if (col != NULL) {
			/*
			 * The kernel can list the same socket twice in a
			 * single dump of /proc/net/tcp: it's read in
			 * chunks and a connection opening in between
			 * shifts the ones we already read further down.
			 * Normal, not corruption, keep the first copy.
			 */
			free(ss);
			qdebugx("duplicate socket inode %lu, skipping", inode);
			return (0);
		}
	}

	return (0);
}

static int
sproc_net_tcp(struct quark_queue *qq, int af, struct sproc_socket_by_inode *by_inode)
{
	int		 ret, fd, linenum;
	FILE		*f;
	ssize_t		 n;
	size_t		 line_len;
	char		*line;
	const char	*path;

	if (af != AF_INET && af != AF_INET6)
		return (-1);

	if (af == AF_INET)
		path = "/proc/net/tcp";
	else
		path = "/proc/net/tcp6";

	if ((fd = open(path, O_RDONLY)) == -1) {
		qwarn("open %s", path);
		return (-1);
	}
	f = fdopen(fd, "r");
	if (f == NULL) {
		close(fd);
		return (-1);
	}

	ret = 0;
	line_len = 0;
	line = NULL;
	for (linenum = 0; (n = getline(&line, &line_len, f)) != -1; linenum++) {
		if (n < 1 || line[n - 1] != '\n') {
			qwarnx("bad line");
			ret = -1;
			break;
		}
		line[n - 1] = 0;
		/* Skip header */
		if (linenum == 0)
			continue;

		ret = sproc_net_tcp_line(qq, line, af, by_inode);
		if (ret == -1)
			break;
	}
	free(line);
	fclose(f);

	return (ret);
}

static int
sproc_scrape_processes(struct quark_queue *qq, struct sproc_socket_by_inode *by_inode)
{
	DIR		*dir;
	struct dirent	*d;
	int		 dfd, pid;
	const char	*errstr;

	if ((dir = opendir("/proc")) == NULL) {
		qwarn("opendir /proc");
		return (-1);
	}

	while (errno = 0, (d = readdir(dir)) != NULL) {
		if (!isnumber(d->d_name))
			continue;
		pid = strtonum(d->d_name, 1, UINT32_MAX, &errstr);
		if (errstr != NULL) {
			qwarnx("bad pid %s: %s", d->d_name, errstr);
			continue;
		}
		/* O_DIRECTORY so we don't depend on d_type or a stat */
		if ((dfd = openat(dirfd(dir), d->d_name,
		    O_PATH | O_DIRECTORY)) == -1) {
			qwarn("openat %s", d->d_name);
			continue;
		}
		if (sproc_pid(qq, by_inode, pid, dfd) == -1)
			qwarnx("can't scrape %s", d->d_name);
		close(dfd);
	}
	if (errno != 0)
		qwarn("readdir /proc");

	closedir(dir);

	return (0);
}

static int
sproc_scrape(struct quark_queue *qq)
{
	int				 r;
	struct sproc_socket_by_inode	 socket_tmp_tree, *by_inode;
	struct sproc_socket		*ss;

	RB_INIT(&socket_tmp_tree);
	by_inode = NULL;

	if (qq->flags & QQ_SOCK_CONN) {
		r = sproc_net_tcp(qq, AF_INET, &socket_tmp_tree);
		if (r == -1)
			goto done;
		if (ipv6_supported()) {
			r = sproc_net_tcp(qq, AF_INET6, &socket_tmp_tree);
			if (r == -1)
				goto done;
		}

		by_inode = &socket_tmp_tree;
	}

	r = sproc_scrape_processes(qq, by_inode);

done:
	while ((ss = RB_ROOT(&socket_tmp_tree)) != NULL) {
		RB_REMOVE(sproc_socket_by_inode, &socket_tmp_tree, ss);
		free(ss);
	}

	return (r);
}

static int
quark_passwd_populate(struct passwd_by_uid *by_uid)
{
	char			*buf;
	long			 buf_size;
	struct passwd		*pw;
#ifdef HAVE_GETPWENT_R
	struct passwd		 pwd_storage;
#endif
	struct quark_passwd	*qpw;

	if (getenv("VALGRIND") != NULL) {
		qwarnx("running on valgrind, skipping user database.\n"
		    "glibc will dlopen nss_switch and never release it back, "
		    "which makes valgrind think there is a leak when there isn't");
		return (0);
	}

	buf = NULL;
	buf_size = sysconf(_SC_GETPW_R_SIZE_MAX);
	if (buf_size == -1)
		buf_size = 65536;

	if ((buf = malloc(buf_size)) == NULL)
		goto bad;

	/*
	 * XXX glibc is awesome, they invent a getpwent_r that is not
	 * re-entrant, setpwent() shares the file offset.
	 */
	setpwent();
#ifdef HAVE_GETPWENT_R
	while (getpwent_r(&pwd_storage, buf, buf_size, &pw) == 0)
#else
	while ((pw = getpwent()) != NULL)
#endif /* HAVE_GETPWENT_R */
	{
		qpw = calloc(1, sizeof(*qpw));
		if (qpw == NULL)
			goto bad;
		qpw->name = strdup(pw->pw_name);
		if (qpw->name == NULL) {
			free(qpw);
			goto bad;
		}
		qpw->uid = pw->pw_uid;
		qpw->gid = pw->pw_gid;
		if (RB_INSERT(passwd_by_uid, by_uid, qpw) != NULL) {
			qwarnx("unexpected collision in pwd uid %d", qpw->uid);
			free(qpw->name);
			free(qpw);
		}
	}
	endpwent();
#ifdef HAVE_EXPLICIT_BZERO
	explicit_bzero(buf, buf_size);
#else
	bzero(buf, buf_size);
#endif
	free(buf);

	return (0);

bad:
	if (buf != NULL) {
#ifdef HAVE_EXPLICIT_BZERO
		explicit_bzero(buf, buf_size);
#else
		bzero(buf, buf_size);
#endif
		free(buf);
	}
	while ((qpw = RB_ROOT(by_uid)) != NULL) {
		RB_REMOVE(passwd_by_uid, by_uid, qpw);
		free(qpw->name);
		free(qpw);
	}

	return (-1);
}

static int
quark_passwd_cmp(struct quark_passwd *a, struct quark_passwd *b)
{
	if (a->uid < b->uid)
		return (-1);
	else if (a->uid > b->uid)
		return (1);

	return (0);
}

struct quark_passwd *
quark_passwd_lookup(struct quark_queue *qq, uid_t uid)
{
	struct quark_passwd	key, *qpwd;

	key.uid = uid;
	qpwd = RB_FIND(passwd_by_uid, &qq->passwd_by_uid, &key);
	if (qpwd == NULL)
		errno = ESRCH;

	return (qpwd);
}

static int
quark_group_cmp(struct quark_group *a, struct quark_group *b)
{
	if (a->gid < b->gid)
		return (-1);
	else if (a->gid > b->gid)
		return (1);

	return (0);
}

struct quark_group *
quark_group_lookup(struct quark_queue *qq, gid_t gid)
{
	struct quark_group	key, *qgrp;

	key.gid = gid;
	qgrp = RB_FIND(group_by_gid, &qq->group_by_gid, &key);
	if (qgrp == NULL)
		errno = ESRCH;

	return (qgrp);
}

static int
quark_group_populate(struct group_by_gid *by_gid)
{
	char			*buf;
	long			 buf_size;
#ifdef HAVE_GETGRENT_R
	struct group		 grp_storage;
#endif
	struct group		*grp;
	struct quark_group	*qgrp;

	if (getenv("VALGRIND") != NULL) {
		qwarnx("running on valgrind, skipping group database\n"
		    "glibc will dlopen nss_switch and never release it back\n"
		    "which makes valgrind think there is a leak when there isn't");
		return (0);
	}

	buf = NULL;
	buf_size = sysconf(_SC_GETGR_R_SIZE_MAX);
	if (buf_size == -1)
		buf_size = 65536;

	if ((buf = malloc(buf_size)) == NULL)
		goto bad;

	setgrent();
#ifdef HAVE_GETGRENT_R
	while (getgrent_r(&grp_storage, buf, buf_size, &grp) == 0)
#else
	while ((grp = (getgrent())) != NULL)
#endif
	{
		if ((qgrp = calloc(1, sizeof(*qgrp))) == NULL)
			goto bad;
		qgrp->gid = grp->gr_gid;
		if ((qgrp->name = strdup(grp->gr_name)) == NULL) {
			free(qgrp);
			goto bad;
		}
		if (RB_INSERT(group_by_gid, by_gid, qgrp) != NULL) {
			qwarnx("unexpected collision in group gid %d",
			    qgrp->gid);
			free(qgrp->name);
			free(qgrp);
		}
	}
	endgrent();
#ifdef HAVE_EXPLICIT_BZERO
	explicit_bzero(buf, buf_size);
#else
	bzero(buf, buf_size);
#endif
	free(buf);

	return (0);

bad:
	if (buf != NULL) {
#ifdef HAVE_EXPLICIT_BZERO
		explicit_bzero(buf, buf_size);
#else
		bzero(buf, buf_size);
#endif
		free(buf);
	}
	while ((qgrp = RB_ROOT(by_gid)) != NULL) {
		RB_REMOVE(group_by_gid, by_gid, qgrp);
		free(qgrp->name);
		free(qgrp);
	}

	return (-1);
}

static int
quark_sysinfo_os_release(struct quark_sysinfo *si)
{
	FILE	*f;
	ssize_t	 n;
	size_t	 line_len;
	char	*line, *k, *v, *aux;

	if ((f = fopen("/etc/os-release", "r")) == NULL) {
		qwarn("fopen /etc/os-release");
		return (-1);
	}

	line_len = 0;
	line = NULL;
	while ((n = getline(&line, &line_len, f)) != -1) {
		if (n == 0 || line[n - 1] != '\n') {
			qwarnx("bad line");
			continue;
		}
		line[n - 1] = 0;
		k = line;
		if (*k == 0 || *k == '#')
			continue;
		v = strchr(line, '=');
		if (v == NULL) {
			qwarnx("bad line, no separator");
			continue;
		}
		*v++ = 0;
		if (*v == 0) {
			qwarnx("bad line, no value");
			continue;
		}
		if (*v == '"') {
			v++;
			aux = strchr(v, '"');
			if (aux == NULL) {
				qwarnx("unterminated line");
				continue;
			}
			*aux = 0;
		}
		if (!strcasecmp(k, "name"))
			si->os_name = strdup(v);
		else if (!strcasecmp(k, "version"))
			si->os_version = strdup(v);
		else if (!strcasecmp(k, "release_type"))
			si->os_release_type = strdup(v);
		else if (!strcasecmp(k, "id"))
			si->os_id = strdup(v);
		else if (!strcasecmp(k, "version_id"))
			si->os_version_id = strdup(v);
		else if (!strcasecmp(k, "version_codename"))
			si->os_version_codename = strdup(v);
		else if (!strcasecmp(k, "pretty_name"))
			si->os_pretty_name = strdup(v);
	}
	free(line);
	fclose(f);

	return (0);
}

static int
quark_sysinfo_ifaddrs(struct quark_sysinfo *si)
{
	struct ifaddrs		 *ifa, *ifaddrs;
	int			  af;
	size_t			  i;
	char			  buf[INET6_ADDRSTRLEN];
	char			**tmp, *buf_copy;

	if (getifaddrs(&ifaddrs) == -1) {
		qwarn("getifaddrs");

		return (-1);
	}

	/*
	 * Look for all addresses that have an ip adress
	 */
	si->ip_addrs_len = si->mac_addrs_len = 0;
	for (ifa = ifaddrs; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL)
			continue;
		af = ifa->ifa_addr->sa_family;
		if (af == AF_INET) {
			struct sockaddr_in	 *sin;

			sin = (struct sockaddr_in *)ifa->ifa_addr;
			if (inet_ntop(af, &sin->sin_addr, buf, sizeof(buf)) == NULL) {
				qwarn("inet_ntop ifname %s", ifa->ifa_name);
				continue;
			}
		}
		if (af == AF_INET6) {
			struct sockaddr_in6	 *sin6;

			sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
			if (inet_ntop(af, &sin6->sin6_addr,
			    buf, sizeof(buf)) == NULL) {
				qwarn("inet_ntop ifname %s", ifa->ifa_name);
				continue;
			}
		}
		if (af == AF_INET || af == AF_INET6) {
			/* Check if unique */
			for (i = 0; i < si->ip_addrs_len; i++) {
				if (!strcmp(buf, si->ip_addrs[i]))
					goto next;
			}
			buf_copy = strdup(buf);
			if (buf_copy == NULL) {
				qwarn("strdup");
				continue;
			}
			tmp = reallocarray(si->ip_addrs,
			    si->ip_addrs_len + 1, sizeof(char *));
			if (tmp == NULL) {
				free(buf_copy);
				qwarn("reallocarray");
				continue;
			}
			si->ip_addrs = tmp;
			si->ip_addrs[si->ip_addrs_len] = buf_copy;
			si->ip_addrs_len++;
		}
		if (af == AF_PACKET) {
			struct sockaddr_ll	*sll;
			struct ether_addr	*ether, zero_ether;
			char			 eth_buf[32];

			bzero(eth_buf, sizeof(eth_buf));
			sll = (struct sockaddr_ll *)ifa->ifa_addr;
			if (sll->sll_halen != 6)
				continue;
			ether = (struct ether_addr *)sll->sll_addr;
			bzero(&zero_ether, sizeof(zero_ether));
			if (!memcmp(&zero_ether, ether, 6))
				continue;
			if ((ether_ntoa_r(ether, eth_buf)) == NULL) {
				qwarn("ether_ntoa ifname %s", ifa->ifa_name);
				continue;
			}
			/* Check if unique */
			for (i = 0; i < si->mac_addrs_len; i++) {
				if (!strcmp(eth_buf, si->mac_addrs[i]))
					goto next;
			}
			buf_copy = strdup(eth_buf);
			if (buf_copy == NULL) {
				qwarn("strdup");
				continue;
			}
			tmp = reallocarray(si->mac_addrs,
			    si->mac_addrs_len + 1, sizeof(char *));
			if (tmp == NULL) {
				free(buf_copy);
				qwarn("reallocarray");
				continue;
			}
			si->mac_addrs = tmp;
			si->mac_addrs[si->mac_addrs_len] = buf_copy;
			si->mac_addrs_len++;
		}
next:
		; /* GCC 4.8.x will freak without a statement after a label */
	}
	freeifaddrs(ifaddrs);

	return (0);
}

static void
quark_sysinfo_delete(struct quark_sysinfo *si)
{
	size_t i;

	free(si->boot_id);
	si->boot_id = NULL;
	free(si->hostname);
	si->hostname = NULL;
	/* ip_addrs */
	for (i = 0; i < si->ip_addrs_len; i++)
		free(si->ip_addrs[i]);
	free(si->ip_addrs);
	si->ip_addrs = NULL;
	si->ip_addrs_len = 0;
	/* mac_addrs */
	for (i = 0; i < si->mac_addrs_len; i++)
		free(si->mac_addrs[i]);
	free(si->mac_addrs);
	si->mac_addrs = NULL;
	si->mac_addrs_len = 0;
	/* uts_* */
	free(si->uts_sysname);
	si->uts_sysname = NULL;
	free(si->uts_nodename);
	si->uts_nodename = NULL;
	free(si->uts_release);
	si->uts_release = NULL;
	free(si->uts_version);
	si->uts_version = NULL;
	free(si->uts_machine);
	si->uts_machine = NULL;
	/* os_* */
	free(si->os_name);
	si->os_name = NULL;
	free(si->os_version);
	si->os_version = NULL;
	free(si->os_release_type);
	si->os_release_type = NULL;
	free(si->os_id);
	si->os_id = NULL;
	free(si->os_version_id);
	si->os_version_id = NULL;
	free(si->os_version_codename);
	si->os_version_codename = NULL;
	free(si->os_pretty_name);
	si->os_pretty_name = NULL;
}

static int
quark_sysinfo_init(struct quark_sysinfo *si)
{
	struct utsname	uts;
	int		r = 0;
	size_t		len;
	char		hostname[MAXHOSTNAMELEN];

	bzero(hostname, sizeof(hostname));
	if (gethostname(hostname, sizeof(hostname)) == -1)
		r = -1;
	else {
		hostname[sizeof(hostname) - 1] = 0;
		si->hostname = strdup(hostname);
	}

	si->boot_id =
	    load_file_path_nostat("/proc/sys/kernel/random/boot_id", &len);
	if (si->boot_id == NULL || len < 2) {
		free(si->boot_id);
		si->boot_id = NULL;
		r = -1;
	} else if (si->boot_id[len - 1] == '\n') /* chomp \n */
		si->boot_id[len - 1] = 0;

	if (uname(&uts) == -1)
		r = -1;
	else {
		si->uts_sysname = strdup(uts.sysname);
		si->uts_nodename = strdup(uts.nodename);
		si->uts_release = strdup(uts.release);
		si->uts_version = strdup(uts.version);
		si->uts_machine = strdup(uts.machine);
	}

	if (quark_sysinfo_os_release(si) == -1)
		r = -1;

	if (quark_sysinfo_ifaddrs(si) == -1)
		r = -1;

	return (r);
}

		     /* parent */   /* child */
const quark_can_aggregate_fn base_agg_matrix[RAW_NUM_TYPES][RAW_NUM_TYPES] = {
	[RAW_WAKE_UP_NEW_TASK][RAW_EXEC]		= quark_can_aggregate_fork_exec,
	[RAW_WAKE_UP_NEW_TASK][RAW_EXEC_CONNECTOR]	= quark_can_aggregate_fork_exec,
	[RAW_WAKE_UP_NEW_TASK][RAW_COMM]		= quark_can_aggregate_mult,
	[RAW_WAKE_UP_NEW_TASK][RAW_ID_CHANGE]		= quark_can_aggregate_mult,
	[RAW_WAKE_UP_NEW_TASK][RAW_EXIT_THREAD]		= quark_can_aggregate_single,

	[RAW_EXEC][RAW_EXEC_CONNECTOR]			= quark_can_aggregate_single,
	[RAW_EXEC][RAW_COMM]				= quark_can_aggregate_mult,
	[RAW_EXEC][RAW_EXIT_THREAD]			= quark_can_aggregate_single,

	[RAW_COMM][RAW_COMM]				= quark_can_aggregate_mult,
	[RAW_COMM][RAW_EXIT_THREAD]			= quark_can_aggregate_single,

	[RAW_ID_CHANGE][RAW_ID_CHANGE]			= quark_can_aggregate_mult,

	[RAW_FILE][RAW_FILE]				= quark_can_aggregate_file,
	[RAW_TTY][RAW_TTY]				= quark_can_aggregate_tty,
};

/* used if qq->flags & QQ_MIN_AGG */
			 /* parent */   /* child */
const quark_can_aggregate_fn base_agg_matrix_min[RAW_NUM_TYPES][RAW_NUM_TYPES] = {
	[RAW_WAKE_UP_NEW_TASK][RAW_COMM]		= quark_can_aggregate_mult,

	[RAW_EXEC][RAW_EXEC_CONNECTOR]			= quark_can_aggregate_single,
	[RAW_EXEC][RAW_COMM]				= quark_can_aggregate_mult,

	[RAW_COMM][RAW_COMM]				= quark_can_aggregate_mult,

	[RAW_ID_CHANGE][RAW_ID_CHANGE]			= quark_can_aggregate_mult,
};

static int
quark_init(void)
{
	unsigned int	hz;

	if (quark_hz())
		return (0);

	if ((hz = sysconf(_SC_CLK_TCK)) == (unsigned int)-1) {
		qwarn("sysconf(_SC_CLK_TCK)");
		return (-1);
	}
	/*
	 * Prime the boottime epoch, a queue is useless without it.
	 * This should never fail (e.g. wallclock predating boot).
	 */
	if (quark_get_boottime() == 0) {
		qwarnx("can't sample the boottime epoch");
		return (errno = ERANGE, -1);
	}
	quark_hz_set(hz);

	return (0);
}

#define P(_f, ...)					\
	do {						\
		if (fprintf(_f, __VA_ARGS__) < 0)	\
			return (-1);			\
	} while(0)
static int
write_raw_node_attr(FILE *f, struct raw_event *raw, char *key)
{
	const char		*color;
	char			 label[4096];

	switch (raw->type) {
	case RAW_COMM:
		color = "yellow";
		(void)snprintf(label, sizeof(label), "COMM %s",
		    raw->comm.comm);
		break;
	case RAW_EXIT_THREAD:
		color = "lightseagreen";
		(void)strlcpy(label, "EXIT", sizeof(label));
		break;
	case RAW_EXEC:
		color = "lightslateblue";
		if (snprintf(label, sizeof(label), "EXEC %s",
		    raw->exec.filename) >= (int)sizeof(label))
			qwarnx("exec filename truncated");
		break;
	case RAW_WAKE_UP_NEW_TASK: {
		color = "orange";
		if (snprintf(label, sizeof(label), "NEW_TASK %d",
		    raw->pid) >= (int)sizeof(label))
			qwarnx("snprintf label");
		break;
	}
	case RAW_EXEC_CONNECTOR:
		color = "lightskyblue";
		if (snprintf(label, sizeof(label), "EXEC_CONNECTOR")
		    >= (int)sizeof(label))
			qwarnx("exec_connector truncated");
		break;
	default:
		qwarnx("%d unhandled", raw->type);
		color = "black";
		break;
	}
	P(f, "\"%s\" [label=\"%llu\\n%s\\npid %d\", fillcolor=%s];\n",
	    key, raw->time, label, raw->pid, color);

	return (0);
}

int
quark_dump_raw_event_graph(struct quark_queue *qq, FILE *by_time, FILE *by_pidtime)
{
	struct raw_event	*raw, *left, *right;
	FILE			*f;
	char			 key[256];

	f = by_time;

	P(f, "digraph {\n");
	P(f, "node [style=filled, color=black];\n");
	RB_FOREACH(raw, raw_event_by_time, &qq->raw_event_by_time) {
		snprintf(key, sizeof(key), "%llu", raw->time);
		if (write_raw_node_attr(f, raw, key) < 0)
			return (-1);
	}
	RB_FOREACH(raw, raw_event_by_time, &qq->raw_event_by_time) {
		left = RB_LEFT(raw, entry_by_time);
		right = RB_RIGHT(raw, entry_by_time);

		if (left != NULL)
			P(f, "%llu -> %llu;\n",
			    raw->time, left->time);
		if (right != NULL)
			P(f, "%llu -> %llu;\n",
			    raw->time, right->time);
	}
	P(f, "}\n");

	fflush(f);

	f = by_pidtime;

	P(f, "digraph {\n");
	P(f, "node [style=filled, color=black];\n");
	RB_FOREACH(raw, raw_event_by_pidtime, &qq->raw_event_by_pidtime) {
		snprintf(key, sizeof(key), "%d %llu",
		    raw->pid, raw->time);
		if (write_raw_node_attr(f, raw, key) < 0)
			return (-1);
	}
	RB_FOREACH(raw, raw_event_by_pidtime, &qq->raw_event_by_pidtime) {
		left = RB_LEFT(raw, entry_by_pidtime);
		right = RB_RIGHT(raw, entry_by_pidtime);

		if (left != NULL) {
			P(f, "\"%d %llu\" -> \"%d %llu\";\n",
			    raw->pid, raw->time,
			    left->pid, left->time);
		}
		if (right != NULL)
			P(f, "\"%d %llu\" -> \"%d %llu\";\n",
			    raw->pid, raw->time,
			    right->pid, right->time);
	}
	P(f, "}\n");

	fflush(f);

	return (0);
}

int
quark_dump_process_cache_graph(struct quark_queue *qq, FILE *f)
{
	struct quark_process	*qp;
	const char		*name;
	const char		*color_table[] = {
		"aqua",
		"aquamarine3",
		"azure3",
		"coral",
		"darkgoldenrod1",
		"darkolivegreen2",
		"darkorchid1",
		"firebrick3",
		"forestgreen",
		"lemonchiffon2",
		"lightslateblue",
		"lime",
		"orange2",
		"skyblue3",
		"violet",
		"yellow"
	};

	P(f, "digraph {\n");
	P(f, "ranksep=2.0;\n");
	P(f, "nodesep=0.65;\n");
	P(f, "node [style=filled, shape=box, color=black];\n");
	RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
		uint	color_index;

		color_index = (uint)qp->proc_ppid % (uint)nitems(color_table);
		if (color_index >= nitems(color_table)) /* paranoia */
			color_index = 0;

		if (qp->exe != NULL)
			name = qp->exe;
		else if (qp->comm[0] != 0)
			name = qp->comm;
		else
			name = "<unknown>";
		P(f, "\"%d\" [label=\"%d\\n%s\\n", qp->pid, qp->pid, name);
		if (qp->comm[0] != 0)
			P(f, "comm %s\\n", qp->comm);
		if (qp->cwd != NULL)
			P(f, "cwd %s\\n", qp->cwd);
		if (qp->flags & QUARK_F_PROC) {
			P(f, "cap_inh 0x%llx\\n", qp->proc_cap_inheritable);
			P(f, "cap_per 0x%llx\\n", qp->proc_cap_permitted);
			P(f, "cap_eff 0x%llx\\n", qp->proc_cap_effective);
			P(f, "cap_bset 0x%llx\\n", qp->proc_cap_bset);
			P(f, "cap_amb 0x%llx\\n", qp->proc_cap_ambient);
			P(f, "time_boot %llu\\n", qp->proc_time_boot);
			P(f, "uid %d\\n", qp->proc_uid);
			P(f, "gid %d\\n", qp->proc_gid);
			P(f, "suid %d\\n", qp->proc_suid);
			P(f, "sgid %d\\n", qp->proc_sgid);
			P(f, "sid %d\\n", qp->proc_sid);
			P(f, "tty_maj %d\\n", qp->proc_tty_major);
			P(f, "tty_min %d\\n", qp->proc_tty_minor);
			P(f, "el_type %s\\n",
			    entry_leader_type_str(qp->proc_entry_leader_type));
			P(f, "el_leader %d\\n", qp->proc_entry_leader);
		}
		if (qp->flags & QUARK_F_EXIT) {
			P(f, "exit %d\\n", qp->exit_code);
			P(f, "exit_time %llu\\n", qp->exit_time_event);
		}
		P(f, "flags 0x%llx\\n", qp->flags);
		P(f, "\", fillcolor=%s];\n", color_table[color_index]);
	}
	RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
		P(f, "%d -> %d;\n", qp->proc_ppid, qp->pid);
	}
	P(f, "}\n");
	fflush(f);

	return (0);
}
#undef P

/*
 * Do a first pass of the ruleset in the existing process cache.
 * Atm used only for poisoning existing processes.
 * Be careful to only bump relevant rule counters.
 */
static int
quark_queue_ruleset_prime(struct quark_queue *qq)
{
	struct quark_event	 qev;
	struct quark_process	*qp;
	struct quark_rule	*qr;
	size_t			 i;

	if (qq->ruleset == NULL)
		return (0);

	bzero(&qev, sizeof(qev));

	RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
		qev.process = qp;
		quark_ruleset_match(qq->ruleset, &qev);
	}

	/*
	 * Reset all counters for non poison rules, this makes testing
	 * and reasoning easier (code for: "I lost a lot of time trying
	 * to figure why my counters were off").
	 */
	for (i = 0; i < qq->ruleset->n_rules; i++) {
		qr = qq->ruleset->rules + i;
		if (qr->action == QUARK_RA_POISON)
			continue;
		qr->hits = 0;
		qr->evals = 0;
	}

	return (0);
}

int
quark_queue_set_agg_matrix(struct quark_queue *qq,
    int parent, int child, quark_can_aggregate_fn fn)
{
	if (parent < 0 || parent >= RAW_NUM_TYPES)
		goto inval;
	if (child < 0 || child >= RAW_NUM_TYPES)
		goto inval;

	qq->agg_matrix[parent][child] = fn;

	return (0);
inval:
	errno = EINVAL;
	return (-1);
}

int
quark_queue_get_epollfd(struct quark_queue *qq)
{
	return (qq->epollfd);
}

void
quark_queue_get_stats(struct quark_queue *qq, struct quark_queue_stats *qs)
{
	qq->queue_ops->update_stats(qq);
	*qs = qq->stats;
}

int
quark_queue_block(struct quark_queue *qq)
{
	struct epoll_event	 ev;
	struct quark_kube	*qkube = qq->qkube;
	int			 nfd;

	if (qq->epollfd == -1)
		return (errno = EINVAL, -1);
	if ((nfd = epoll_wait(qq->epollfd, &ev, 1, 100)) == -1)
		return (-1);
	if (qkube != NULL && nfd > 0 && qkube->fd == ev.data.fd)
		qkube->try_read = 1;

	return (0);
}

void
quark_queue_default_attr(struct quark_queue_attr *qa)
{
	bzero(qa, sizeof(*qa));

	qa->flags = QQ_EBPF;
	qa->max_length = 10000;
	qa->cache_grace_time = 4000;	/* four seconds */
	qa->hold_time = 1000;		/* one second */
	qa->max_env = 4096;		/* one page per process */
	qa->kubefd = -1;		/* disabled */
	qa->ruleset = NULL;		/* no rules */
}

static void
quark_queue_init_trees(struct quark_queue *qq)
{
	RB_INIT(&qq->raw_event_by_time);
	RB_INIT(&qq->raw_event_by_pidtime);
	RB_INIT(&qq->process_by_pid);
	RB_INIT(&qq->socket_by_src_dst);
	RB_INIT(&qq->passwd_by_uid);
	RB_INIT(&qq->group_by_gid);
	RB_INIT(&qq->container_by_id);
	RB_INIT(&qq->pod_by_uid);
	TAILQ_INIT(&qq->event_gc);
	TAILQ_INIT(&qq->process_gc);
}

static int
queue_ops_none_nop(struct quark_queue *qq)
{
	return (0);
}

static void
queue_ops_none_close(struct quark_queue *qq)
{
}

/* Backend that does nothing, for queues that only exercise the caches */
static struct quark_queue_ops queue_ops_none = {
	.open		= queue_ops_none_nop,
	.populate	= queue_ops_none_nop,
	.update_stats	= queue_ops_none_nop,
	.close		= queue_ops_none_close,
};

/*
 * Initialize a queue without a kernel backend. Tests use it to exercise
 * the process and container caches; populate, stats and close are NOPs.
 * The queue must still be released with quark_queue_close().
 */
void
quark_queue_init_bare(struct quark_queue *qq)
{
	bzero(qq, sizeof(*qq));
	quark_queue_init_trees(qq);
	qq->epollfd = -1;
	qq->max_length = 1;
	qq->queue_ops = &queue_ops_none;
}

/*
 * Whether a rule of ruleset matches on the field code, QUARK_RF_*.
 */
static int
ruleset_has_field(const struct quark_ruleset *ruleset, u64 code)
{
	const struct quark_rule	*rule;
	size_t			 i, j;

	if (ruleset == NULL)
		return (0);
	for (i = 0; i < ruleset->n_rules; i++) {
		rule = ruleset->rules + i;
		for (j = 0; j < rule->n_conds; j++) {
			if (rule->conds[j].code == code)
				return (1);
		}
	}

	return (0);
}

int
quark_queue_open(struct quark_queue *qq, struct quark_queue_attr *qa)
{
	struct quark_queue_attr	 qa_default;
	struct quark_process	*qp;
	struct timespec		 unused;
	char			*ver;
	int			 backends, fe, saved_errno;

	if ((ver = getenv("QUARK_VERBOSE")) != NULL) {
		const char *errstr;

		if (*ver == 0)
			quark_verbose = 0;
		else {
			quark_verbose = strtonum(ver, 0, 1000, &errstr);
			/* Just assume max */
			if (errstr != NULL)
				quark_verbose = 1000;
		}
	}

	/* Test if clock_gettime() works */
	if (clock_gettime(CLOCK_MONOTONIC, &unused) == -1)
		return (-1);

	if (qa == NULL) {
		quark_queue_default_attr(&qa_default);
		qa = &qa_default;
	}

	/*
	 * QQ_BYPASS is EBPF only
	 */
	if (qa->flags & QQ_BYPASS) {
		if ((qa->flags &
		    (QQ_KPROBE|QQ_NOVA|QQ_ENTRY_LEADER|
		    QQ_MIN_AGG|QQ_THREAD_EVENTS|QQ_RELATIONS)) ||
		    !(qa->flags & QQ_EBPF) ||
		    qa->kubefd != -1)
			return (errno = EINVAL, -1);

		/*
		 * No buffering, we just pop one element from the ring and
		 * return
		 */
		qa->max_length = 1;
	}

	/* Exactly one backend must be selected */
	backends = qa->flags & (QQ_EBPF | QQ_KPROBE | QQ_NOVA);
	if (backends != QQ_EBPF &&
	    backends != QQ_KPROBE &&
	    backends != QQ_NOVA)
		return (errno = EINVAL, -1);

	if (qa->max_length <= 0 ||
	    qa->cache_grace_time < 0 ||
	    qa->hold_time < 10)
		return (errno = EINVAL, -1);

	/* A tag block must be closed, see quark_ruleset_tag_end() */
	if (qa->ruleset != NULL && qa->ruleset->block_open)
		return (errno = EINVAL, -1);

	/*
	 * File event classes only exist in the EBPF backend.
	 * A file.exec_change rule matches the chmod that makes a file executable,
	 * it can't without QQ_FE_CHMOD.
	 */
	if (qa->file_events != 0) {
		if ((qa->file_events & ~QQ_FE_ALL) ||
		    !(qa->flags & QQ_FILE) ||
		    !(qa->flags & QQ_EBPF))
			return (errno = EINVAL, -1);
		if (!(qa->file_events & QQ_FE_CHMOD) &&
		    ruleset_has_field(qa->ruleset, QUARK_RF_FILE_EXEC_CHANGE)) {
			qwarnx("file.exec_change rules need QQ_FE_CHMOD");
			return (errno = EINVAL, -1);
		}
	}
	/*
	 * A value of a file field can need a class, as file.operation link
	 * needs QQ_FE_LINK. This checks the classes asked for: the kernel can
	 * still leave one out, see QQ_FE_LINK. Without QQ_FILE, fe is 0 and a
	 * file field fails, but file.path and file.exec_change load and never
	 * match.
	 */
	if (qa->flags & QQ_EBPF) {
		fe = 0;
		if (qa->flags & QQ_FILE)
			fe = qa->file_events != 0 ?
			    qa->file_events : QQ_FE_DEFAULT;
		if (rule_check_file_events(qa->ruleset, fe) == -1)
			return (-1);
	}

	if (quark_init() == -1)
		return (-1);

	bzero(qq, sizeof(*qq));
	quark_queue_init_trees(qq);
	qq->flags = qa->flags;
	qq->max_length = qa->max_length;
	qq->cache_grace_time = MS_TO_NS(qa->cache_grace_time);
	qq->hold_time = qa->hold_time;
	qq->max_env = qa->max_env;
	/* Only QQ_FILE on EBPF has file events, no class is collected otherwise */
	if ((qa->flags & (QQ_FILE | QQ_EBPF)) == (QQ_FILE | QQ_EBPF))
		qq->file_events = qa->file_events != 0 ?
		    qa->file_events : QQ_FE_DEFAULT;
	qq->ruleset = qa->ruleset;
	qq->length = 0;
	qq->epollfd = -1;

#ifdef HAVE_STATIC_ASSERT
	static_assert(sizeof(base_agg_matrix) == sizeof(base_agg_matrix_min));
	static_assert(sizeof(qq->agg_matrix) == sizeof(base_agg_matrix));
#endif
	if (qq->flags & QQ_MIN_AGG)
		memcpy(qq->agg_matrix, base_agg_matrix_min, sizeof(qq->agg_matrix));
	else
		memcpy(qq->agg_matrix, base_agg_matrix, sizeof(qq->agg_matrix));

	if ((qq->epollfd = epoll_create1(EPOLL_CLOEXEC)) == -1) {
		qwarn("can't create epollfd");
		goto fail;
	}

	/*
	 * If we have kubernetes, initilize its state, then block for some
	 * seconds to prime all pods and containers
	 */
	if (qa->kubefd != -1) {
		int			 fl;
		struct quark_kube	*qkube;
		struct epoll_event	 ev;

		if ((qkube = calloc(1, sizeof(*qkube))) == NULL) {
			qwarn("can't allocate qkube");
			goto fail;
		}

		/*
		 * Don't blame me, blame google:
		 * https://github.com/kubernetes/kubernetes/blob/db1990f48b92d603f469c1c89e2ad36da1b74846/test/integration/master/synthetic_master_test.go#L315
		 * We allocate 4MB to give some slack.
		 */
		qkube->buf_len = 1 << 22; /* 4MB */
		qkube->buf_r = 0;
		qkube->buf_w = 0;
		qkube->fd = qa->kubefd;
		qkube->try_read = 1;
		qkube->last_read = 0;
		if ((fl = fcntl(qkube->fd, F_GETFL)) == -1) {
			qwarn("can't get kubefd flags");
			free(qkube);
			goto fail;
		}
		if (fcntl(qkube->fd, F_SETFL, fl | O_NONBLOCK) == -1) {
			qwarn("can't set kubefd to nonblocking");
			free(qkube);
			goto fail;
		}
		if ((qkube->buf = calloc(1, qkube->buf_len)) == NULL) {
			qwarn("can't allocate qkube buffer");
			free(qkube);
			goto fail;
		}

		bzero(&ev, sizeof(ev));
		ev.events = EPOLLIN;
		ev.data.fd = qkube->fd;
		if (epoll_ctl(qq->epollfd, EPOLL_CTL_ADD, qkube->fd,
		    &ev) == -1) {
			qwarn("can't add kube fd to epoll");
			free(qkube->buf);
			free(qkube);
			goto fail;
		}

		qq->qkube = qkube;

		/*
		 * Prime our cache
		 */
		if (kube_prime(qq) == -1) {
			qwarn("can't prime kubernetes metadata");
			goto fail;
		}
	}

	/*
	 * Read host info into quark_sysinfo, used for ECS and entity_id.
	 * This comes before scraping /proc below, as scraping computes entity_ids,
	 * which need the boot id.
	 */
	if (quark_sysinfo_init(&qq->sysinfo) == -1)
		qwarn("Can't init quark_sysinfo, not fatal");
	entity_key_init(qq);

	/*
	 * Open the ring of the selected backend, there is no fallback:
	 * users that want one must retry with another backend themselves.
	 */
	if (backends == QQ_EBPF) {
		if (bpf_queue_open(qq) != 0) {
			qwarnx("can't open the ebpf backend");
			goto fail;
		}
	} else if (backends == QQ_KPROBE) {
		if (kprobe_queue_open(qq) != 0) {
			qwarnx("can't open the kprobe backend");
			goto fail;
		}
	} else if (backends == QQ_NOVA) {
		if (nova_queue_open(qq) != 0) {
			qwarnx("can't open the nova backend");
			goto fail;
		}
	}

	if ((qq->flags & QQ_BYPASS) == 0) {
		/*
		 * Now that the rings are opened, we can scrape proc. If we would scrape
		 * before opening them, there would be a small window where we could
		 * lose new processes.
		 */
		if (sproc_scrape(qq) == -1) {
			qwarnx("can't scrape /proc");
			goto fail;
		}

		/*
		 * Point each process to its parent and leaders, now that all are
		 * cached
		 */
		if (qq->flags & QQ_RELATIONS) {
			RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
				process_set_ids(qq, qp, qp->proc_ppid,
				    qp->proc_pgid, qp->proc_sid);
			}
		}

		/*
		 * Compute all entry leaders
		 */
		if (entry_leaders_build(qq) == -1) {
			qwarnx("can't compute entry leaders");
			goto fail;
		}
	}

	/*
	 * At this point, existing processes and container metadata have been
	 * loaded. Now it is time to correlate them. Without a kube talker the
	 * container tree is necessarily empty here, as metadata can only be
	 * supplied after the queue is opened, so the pass would be a NOP.
	 */
	if (qq->qkube != NULL) {
		RB_FOREACH(qp, process_by_pid, &qq->process_by_pid) {
			link_container_data(qq, qp);
		}
	}

	/*
	 * Build username database, really only used for ECS and event dumping.
	 */
	if (quark_passwd_populate(&qq->passwd_by_uid) == -1)
		qwarn("Can't build user database, not fatal");

	/*
	 * Build group database, really only used for ECS and event dumping.
	 */
	if (quark_group_populate(&qq->group_by_gid) == -1)
		qwarn("Can't build group database, not fatal");

	/*
	 * Pass rules on all processes, so we can have match on poison rules
	 */
	if (quark_queue_ruleset_prime(qq) == -1) {
		qwarn("Can't prime ruleset");
		goto fail;
	}

	return (0);

fail:
	saved_errno = errno;
	quark_queue_close(qq);

	return (errno = saved_errno, -1);
}

/*
 * Must be careful enough that can be called if quark_queue_open() fails
 */
void
quark_queue_close(struct quark_queue *qq)
{
	struct raw_event	*raw;
	struct quark_process	*qp;
	struct gc_link		*gc;
	struct quark_socket	*qsk;
	struct quark_pod	*pod;
	struct quark_container	*container;
	struct quark_passwd	*qpw;
	struct quark_group	*qgrp;

	/* Don't forget the storage for the last sent event */
	event_storage_clear(qq);

	/* Clean up all allocated raw events */
	while ((raw = RB_ROOT(&qq->raw_event_by_time)) != NULL) {
		raw_event_remove(qq, raw);
		raw_event_free(raw);
	}
	if (!RB_EMPTY(&qq->raw_event_by_pidtime))
		qwarnx("raw_event trees not empty");
	/*
	 * Clean up all cached quark_processs, then the exited ones that are
	 * only queued to be freed, as when a new process took their pid. A
	 * retained process is freed with the last process that points to it.
	 */
	while ((qp = RB_ROOT(&qq->process_by_pid)) != NULL)
		process_collect(qq, qp);
	while ((gc = TAILQ_FIRST(&qq->process_gc)) != NULL)
		process_collect(qq, (struct quark_process *)gc);
	/* Clean up all cached sockets */
	while ((qsk = RB_ROOT(&qq->socket_by_src_dst)) != NULL)
		socket_cache_delete(qq, qsk);
	/* Clean up backend */
	if (qq->queue_ops != NULL)
		qq->queue_ops->close(qq);
	/* Clean up all pods (transitively cleans up their containers) */
	while ((pod = RB_ROOT(&qq->pod_by_uid)) != NULL)
		pod_delete(qq, pod);
	/* Clean up any orphaned containers not linked to a pod */
	while ((container = RB_ROOT(&qq->container_by_id)) != NULL)
		container_delete(qq, container);
	/* Clean up qkube */
	if (qq->qkube != NULL) {
		kube_stop(qq);
		free(qq->qkube->node.name);
		free(qq->qkube->node.uid);
		free(qq->qkube->node.zone);
		free(qq->qkube->node.region);
		free(qq->qkube->node.provider);
		free(qq->qkube->node.project);
		free(qq->qkube->node.project_id);
		free(qq->qkube->node.cluster_name);
		free(qq->qkube->node.cluster_uid);
		free(qq->qkube->node.cluster_version);
		free(qq->qkube->buf);
		free(qq->qkube);
		qq->qkube = NULL;
	}
	/* Clean up passwd entries */
	while ((qpw = RB_ROOT(&qq->passwd_by_uid)) != NULL) {
		RB_REMOVE(passwd_by_uid, &qq->passwd_by_uid, qpw);
		free(qpw->name);
		free(qpw);
	}
	/* Clean up group entries */
	while ((qgrp = RB_ROOT(&qq->group_by_gid)) != NULL) {
		RB_REMOVE(group_by_gid, &qq->group_by_gid, qgrp);
		free(qgrp->name);
		free(qgrp);
	}
	/* Clean up sysinfo */
	quark_sysinfo_delete(&qq->sysinfo);
	/* Close epollfd */
	if (qq->epollfd != -1) {
		if (close(qq->epollfd) == -1)
			qwarn("close epollfd");
		qq->epollfd = -1;
	}
}

int
quark_can_aggregate_single(struct quark_queue *qq, struct raw_event *p,
    struct raw_event *c)
{
	struct raw_event	*agg;

	TAILQ_FOREACH(agg, &p->agg_queue, agg_entry) {
		if (agg->type == c->type)
			return (0);
	}

	return (1);
}

int
quark_can_aggregate_mult(struct quark_queue *qq, struct raw_event *p,
    struct raw_event *c)
{
	return (1);
}

int
quark_can_aggregate_fork_exec(struct quark_queue *qq,
    struct raw_event *fork, struct raw_event *exec)
{
	struct raw_event        *agg;

	TAILQ_FOREACH(agg, &fork->agg_queue, agg_entry) {
		/* If there is an exec, we can't */
		if (agg->type == exec->type)
			return (0);
		/* If there is a ID_CHANGE, we can't */
		if (agg->type == RAW_ID_CHANGE)
			return (0);
	}

	return (1);
}

int
quark_can_aggregate_file(struct quark_queue *qq,
    struct raw_event *p, struct raw_event *c)
{
	struct quark_file	*pf, *cf;

	pf = p->file.quark_file;
	cf = c->file.quark_file;

	if (pf->inode != cf->inode)
		return (0);
	/*
	 * The inode alone is not an identity: hard links share one, and
	 * inode numbers repeat across filesystems. raw_event_file() keeps the
	 * path of the last aggregated event, so merging across paths would
	 * report an operation on one path as if it happened on the other.
	 */
	if (strcmp(pf->path, cf->path) != 0)
		return (0);
	/*
	 * raw_event_file() keeps the mode from the last aggregated event.  Keep
	 * executable state transitions separate so file.exec_change cannot miss
	 * a transient executable mode.
	 */
	if (!!(pf->mode & (S_IXUSR | S_IXGRP | S_IXOTH)) !=
	    !!(cf->mode & (S_IXUSR | S_IXGRP | S_IXOTH)))
		return (0);
	/*
	 * Maybe we should escape uid/gid and other mode changes, which can still
	 * make it possible to hide stuff.
	 */
	if (pf->op_mask & (QUARK_FILE_OP_REMOVE|QUARK_FILE_OP_MOVE))
		return (0);
	/*
	 * A link never merges, or raw_event_file() would drop its old_path.
	 * The last check refuses one already, this one only says so.
	 */
	if ((pf->op_mask | cf->op_mask) & QUARK_FILE_OP_LINK)
		return (0);
	if ((pf->op_mask & (QUARK_FILE_OP_CREATE|QUARK_FILE_OP_MODIFY)) &&
	    (cf->op_mask & (QUARK_FILE_OP_MODIFY|QUARK_FILE_OP_REMOVE)))
		return (1);

	return (0);
}

int
quark_can_aggregate_tty(struct quark_queue *qq,
    struct raw_event *p, struct raw_event *c)
{
	struct quark_tty	*pt, *ct;

	pt = p->tty.quark_tty;
	ct = c->tty.quark_tty;

	if (pt->major != ct->major)
		return (0);

	if (pt->minor != ct->minor)
		return (0);

	if (pt->truncated || ct->truncated)
		return (0);

	if ((pt->total_len + ct->data_len) < 4096) {
		pt->total_len += ct->data_len;
		return (1);
	}

	return (0);
}

/*
 * Aggregation is a relationship between a parent event and a child event. In a
 * fork+exec scenario, fork is the parent, exec is the child.
 *
 * We derive an aggregation callback from the aggregation matrix, if that
 * returns true we aggregate them.
 *
 * quark_can_aggregate_single() aggregates only one child event onto the parent event,
 * so it will aggregate the first, but not the second, so a fork+exec+exec
 * becomes: [fork+exec; exec].
 *
 * quark_can_agg_mult() joins everything, so a fork+comm+comm+comm will end up
 * as a fork with the last comm value.
 *
 * The user can modify the callbacks via quark_queue_set_agg_matrix().
 */
static int
can_aggregate(struct quark_queue *qq, struct raw_event *p, struct raw_event *c)
{
	quark_can_aggregate_fn	 can_agg_fn;

	/* Different pids can't aggregate */
	if (p->pid != c->pid)
		return (0);

	/* Nor can two processes that had the same pid, one after the other */
	if (start_boottime_cmp(raw_event_start(p), raw_event_start(c)) != 0)
		return (0);

	if (p->type >= RAW_NUM_TYPES || c->type >= RAW_NUM_TYPES ||
	    p->type <= RAW_INVALID || c->type <= RAW_INVALID) {
		qwarnx("type out of bounds p=%d c=%d", p->type, c->type);
		return (0);
	}


	can_agg_fn = qq->agg_matrix[p->type][c->type];
	if (can_agg_fn == NULL)
		return (0);

	return (can_agg_fn(qq, p, c));
}

static void
quark_queue_aggregate(struct quark_queue *qq, struct raw_event *min)
{
	struct raw_event	*next, *aux;
	int			 agg;

	agg = 0;

	next = RB_NEXT(raw_event_by_pidtime, &qq->raw_event_by_pidtime,
	    min);
	while (next != NULL) {
		if (!can_aggregate(qq, min, next))
			break;
		aux = next;
		next = RB_NEXT(raw_event_by_pidtime,
		    &qq->raw_event_by_pidtime, next);
		raw_event_remove(qq, aux);
		TAILQ_INSERT_TAIL(&min->agg_queue, aux, agg_entry);
		agg++;
	}

	if (agg)
		qq->stats.aggregations++;
	else
		qq->stats.non_aggregations++;
}

int
quark_queue_populate(struct quark_queue *qq)
{
	return (qq->queue_ops->populate(qq));
}

static struct raw_event *
quark_queue_pop_raw(struct quark_queue *qq)
{
	struct raw_event	*min;
	u64			 now;

	now = now64();
	min = RB_MIN(raw_event_by_time, &qq->raw_event_by_time);
	if (min == NULL || !raw_event_expired(qq, min, now)) {
		/* qq->idle++; */
		return (NULL);
	}

	quark_queue_aggregate(qq, min);
	/* qq->min = RB_NEXT(raw_event_by_time, &qq->raw_event_by_time, min); */
	raw_event_remove(qq, min);

	return (min);
}

static struct quark_event *
raw_event_sock(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;
	struct quark_socket	*qsk;
	struct raw_sock_conn	*conn;

	conn = &raw->sock_conn;
	qev = &qq->event_storage;

	qsk = socket_cache_lookup(qq, &conn->local, &conn->remote);

	switch (conn->conn) {
	case SOCK_CONN_ACCEPT:	/* FALLTHROUGH */
	case SOCK_CONN_CONNECT:
		/*
		 * We found an existing socket, this has two possibilities:
		 * 1 - We lost the original CLOSE.
		 * 2 - We just got it from scraping /proc, but since the rings
		 *     were opened during scraping, we end up seeing it "twice".
		 */
		if (qsk != NULL) {
			/*
			 * If we learned it by scraping, supress it.
			 */
			if (qsk->pid_origin == raw->pid && qsk->conn_origin == SOCK_CONN_SCRAPE) {
				qsk->pid_last_use = qsk->pid_origin;
				return (NULL);
			}

			/*
			 * This probably means we lost the CLOSE, so evict the
			 * old one.
			 */
			qwarnx("evicting possibly old socket");
			socket_cache_delete(qq, qsk);
			qsk = NULL;
		}

		qsk = socket_alloc_and_insert(qq, &conn->local, &conn->remote,
		    conn->conn, 0, 0, raw->pid, raw->time);
		if (qsk == NULL) {
			qwarn("socket_alloc");
			return (NULL);
		}
		qev->events = QUARK_EV_SOCK_CONN_ESTABLISHED;
		break;
	case SOCK_CONN_CLOSE:
		/*
		 * If there was no previous socket, good chances we lost ACCEPT
		 * or CONNECT, let the user decide what to do, but mark it as
		 * deleted anyway.
		 */
		if (qsk == NULL) {
			qsk = socket_alloc_and_insert(qq, &conn->local, &conn->remote,
			    conn->conn, conn->bytes_received, conn->bytes_sent,
			    raw->pid, raw->time);
			if (qsk == NULL) {
				qwarn("socket_alloc");
				return (NULL);
			}
		}

		if (qsk->close_time == 0)
			qsk->close_time = raw->time;
		qsk->bytes_received = conn->bytes_received;
		qsk->bytes_sent = conn->bytes_sent;

		gc_mark(qq, &qsk->gc, GC_SOCKET);
		qev->events = QUARK_EV_SOCK_CONN_CLOSED;

		break;
	default:
		qwarnx("invalid conn->conn %d\n", conn->conn);
		return (NULL);
	}

	qsk->pid_last_use = raw->pid;

	qev->socket = qsk;
	qev->process = process_cache_get(qq, qsk->pid_origin, 0);

	return (qev);
}

static struct quark_event *
raw_event_packet(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	if (raw->packet.quark_packet == NULL) {
		qwarnx("quark_packet is null");

		return (NULL);
	}

	qev = &qq->event_storage;

	qev->events = QUARK_EV_PACKET;
	qev->process = process_cache_get(qq, raw->pid, 0);

	/* Steal the packet */
	qev->packet = raw->packet.quark_packet;
	raw->packet.quark_packet = NULL;

	return (qev);
}

static struct quark_event *
raw_event_file(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;
	struct raw_event	*agg;
	u32			 op_mask, change_mask;

	if (raw->file.quark_file == NULL) {
		qwarnx("quark_file is null");

		return (NULL);
	}

	qev = &qq->event_storage;

	qev->events = QUARK_EV_FILE;
	qev->process = process_cache_get(qq, raw->pid, 0);

	/*
	 * File aggregation is basically joining op_mask and then using the last
	 * raw_event.
	 */
	op_mask = raw->file.quark_file->op_mask;
	change_mask = raw->file.quark_file->change_mask;
	TAILQ_FOREACH(agg, &raw->agg_queue, agg_entry) {
		op_mask |= agg->file.quark_file->op_mask;
		change_mask |= agg->file.quark_file->change_mask;
		raw = agg;
	}

	/* Steal the file */
	raw->file.quark_file->op_mask = op_mask;
	raw->file.quark_file->change_mask = change_mask;
	qev->file = raw->file.quark_file;
	raw->file.quark_file = NULL;

	return (qev);
}

static struct quark_event *
raw_event_file_access(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	if (raw->file_access.quark_file_access == NULL) {
		qwarnx("quark_file_access is null");

		return (NULL);
	}

	qev = &qq->event_storage;

	qev->events = QUARK_EV_FILE_ACCESS;
	qev->process = quark_process_lookup(qq, raw->pid);

	/* Steal the file access */
	qev->file_access = raw->file_access.quark_file_access;
	qev->file_access->pid = raw->pid;
	raw->file_access.quark_file_access = NULL;

	return (qev);
}

static struct quark_event *
raw_event_ptrace(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	qev = &qq->event_storage;

	qev->events = QUARK_EV_PTRACE;
	qev->process = process_cache_get(qq, raw->pid, 0);
	qev->ptrace = raw->ptrace.quark_ptrace;

	return (qev);
}

static struct quark_event *
raw_event_bpf(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	qev = &qq->event_storage;

	qev->events = QUARK_EV_BPF;
	qev->process = quark_process_lookup(qq, raw->pid);
	qev->bpf = raw->bpf.quark_bpf;

	return (qev);
}

static struct quark_event *
raw_event_mprotect(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	qev = &qq->event_storage;

	qev->events = QUARK_EV_MPROTECT;
	qev->process = process_cache_get(qq, raw->pid, 0);
	qev->mprotect = raw->mprotect.quark_mprotect;
	/* Steal the path; event_storage_clear() frees it */
	raw->mprotect.quark_mprotect.path = NULL;

	return (qev);
}

static struct quark_event *
raw_event_module_load(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	qev = &qq->event_storage;

	qev->events = QUARK_EV_MODULE_LOAD;
	qev->process = process_cache_get(qq, raw->pid, 0);
	/* Steal it */
	qev->module_load = raw->module_load.quark_module_load;
	raw->module_load.quark_module_load = NULL;

	return (qev);
}

static struct quark_event *
raw_event_shm(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;

	qev = &qq->event_storage;

	qev->events = QUARK_EV_SHM;
	qev->process = process_cache_get(qq, raw->pid, 0);
	/* Steal it */
	qev->shm = raw->shm.quark_shm;
	raw->shm.quark_shm = NULL;

	return (qev);
}

static struct quark_event *
raw_event_tty(struct quark_queue *qq, struct raw_event *raw)
{
	struct quark_event	*qev;
	struct raw_event	*agg, *next;

	if (raw->tty.quark_tty == NULL) {
		qwarnx("quark_tty is null");

		return (NULL);
	}

	qev = &qq->event_storage;

	qev->events = QUARK_EV_TTY;
	qev->process = process_cache_get(qq, raw->pid, 0);

	/* Link raw (our head) to the first chunk in tha agg queue */
	next = TAILQ_FIRST(&raw->agg_queue);
	if (next != NULL)
		raw->tty.quark_tty->next = next->tty.quark_tty;

	/* Link the remaining chunks */
	TAILQ_FOREACH_SAFE(agg, &raw->agg_queue, agg_entry, next) {
		if (next != NULL)
			agg->tty.quark_tty->next = next->tty.quark_tty;
		agg->tty.quark_tty = NULL;
	}

	/* Steal it */
	qev->tty = raw->tty.quark_tty;
	raw->tty.quark_tty = NULL;

	return (qev);
}

static struct quark_event *
get_bypass_event(struct quark_queue *qq)
{
	struct quark_event	*qev;
	int			 n;

	qev = &qq->event_storage;

	/*
	 * Populate fills in qev
	 */
	qev->events = 0;
	qev->bypass = NULL;
	n = quark_queue_populate(qq);
	if (n <= 0)
		return (NULL);

	return (qev);
}

static struct quark_event *
quark_queue_get_event1(struct quark_queue *qq)
{
	struct raw_event	*raw;
	struct quark_event	*qev;

	qev = NULL;
	event_storage_clear(qq);

	/* Get a quark_event out of a raw_event */
	if ((raw = quark_queue_pop_raw(qq)) != NULL) {
		switch (raw->type) {
		case RAW_EXEC:			/* FALLTHROUGH */
		case RAW_WAKE_UP_NEW_TASK:	/* FALLTHROUGH */
		case RAW_EXIT_THREAD:		/* FALLTHROUGH */
		case RAW_ID_CHANGE:		/* FALLTHROUGH */
		case RAW_COMM:			/* FALLTHROUGH */
		case RAW_EXEC_CONNECTOR:	/* FALLTHROUGH */
		case RAW_GETPID:
			qev = raw_event_process(qq, raw);
			break;
		case RAW_SOCK_CONN:
			qev = raw_event_sock(qq, raw);
			break;
		case RAW_PACKET:
			qev = raw_event_packet(qq, raw);
			break;
		case RAW_FILE:
			qev = raw_event_file(qq, raw);
			break;
		case RAW_PTRACE:
			qev = raw_event_ptrace(qq, raw);
			break;
		case RAW_MPROTECT:
			qev = raw_event_mprotect(qq, raw);
			break;
		case RAW_BPF:
			qev = raw_event_bpf(qq, raw);
			break;
		case RAW_MODULE_LOAD:
			qev = raw_event_module_load(qq, raw);
			break;
		case RAW_SHM:
			qev = raw_event_shm(qq, raw);
			break;
		case RAW_TTY:
			qev = raw_event_tty(qq, raw);
			break;
		case RAW_FILE_ACCESS:
			qev = raw_event_file_access(qq, raw);
			break;
		default:
			qwarnx("unhandled raw->type: %d", raw->type);
			break;
		}

		if (qev != NULL)
			qev->time = raw->time;
		raw_event_free(raw);
	}

	/* No event, bail early */
	if (qev == NULL)
		return (NULL);

	/* Try to correlate container metadata. */
	link_container_data(qq, (struct quark_process *)qev->process);

	return (qev);
}

const struct quark_event *
quark_queue_get_event(struct quark_queue *qq)
{
	struct quark_event	*qev;
	struct quark_rule	*rule;

	/* Read from the kube pipe */
	if (qq->qkube != NULL)
		kube_read_events(qq);

	/* Bypass skips everything */
	if (qq->flags & QQ_BYPASS) {
		gc_collect(qq);
		return (get_bypass_event(qq));
	}

	/*
	 * Populate once before draining so we can have a fuller tree for
	 * aggregation without chasing a continuously replenished stream.
	 */
	(void)quark_queue_populate(qq);

	/*
	 * GC all processes and sockets that exited after some grace time. Do it
	 * after populating, so it sees the events just read, which might still
	 * need an exited process.
	 */
	gc_collect(qq);

next:
	qev = quark_queue_get_event1(qq);
	/*
	 * Run ruleset, if we drop, get the next event. A tag means "deliver
	 * this event", so drop removes only an event without tags.
	 */
	if (qev != NULL && qq->ruleset != NULL) {
		rule = quark_ruleset_match(qq->ruleset, qev);
		if (rule != NULL && rule->action == QUARK_RA_DROP &&
		    qev->tags == 0)
			goto next;
	}

	return (qev);
}

int
quark_start_kube_talker(const char *kube_config, pid_t *pid)
{
	int	pipefd[2];

	if (kube_config == NULL || pid == NULL)
		return (errno = EINVAL, -1);

	*pid = -1;
	if ((pipe(pipefd)) == -1)
		return (-1);

	if ((*pid = fork()) == -1) {
		close(pipefd[0]);
		close(pipefd[1]);
		return (-1);
	}

	/* parent */
	if (*pid != 0) {
		close(pipefd[1]);

		return (pipefd[0]);
	}

	/* child */
	close(pipefd[0]);
	if (dup2(pipefd[1], STDOUT_FILENO) == -1)
		err(1, "dup2");

	if (qclosefrom(3, -1) == -1) {
		qwarn("qclosefrom");
		qwarnx("not closing child descriptors");
	}

	if (execlp("quark-kube-talker", "quark-kube-talker",
	    "-m", "-K", kube_config, (char *)NULL) == -1)
		err(1, "execlp quark-kube-talker");

	return (0);		/* NOTREACHED */
}
