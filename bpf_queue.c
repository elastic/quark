// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <sys/epoll.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/resource.h>

#include <assert.h>
#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>

#include "quark.h"
#include "bpf_telemetry.h"
#include "bpf_telemetry_retprobe.h"
#include "bpf_probes_skel.h"
#include "elastic-ebpf/GPL/Events/EbpfEventProto.h"

#ifdef HAVE_STATIC_ASSERT
/* bpf object kinds and names are copied straight from the probe */
static_assert(QUARK_BPF_PROG == EBPF_BPF_KIND_PROG, "bpf kinds drifted");
static_assert(QUARK_BPF_VALID_ATTR == EBPF_BPF_VALID_ATTR, "bpf validity drifted");
static_assert(QUARK_BPF_VALID_OBJECT == EBPF_BPF_VALID_OBJECT, "bpf validity drifted");
static_assert(QUARK_BPF_NAME_LEN == EBPF_BPF_NAME_LEN, "bpf names drifted");
#endif

struct bpf_queue {
	struct bpf_probes	*probes;
	struct ring_buffer	*ringbuf;
	struct bpf_telemetry_boundary bpf_boundary[2];
	size_t bpf_boundary_count;
	int bpf_trampoline;
	struct bpf_program *bpf_fexit_program[2];
	struct bpf_link *bpf_entry[2];
	struct bpf_link *bpf_exit[2];
	struct bpf_telemetry_retprobe *bpf_return[2];
};

static int	bpf_queue_populate(struct quark_queue *);
static int	bpf_queue_update_stats(struct quark_queue *);
static void	bpf_queue_close(struct quark_queue *);
static u32	bpf_ringbuf_size(int);
static void	bump_memlock(void);

/*
 * Shared eBPF ring buffer is sized from CPU count so large hosts can absorb
 * a burst of variable-length execs (argv+env). 512 KiB per CPU is the
 * per-CPU headroom of the historical 4 MiB default at 8 CPUs, the point
 * at which bursty large execs did not drop. Result is rounded up to a
 * power of two (BPF ringbuf requirement), never below 4 MiB, never above
 * 64 MiB.
 */
#define RINGBUF_BYTES_PER_CPU	(1U << 19)	/* 512 KiB */
#define RINGBUF_MIN_SIZE	(1U << 22)	/* 4 MiB */
#define RINGBUF_MAX_SIZE	(1U << 26)	/* 64 MiB */
/* Processes and files with a reported executable mprotect transition */
#define MPROTECT_SEEN_MAX_ENTRIES	16384
#define MPROTECT_FILE_SEEN_MAX_ENTRIES	16384

static u32
bpf_ringbuf_size(int ncpu)
{
	u64 bytes;

	if (ncpu < 1)
		ncpu = 1;

	bytes = (u64)ncpu * RINGBUF_BYTES_PER_CPU;

	/* round up to the next power of two */
	if (bytes > 1) {
		bytes--;
		bytes |= bytes >> 1;
		bytes |= bytes >> 2;
		bytes |= bytes >> 4;
		bytes |= bytes >> 8;
		bytes |= bytes >> 16;
		bytes |= bytes >> 32;
		bytes++;
	}

	if (bytes < RINGBUF_MIN_SIZE)
		bytes = RINGBUF_MIN_SIZE;
	if (bytes > RINGBUF_MAX_SIZE)
		bytes = RINGBUF_MAX_SIZE;

	return ((u32)bytes);
}

static void
bump_memlock(void)
{
	struct rlimit rlim;

	rlim.rlim_cur = RLIM_INFINITY;
	rlim.rlim_max = RLIM_INFINITY;
	if (setrlimit(RLIMIT_MEMLOCK, &rlim) == 0)
		return;

	/*
	 * Raising the hard limit needs CAP_SYS_RESOURCE; fall back to
	 * using whatever ceiling we already have.
	 */
	if (getrlimit(RLIMIT_MEMLOCK, &rlim) == 0) {
		rlim.rlim_cur = rlim.rlim_max;
		if (setrlimit(RLIMIT_MEMLOCK, &rlim) == 0)
			return;
	}
	qwarn("setrlimit RLIMIT_MEMLOCK");
}

struct quark_queue_ops queue_ops_bpf = {
	.open	      = bpf_queue_open,
	.populate     = bpf_queue_populate,
	.update_stats = bpf_queue_update_stats,
	.close	      = bpf_queue_close,
};

/*
 * This structure exists to work around the bad layout of ebpf events
 */
struct ebpf_ctx {
	struct ebpf_pid_info		*pids;
	struct ebpf_cred_info		*creds;
	struct ebpf_tty_dev		*ctty;
	char				*comm;
	struct ebpf_namespace_info	*ns;
	char				*cwd;
	size_t				 cwd_len;
	char				*cgroup;
	size_t				 cgroup_len;
	char				*env;
	size_t				 env_len;
};

static void
ebpf_ctx_to_task(struct quark_queue *qq, struct ebpf_ctx *ebpf_ctx, struct raw_task *task)
{
	task->cap_inheritable = 0; /* unavailable */
	task->cap_permitted = ebpf_ctx->creds->cap_permitted;
	task->cap_effective = ebpf_ctx->creds->cap_effective;
	task->cap_bset = 0; /* unavailable */
	task->cap_ambient = 0; /* unavailable */
	task->start_boottime = ebpf_ctx->pids->start_time_ns;
	task->uid = ebpf_ctx->creds->ruid;
	task->gid = ebpf_ctx->creds->rgid;
	task->suid = ebpf_ctx->creds->suid;
	task->sgid = ebpf_ctx->creds->sgid;
	task->euid = ebpf_ctx->creds->euid;
	task->egid = ebpf_ctx->creds->egid;
	task->pgid = ebpf_ctx->pids->pgid;
	task->sid = ebpf_ctx->pids->sid;
	task->ppid = ebpf_ctx->pids->ppid;
	/* skip exit_* */
	task->tty_major = ebpf_ctx->ctty->major;
	task->tty_minor = ebpf_ctx->ctty->minor;
	task->uts_inonum = ebpf_ctx->ns->uts_inonum;
	task->ipc_inonum = ebpf_ctx->ns->ipc_inonum;
	task->mnt_inonum = ebpf_ctx->ns->mnt_inonum;
	task->net_inonum = ebpf_ctx->ns->net_inonum;
	if (ebpf_ctx->cwd != NULL)
		task->cwd = strndup(ebpf_ctx->cwd, ebpf_ctx->cwd_len);
	if (ebpf_ctx->cgroup != NULL)
		task->cgroup = strndup(ebpf_ctx->cgroup, ebpf_ctx->cgroup_len);
	strlcpy(task->comm, ebpf_ctx->comm, sizeof(task->comm));
	if (ebpf_ctx->env != NULL && ebpf_ctx->env_len > 0) {
		size_t	env_len;

		env_len = ebpf_ctx->env_len > qq->max_env ?
		    qq->max_env : ebpf_ctx->env_len;

		if ((task->env = malloc(env_len)) != NULL) {
			memcpy(task->env, ebpf_ctx->env, env_len);
			task->env_len = env_len;
			task->env[task->env_len - 1] = 0;
		}
	}
}

static struct raw_event *
ebpf_events_to_raw(struct quark_queue *qq, struct ebpf_event_header *ev)
{
	struct raw_event		*raw;
	struct ebpf_varlen_field	*field;
	struct ebpf_ctx			 ebpf_ctx;

	bzero(&ebpf_ctx, sizeof(ebpf_ctx));
	raw = NULL;

	switch (ev->type) {
	case EBPF_EVENT_PROCESS_FORK: {
		struct ebpf_process_fork_event	*fork;

		fork = (struct ebpf_process_fork_event *)ev;
		if ((raw = raw_event_alloc(RAW_WAKE_UP_NEW_TASK)) == NULL)
			goto bad;
		raw->pid = fork->child_pids.tgid;
		raw->time = ev->ts;
		ebpf_ctx.pids = &fork->child_pids;
		ebpf_ctx.creds = &fork->creds;
		ebpf_ctx.ctty = &fork->ctty;
		ebpf_ctx.comm = fork->comm;
		ebpf_ctx.ns = &fork->ns;
		ebpf_ctx.cwd = NULL;
		ebpf_ctx.cgroup = NULL;
		ebpf_ctx.env = NULL;
		ebpf_ctx.env_len = 0;
		/* the macro doesn't take a pointer so we can't pass down :) */
		FOR_EACH_VARLEN_FIELD(fork->vl_fields, field) {
			switch (field->type) {
			case EBPF_VL_FIELD_CWD:
				ebpf_ctx.cwd = field->data;
				ebpf_ctx.cwd_len = field->size;
				break;
			case EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH:
				if (field->size > 0 && *field->data != 0) {
					ebpf_ctx.cgroup = field->data;
					ebpf_ctx.cgroup_len = field->size;
				}
				break;
			default:
				break;
			}
		}
		ebpf_ctx_to_task(qq, &ebpf_ctx, &raw->task);

		break;
	}
	case EBPF_EVENT_PROCESS_EXIT: {
		struct ebpf_process_exit_event	*exit;

		exit = (struct ebpf_process_exit_event *)ev;
		if ((raw = raw_event_alloc(RAW_EXIT_THREAD)) == NULL)
			goto bad;
		raw->pid = exit->pids.tgid;
		raw->time = ev->ts;
		ebpf_ctx.pids = &exit->pids;
		ebpf_ctx.creds = &exit->creds;
		ebpf_ctx.ctty = &exit->ctty;
		ebpf_ctx.comm = exit->comm;
		ebpf_ctx.ns = &exit->ns;
		ebpf_ctx.cwd = NULL;
		ebpf_ctx.cgroup = NULL;
		ebpf_ctx.env = NULL;
		ebpf_ctx.env_len = 0;

		FOR_EACH_VARLEN_FIELD(exit->vl_fields, field) {
			switch (field->type) {
			case EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH:
				if (field->size > 0 && *field->data != 0) {
					ebpf_ctx.cgroup = field->data;
					ebpf_ctx.cgroup_len = field->size;
				}
				break;
			default:
				break;
			}
		}

		raw->task.exit_code = exit->exit_code;
		raw->task.exit_time_event = raw->time;
		ebpf_ctx_to_task(qq, &ebpf_ctx, &raw->task);

		break;
	}
	case EBPF_EVENT_PROCESS_EXEC: {
		struct ebpf_process_exec_event	*exec;

		exec = (struct ebpf_process_exec_event *)ev;
		if ((raw = raw_event_alloc(RAW_EXEC)) == NULL)
			goto bad;
		raw->pid = exec->pids.tgid;
		raw->time = ev->ts;
		raw->exec.flags |= RAW_EXEC_F_EXT;
		ebpf_ctx.pids = &exec->pids;
		ebpf_ctx.creds = &exec->creds;
		ebpf_ctx.ctty = &exec->ctty;
		ebpf_ctx.comm = exec->comm;
		ebpf_ctx.ns = &exec->ns;
		ebpf_ctx.cwd = NULL;
		ebpf_ctx.cgroup = NULL;
		ebpf_ctx.env = NULL;
		ebpf_ctx.env_len = 0;

		FOR_EACH_VARLEN_FIELD(exec->vl_fields, field) {
			switch (field->type) {
			case EBPF_VL_FIELD_CWD:
				ebpf_ctx.cwd = field->data;
				ebpf_ctx.cwd_len = field->size;
				break;
			case EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH:
				if (field->size > 0 && *field->data != 0) {
					ebpf_ctx.cgroup = field->data;
					ebpf_ctx.cgroup_len = field->size;
				}
				break;
			case EBPF_VL_FIELD_FILENAME:
				if (field->size > 0)
					raw->exec.filename = strndup(field->data, field->size);
				/* filename might still be NULL */
				break;
			case EBPF_VL_FIELD_ARGV:
				if (field->size == 0)
					break;
				raw->exec.ext.args = malloc(field->size);
				if (raw->exec.ext.args == NULL)
					break;
				raw->exec.ext.args_len = field->size;
				memcpy(raw->exec.ext.args, field->data,
				    field->size);
				raw->exec.ext.args[field->size - 1] = 0;
				break;
			case EBPF_VL_FIELD_ENV:
				if (field->size == 0)
					break;
				ebpf_ctx.env = field->data;
				ebpf_ctx.env_len = field->size;
				break;
			default:
				break;
			}
		}
		ebpf_ctx_to_task(qq, &ebpf_ctx, &raw->exec.ext.task);

		break;
	}
	case EBPF_EVENT_PROCESS_SETSID: /* FALLTHROUGH */
	case EBPF_EVENT_PROCESS_GETPID: {
		struct ebpf_process_setsid_event	*sid;
		int					 raw_type;

		if (ev->type == EBPF_EVENT_PROCESS_SETSID)
			raw_type = RAW_ID_CHANGE;
		else if (ev->type == EBPF_EVENT_PROCESS_GETPID)
			raw_type = RAW_GETPID;
		else {
			qwarnx("unhandled setsid/getpid type");
			goto bad;
		}

		sid = (struct ebpf_process_setsid_event *)ev;
		if ((raw = raw_event_alloc(raw_type)) == NULL)
			goto bad;
		raw->pid = sid->pids.tgid;
		raw->time = ev->ts;
		ebpf_ctx.pids = &sid->pids;
		ebpf_ctx.creds = &sid->creds;
		ebpf_ctx.ctty = &sid->ctty;
		ebpf_ctx.comm = sid->comm;
		ebpf_ctx.ns = &sid->ns;
		ebpf_ctx.cwd = NULL;
		ebpf_ctx.cgroup = NULL;
		ebpf_ctx.env = NULL;
		ebpf_ctx.env_len = 0;

		ebpf_ctx_to_task(qq, &ebpf_ctx, &raw->task);
		if (raw_type == RAW_ID_CHANGE)
			raw->task.id_change = QUARK_ID_CHANGE_SETSID;

		break;
	}
	case EBPF_EVENT_PROCESS_SETGID: {
		struct ebpf_process_setgid_event	*gid;

		gid = (struct ebpf_process_setgid_event *)ev;
		if ((raw = raw_event_alloc(RAW_ID_CHANGE)) == NULL)
			goto bad;
		raw->pid = gid->pids.tgid;
		raw->time = ev->ts;
		ebpf_ctx.pids = &gid->pids;
		ebpf_ctx.creds = &gid->creds;
		ebpf_ctx.ctty = &gid->ctty;
		ebpf_ctx.comm = gid->comm;
		ebpf_ctx.ns = &gid->ns;
		ebpf_ctx.cwd = NULL;
		ebpf_ctx.cgroup = NULL;
		ebpf_ctx.env = NULL;
		ebpf_ctx.env_len = 0;

		ebpf_ctx_to_task(qq, &ebpf_ctx, &raw->task);
		raw->task.id_change = QUARK_ID_CHANGE_SETGID;

		/*
		 * We get the SETGID event before it took place, but after it
		 * succeeded. So copy the new ones into the task.
		 */
		raw->task.euid = gid->new_euid;
		raw->task.egid = gid->new_egid;
		raw->task.gid = gid->new_rgid;
		raw->task.uid = gid->new_ruid;

		break;
	}
	case EBPF_EVENT_PROCESS_SETUID: {
		struct ebpf_process_setuid_event	*uid;

		uid = (struct ebpf_process_setuid_event *)ev;
		if ((raw = raw_event_alloc(RAW_ID_CHANGE)) == NULL)
			goto bad;
		raw->pid = uid->pids.tgid;
		raw->time = ev->ts;
		ebpf_ctx.pids = &uid->pids;
		ebpf_ctx.creds = &uid->creds;
		ebpf_ctx.ctty = &uid->ctty;
		ebpf_ctx.comm = uid->comm;
		ebpf_ctx.ns = &uid->ns;
		ebpf_ctx.cwd = NULL;
		ebpf_ctx.cgroup = NULL;
		ebpf_ctx.env = NULL;
		ebpf_ctx.env_len = 0;

		ebpf_ctx_to_task(qq, &ebpf_ctx, &raw->task);
		raw->task.id_change = QUARK_ID_CHANGE_SETUID;

		/*
		 * We get the SETUID event before it took place, but after it
		 * succeeded. So copy the new ones into the task.
		 */
		raw->task.euid = uid->new_euid;
		raw->task.egid = uid->new_egid;
		raw->task.gid = uid->new_rgid;
		raw->task.uid = uid->new_ruid;

		break;
	}
	case EBPF_EVENT_NETWORK_CONNECTION_ACCEPTED:
	case EBPF_EVENT_NETWORK_CONNECTION_ATTEMPTED:
	case EBPF_EVENT_NETWORK_CONNECTION_CLOSED: {
		struct ebpf_net_event	*net;
		struct raw_sock_conn	*conn;

		net = (struct ebpf_net_event *)ev;
		if ((raw = raw_event_alloc(RAW_SOCK_CONN)) == NULL)
			goto bad;

		raw->pid = net->pids.tgid;
		raw->time = ev->ts;
		conn = &raw->sock_conn;

		if (net->net.family == EBPF_NETWORK_EVENT_AF_INET) {
			conn->local.af = AF_INET;
			memcpy(&conn->local.u, net->net.saddr, 4);

			conn->remote.af = AF_INET;
			memcpy(&conn->remote.u, net->net.daddr, 4);
		} else if (net->net.family == EBPF_NETWORK_EVENT_AF_INET6) {
			conn->local.af = AF_INET6;
			memcpy(&conn->local.u, net->net.saddr6, 16);

			conn->remote.af = AF_INET6;
			memcpy(&conn->remote.u, net->net.daddr6, 16);
		} else
			goto bad;

		conn->local.port = htons(net->net.sport);
		conn->remote.port = htons(net->net.dport);

		switch (ev->type) {
		case EBPF_EVENT_NETWORK_CONNECTION_ACCEPTED:
			raw->sock_conn.conn = SOCK_CONN_ACCEPT;
			break;
		case EBPF_EVENT_NETWORK_CONNECTION_ATTEMPTED:
			raw->sock_conn.conn = SOCK_CONN_CONNECT;
			break;
		case EBPF_EVENT_NETWORK_CONNECTION_CLOSED:
			raw->sock_conn.conn = SOCK_CONN_CLOSE;
			raw->sock_conn.bytes_received = net->net.tcp.close.bytes_received;
			raw->sock_conn.bytes_sent = net->net.tcp.close.bytes_sent;
			break;
		default:
			goto bad;
		}

		break;
	}
	case EBPF_EVENT_NETWORK_DNS_PKT: {
		struct ebpf_dns_event	*dns;
		size_t			 cap_len;
		struct quark_packet	*packet;

		dns = (struct ebpf_dns_event *)ev;
		if ((raw = raw_event_alloc(RAW_PACKET)) == NULL)
			goto bad;
		raw->pid = dns->tgid;
		raw->time = ev->ts;

		cap_len = MIN(dns->cap_len, QUARK_MAX_PACKET);
		raw->packet.quark_packet = calloc(1, sizeof(*raw->packet.quark_packet) + cap_len);
		if (raw->packet.quark_packet == NULL)
			goto bad;
		packet = raw->packet.quark_packet;

		switch (dns->direction) {
		case EBPF_NETWORK_DIR_EGRESS:
			packet->direction = QUARK_PACKET_DIR_EGRESS;
			break;
		case EBPF_NETWORK_DIR_INGRESS:
			packet->direction = QUARK_PACKET_DIR_INGRESS;
			break;
		default:
			goto bad;
		}

		packet->origin = QUARK_PACKET_ORIGIN_DNS;
		packet->orig_len = dns->orig_len;
		packet->cap_len = cap_len;
		memcpy(packet->data, dns->packet, cap_len);

		break;
	}
	case EBPF_EVENT_FILE_CREATE: /* FALLTHROUGH */
	case EBPF_EVENT_FILE_DELETE: /* FALLTHROUGH */
	case EBPF_EVENT_FILE_MODIFY: /* FALLTHROUGH */
	case EBPF_EVENT_FILE_OPEN_WRITE: /* FALLTHROUGH */
	case EBPF_EVENT_FILE_RENAME: /* FALLTHROUGH */
	case EBPF_EVENT_FILE_LINK: {
		struct ebpf_file_info		*info;
		const char			*path, *old_path, *sym_target;
		struct ebpf_varlen_fields_start *vl;
		size_t				 path_len, sym_target_len, old_path_len;
		size_t				 alloc_len, tmp_len;
		struct quark_file		*file;
		u32				 op_mask, change_mask, dummy;

		if ((raw = raw_event_alloc(RAW_FILE)) == NULL)
			goto bad;

		raw->time = ev->ts;

		/*
		 * Cope with the weird ebpf layout structures
		 */
		info = NULL;
		vl = NULL;
		op_mask = 0;
		change_mask = 0;
		switch (ev->type) {
		case EBPF_EVENT_FILE_CREATE: {
			struct ebpf_file_create_event *create =
			    (struct ebpf_file_create_event *)ev;
			info = &create->finfo;
			vl = &create->vl_fields;
			raw->pid = create->pids.tgid;
			op_mask = QUARK_FILE_OP_CREATE;
			break;
		}
		case EBPF_EVENT_FILE_OPEN_WRITE: {
			/* Sent in the create layout */
			struct ebpf_file_create_event *open_write =
			    (struct ebpf_file_create_event *)ev;
			info = &open_write->finfo;
			vl = &open_write->vl_fields;
			raw->pid = open_write->pids.tgid;
			op_mask = QUARK_FILE_OP_MODIFY;
			change_mask = QUARK_FILE_CH_OPEN_WRITE;
			break;
		}
		case EBPF_EVENT_FILE_DELETE: {
			struct ebpf_file_delete_event *delete =
			    (struct ebpf_file_delete_event *)ev;
			info = &delete->finfo;
			vl = &delete->vl_fields;
			raw->pid = delete->pids.tgid;
			op_mask = QUARK_FILE_OP_REMOVE;
			break;
		}
		case EBPF_EVENT_FILE_MODIFY: {
			struct ebpf_file_modify_event *modify =
			    (struct ebpf_file_modify_event *)ev;
			info = &modify->finfo;
			vl = &modify->vl_fields;
			raw->pid = modify->pids.tgid;
			op_mask = QUARK_FILE_OP_MODIFY;
			switch (modify->change_type) {
			case EBPF_FILE_CHANGE_TYPE_CONTENT:
				change_mask = QUARK_FILE_CH_CONTENT;
				break;
			case EBPF_FILE_CHANGE_TYPE_PERMISSIONS:
				change_mask = QUARK_FILE_CH_PERMS;
				break;
			case EBPF_FILE_CHANGE_TYPE_OWNER:
				change_mask = QUARK_FILE_CH_OWNER;
				break;
			case EBPF_FILE_CHANGE_TYPE_XATTRS:
				change_mask = QUARK_FILE_CH_XATTRS;
				break;
			default:
				break;
			}
			break;
		}
		case EBPF_EVENT_FILE_RENAME:	/* FALLTHROUGH */
		case EBPF_EVENT_FILE_LINK: {
			/* A link has the layout of a rename */
			struct ebpf_file_rename_event *rename =
			    (struct ebpf_file_rename_event *)ev;
			info = &rename->finfo;
			vl = &rename->vl_fields;
			raw->pid = rename->pids.tgid;
			op_mask = ev->type == EBPF_EVENT_FILE_LINK ?
			    QUARK_FILE_OP_LINK : QUARK_FILE_OP_MOVE;
			break;
		}
		default:
			qwarnx("unhandled file event type %lu", ev->type);
			goto bad;
		}

		if (info == NULL) {
			qwarnx("no info");
			goto bad;
		}

		path = old_path = sym_target = NULL;
		path_len = old_path_len = sym_target_len = tmp_len = 0;

		FOR_EACH_VARLEN_FIELD_PTR(vl, field, dummy) {
			switch (field->type) {
			case EBPF_VL_FIELD_PATH:	/* FALLTHROUGH */
			case EBPF_VL_FIELD_NEW_PATH:
				tmp_len = strlen(field->data);
				if (tmp_len > 0) {
					path = field->data;
					path_len = tmp_len + 1; /* with NUL */
				}
				break;
			case EBPF_VL_FIELD_SYMLINK_TARGET_PATH:
				tmp_len = strlen(field->data);
				if (tmp_len > 0) {
					sym_target = field->data;
					sym_target_len = tmp_len + 1; /* with NUL */
				}
				break;
			case EBPF_VL_FIELD_OLD_PATH:
				tmp_len = strlen(field->data);
				if (tmp_len > 0) {
					old_path = field->data;
					old_path_len = tmp_len + 1; /* with NUL */
				}
				break;
			case EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH: /* ignored */
				break;
			default:
				qwarnx("unhandled field type %d", field->type);
				goto bad;
			}
		}

		if (path == NULL) {
			qwarnx("no path");
			goto bad;
		}

		/*
		 * Calculate allocation length, it is the size of the structure
		 * plus enough storage for all the 3 paths, path + old_path +
		 * sym_target. The paths all reside in storage and we point to
		 * their offsets, this way we have just one block allocation
		 * from ring_buffer all the way up to the user, and we don't
		 * have to manage memory for it.
		 */
		alloc_len = sizeof(*raw->file.quark_file);
		alloc_len += path_len;
		if (old_path != NULL)
			alloc_len += old_path_len; /* NUL already in old_path_len */
		if (sym_target != NULL)
			alloc_len += sym_target_len; /* NUL already in sym_target_len */
		alloc_len++;			     /* extra NUL for paranoia */

		raw->file.quark_file = calloc(1, alloc_len);
		if (raw->file.quark_file == NULL)
			goto bad;
		file = raw->file.quark_file;
		file->path = file->storage;
		memcpy((char *)file->path, path, path_len);
		if (old_path && old_path_len > 0) {
			file->old_path = file->storage + path_len;
			memcpy((char *)file->old_path, old_path, old_path_len);
		}
		if (sym_target && sym_target_len > 0) {
			file->sym_target = file->storage + path_len +
			    old_path_len;
			memcpy((char *)file->sym_target, sym_target, sym_target_len);
		}

		file->inode = info->inode;
		file->atime = info->atime;
		file->mtime = info->mtime;
		file->ctime = info->ctime;
		file->size = info->size;
		file->mode = info->mode;
		file->uid = info->uid;
		file->gid = info->gid;
		file->op_mask = op_mask;
		file->change_mask = change_mask;

		break;
	}
	case EBPF_EVENT_FILE_ACCESS: {
		struct ebpf_file_access_event	*access;
		struct quark_file_access	*qfa;
		const char			*path, *sym_target;
		size_t				 path_len, sym_target_len;
		size_t				 alloc_len, tmp_len, off;
		u32				 dummy;

		access = (struct ebpf_file_access_event *)ev;
		if ((raw = raw_event_alloc(RAW_FILE_ACCESS)) == NULL)
			goto bad;

		raw->pid = access->pids.tgid;
		raw->time = ev->ts;

		path = sym_target = NULL;
		path_len = sym_target_len = 0;

		FOR_EACH_VARLEN_FIELD_PTR(&access->vl_fields, field, dummy) {
			switch (field->type) {
			case EBPF_VL_FIELD_PATH:	/* FALLTHROUGH */
			case EBPF_VL_FIELD_SYMLINK_TARGET_PATH:
				tmp_len = strnlen(field->data, field->size);
				if (tmp_len == field->size) {
					qwarnx("unterminated file access path");
					goto bad;
				}
				if (tmp_len == 0)
					break;
				if (field->type == EBPF_VL_FIELD_PATH) {
					path = field->data;
					path_len = tmp_len + 1; /* with NUL */
				} else {
					sym_target = field->data;
					sym_target_len = tmp_len + 1;
				}
				break;
			case EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH: /* ignored */
				break;
			default:
				qwarnx("unhandled field type %d", field->type);
				goto bad;
			}
		}

		if (path == NULL) {
			qwarnx("no path");
			goto bad;
		}

		/* Same single block layout as quark_file */
		alloc_len = sizeof(*raw->file_access.quark_file_access);
		alloc_len += path_len + sym_target_len;
		alloc_len++;			     /* extra NUL for paranoia */

		raw->file_access.quark_file_access = calloc(1, alloc_len);
		if (raw->file_access.quark_file_access == NULL)
			goto bad;
		qfa = raw->file_access.quark_file_access;
		off = 0;
		qfa->path = qfa->storage + off;
		memcpy(qfa->storage + off, path, path_len);
		off += path_len;
		if (sym_target != NULL) {
			qfa->sym_target = qfa->storage + off;
			memcpy(qfa->storage + off, sym_target, sym_target_len);
			off += sym_target_len;
		}

		qfa->inode = access->finfo.inode;
		qfa->size = access->finfo.size;
		qfa->mode = access->finfo.mode;
		qfa->uid = access->finfo.uid;
		qfa->gid = access->finfo.gid;
		qfa->open_flags = access->open_flags;
		qfa->fmode = access->fmode;

		break;
	}
	case EBPF_EVENT_PROCESS_PTRACE: {
		struct ebpf_process_ptrace_event *ptrace;
		struct quark_ptrace *qptrace;

		ptrace = (struct ebpf_process_ptrace_event *)ev;
		if ((raw = raw_event_alloc(RAW_PTRACE)) == NULL)
			goto bad;

		raw->pid = ptrace->pids.tgid;
		raw->time = ev->ts;

		qptrace = &raw->ptrace.quark_ptrace;
		qptrace->child_pid = ptrace->child_pid;
		qptrace->request = ptrace->request;
		qptrace->addr = ptrace->addr;
		qptrace->data = ptrace->data;

		break;
	}
	case EBPF_EVENT_PROCESS_MPROTECT: {
		struct ebpf_process_mprotect_event *mprotect;
		struct quark_mprotect *qmprotect;

		mprotect = (struct ebpf_process_mprotect_event *)ev;
		if ((raw = raw_event_alloc(RAW_MPROTECT)) == NULL)
			goto bad;

		raw->pid = mprotect->pids.tgid;
		raw->time = ev->ts;

		qmprotect = &raw->mprotect.quark_mprotect;
		qmprotect->vma_start = mprotect->vma_start;
		qmprotect->vma_end = mprotect->vma_end;
		qmprotect->prev_prot = mprotect->prev_prot;
		qmprotect->req_prot = mprotect->req_prot;
		qmprotect->effective_prot = mprotect->effective_prot;
		qmprotect->inode = mprotect->inode;
		qmprotect->dev_major = mprotect->dev_major;
		qmprotect->dev_minor = mprotect->dev_minor;
		qmprotect->file_backed = mprotect->file_backed;
		qmprotect->path = NULL;

		FOR_EACH_VARLEN_FIELD(mprotect->vl_fields, field) {
			switch (field->type) {
			case EBPF_VL_FIELD_PATH:
				if (field->size > 0)
					qmprotect->path =
					    strndup(field->data, field->size);
				break;
			default:
				qwarnx("unhandled field type %d", field->type);
				break;
			}
		}

		break;
	}
	case EBPF_EVENT_PROCESS_BPF: {
		struct ebpf_process_bpf_event	*bpf;
		struct quark_bpf		*qbpf;

		bpf = (struct ebpf_process_bpf_event *)ev;
		if ((raw = raw_event_alloc(RAW_BPF)) == NULL)
			goto bad;

		raw->pid = bpf->pids.tgid;
		raw->time = ev->ts;

		qbpf = &raw->bpf.quark_bpf;
		qbpf->start_time_ns = bpf->pids.start_time_ns;
		qbpf->tgid = bpf->pids.tgid;
		qbpf->ret = bpf->ret;
		qbpf->cmd = bpf->cmd;
		qbpf->kind = bpf->kind;
		qbpf->id = bpf->id;
		qbpf->tid = bpf->pids.tid;
		qbpf->valid = bpf->valid;
		qbpf->type = bpf->type;
		qbpf->attach_type = bpf->attach_type;
		qbpf->flags = bpf->flags;
		qbpf->insn_cnt = bpf->insn_cnt;
		/* A failed load can contain a non-terminated requested name. */
		memcpy(qbpf->name, bpf->name, sizeof(qbpf->name) - 1);

		break;
	}
	case EBPF_EVENT_PROCESS_LOAD_MODULE: {
		struct ebpf_process_load_module_event *module;
		struct quark_module_load	*qml;
		char				*filename, *version, *src_version;

		module = (struct ebpf_process_load_module_event *)ev;
		if ((raw = raw_event_alloc(RAW_MODULE_LOAD)) == NULL)
			goto bad;

		raw->pid = module->pids.tgid;
		raw->time = ev->ts;

		filename = version = src_version = NULL;
		FOR_EACH_VARLEN_FIELD(module->vl_fields, field) {
			switch (field->type) {
			case EBPF_VL_FIELD_FILENAME:
				if (field->size > 0)
					filename = strndup(field->data, field->size);
				break;
			case EBPF_VL_FIELD_MOD_VERSION:
				if (field->size > 0)
					version = strndup(field->data, field->size);
				break;
			case EBPF_VL_FIELD_MOD_SRCVERSION:
				if (field->size > 0)
					src_version = strndup(field->data, field->size);
				break;
			default:
				qwarnx("unhandled field type %d", field->type);
				free(filename);
				free(version);
				free(src_version);
				goto bad;
			}
		}

		qml = calloc(1, sizeof(*qml));
		if (qml == NULL || filename == NULL ||
		    version == NULL || src_version == NULL) {
			free(qml);
			free(filename);
			free(version);
			free(src_version);
			qwarn("alloc module load event");
			goto bad;
		}

		qml->name = filename;
		qml->version = version;
		qml->src_version = src_version;
		qml->taints = module->taints;
		raw->module_load.quark_module_load = qml;

		break;
	}
	case EBPF_EVENT_PROCESS_SHMGET: {
		struct ebpf_process_shmget_event	*shm;
		struct quark_shm			*qshm;

		shm = (struct ebpf_process_shmget_event *)ev;
		if ((raw = raw_event_alloc(RAW_SHM)) == NULL)
			goto bad;

		raw->pid = shm->pids.tgid;
		raw->time = ev->ts;

		if ((qshm = calloc(1, sizeof(*qshm))) == NULL)
			goto bad;
		qshm->kind = QUARK_SHM_SHMGET;
		qshm->shmget_key = shm->key;
		qshm->shmget_size = shm->size;
		qshm->shmget_shmflg = shm->shmflg;
		raw->shm.quark_shm = qshm;

		break;
	}
	case EBPF_EVENT_PROCESS_MEMFD_CREATE: {
		struct ebpf_process_memfd_create_event	*memfd;
		struct quark_shm			*qshm;
		char					*path;

		memfd = (struct ebpf_process_memfd_create_event *)ev;
		if ((raw = raw_event_alloc(RAW_SHM)) == NULL)
			goto bad;

		raw->pid = memfd->pids.tgid;
		raw->time = ev->ts;

		path = NULL;
		FOR_EACH_VARLEN_FIELD(memfd->vl_fields, field) {
			if (field->type == EBPF_VL_FIELD_FILENAME &&
			    field->size > 0) {
				path = strndup(field->data, field->size);
				break;
			}
		}
		if (path == NULL) {
			qwarnx("invalid memfd_create event");
			goto bad;
		}

		if ((qshm = calloc(1, sizeof(*qshm))) == NULL) {
			free(path);
			goto bad;
		}
		qshm->kind = QUARK_SHM_MEMFD_CREATE;
		qshm->memfd_create_flags = memfd->flags;
		qshm->path = path;
		raw->shm.quark_shm = qshm;

		break;
	}
	case EBPF_EVENT_FILE_SHMEM_OPEN: /* FALLTHROUGH */
	case EBPF_EVENT_FILE_MEMFD_OPEN: {
		struct ebpf_file_create_event	*create;
		struct quark_shm		*qshm;
		char				*path;

		/*
		 * Path from MEMFD_OPEN is broken, see:
		 * https://github.com/elastic/quark/issues/255
		 */
		if (ev->type == EBPF_EVENT_FILE_MEMFD_OPEN)
			goto bad;

		create = (struct ebpf_file_create_event *)ev;
		if ((raw = raw_event_alloc(RAW_SHM)) == NULL)
			goto bad;

		raw->pid = create->pids.tgid;
		raw->time = ev->ts;

		path = NULL;
		FOR_EACH_VARLEN_FIELD(create->vl_fields, field) {
			if (field->type == EBPF_VL_FIELD_PATH &&
			    field->size > 0) {
				path = strndup(field->data, field->size);
				break;
			}
		}
		if (path == NULL) {
			qwarnx("invalid {shmem,memfd}_create event");
			goto bad;
		}

		if ((qshm = calloc(1, sizeof(*qshm))) == NULL) {
			free(path);
			goto bad;
		}
		if (ev->type == EBPF_EVENT_FILE_SHMEM_OPEN)
			qshm->kind = QUARK_SHM_SHM_OPEN;
		else if (ev->type == EBPF_EVENT_FILE_MEMFD_OPEN)
			qshm->kind = QUARK_SHM_MEMFD_OPEN;
		qshm->path = path;
		raw->shm.quark_shm = qshm;

		break;
	}
	case EBPF_EVENT_PROCESS_TTY_WRITE: {
		struct ebpf_process_tty_write_event	*tty;
		struct quark_tty			*qtty;
		size_t					 alloc_len, data_len;
		void					*data;

		tty = (struct ebpf_process_tty_write_event *)ev;
		if ((raw = raw_event_alloc(RAW_TTY)) == NULL)
			goto bad;

		data = NULL;
		data_len = 0;
		FOR_EACH_VARLEN_FIELD(tty->vl_fields, field) {
			if (field->type == EBPF_VL_FIELD_TTY_OUT &&
			    field->size > 0) {
				data = field->data;
				data_len = field->size;
				break;
			}
		}
		if (data == NULL) {
			qwarnx("tty write without data");
			goto bad;
		}

		raw->pid = tty->pids.tgid;
		raw->time = ev->ts;

		/*
		 * A tty_write doesn't necessarily end with a NUL, but we will
		 * add one anyway for users that screw up.
		 */
		alloc_len = sizeof(*qtty) + data_len + 1; /* extra for NUL */
		if ((qtty = malloc(alloc_len)) == NULL)
			goto bad;

		qtty->major = tty->tty.major;
		qtty->minor = tty->tty.minor;
		qtty->cols = tty->tty.winsize.cols;
		qtty->rows = tty->tty.winsize.rows;
		qtty->cflag = tty->tty.termios.c_cflag;
		qtty->iflag = tty->tty.termios.c_iflag;
		qtty->lflag = tty->tty.termios.c_lflag;
		qtty->oflag = tty->tty.termios.c_oflag;
		qtty->truncated = tty->tty_out_truncated;

		qtty->next = NULL;
		qtty->total_len = data_len;
		qtty->data_len = data_len;
		memcpy(qtty->data, data, data_len);
		qtty->data[data_len] = 0;

		raw->tty.quark_tty = qtty;

		break;
	}
	default:
		qwarnx("unhandled type %lu", ev->type);
		goto bad;
	}

	if (unlikely(raw->pid == 0)) {
		qwarnx("raw->pid is not set, did you forget me :( ?");
		goto bad;
	}

	return (raw);

bad:
	if (raw != NULL)
		raw_event_free(raw);

	return (NULL);
}

static int
bpf_ringbuf_cb(void *vqq, void *vdata, size_t len)
{
	struct quark_queue		*qq = vqq;
	struct ebpf_event_header	*ev = vdata;
	struct quark_event		*qev;
	struct raw_event		*raw;

	if (qq->flags & QQ_BYPASS) {
		qev = &qq->event_storage;
		qev->bypass = ev;
		qev->events = QUARK_EV_BYPASS;
	} else {
		raw = ebpf_events_to_raw(qq, ev);
		if (raw != NULL && raw_event_insert(qq, raw) == -1)
			raw_event_free(raw);
	}

	return (0);
}

/*
 * Lookup where cgroup2 is mounted, if it's not, try to mount it ourselves, if
 * so, fill unmount_path with the temporary cgroup2 path that must be unmounted
 * by calling cgroup2_umount_tmp().
 */
static void
cgroup2_umount_tmp(char **path)
{
	if (path == NULL || *path == NULL)
		return;
	if (umount(*path) == -1)
		qwarn("can't umount temporary cgroup2 at %s, "
		    "mount point will dangle!", *path);
	else if (rmdir(*path) == -1)
		qwarn("can't unlink temporary cgroup2 at %s, "
		    "directory will dangle!", *path);
	free(*path);
	*path = NULL;
}

static int
cgroup2_open_fd(char **umount_path)
{
	char	*save_line, *save_field, *file_buf;
	char	*line, *path, *mount_path, *fs;
	char	 template[] = "/tmp/quark_cgroup2_mount.XXXXXX";
	int	 fd, did_mount, did_mkdir;

	if (umount_path == NULL) {
		qwarnx("no umount_path, bailing");
		return (-1);
	}

	fd = -1;
	path = NULL;
	*umount_path = NULL;
	did_mount = did_mkdir = 0;

	if ((file_buf = load_file_path_nostat("/proc/mounts", NULL)) == NULL) {
		qwarn("load_file_path_nostat /proc/mounts");
		goto fail;
	}

	/*
	 * Search for the cgroup2 mount, if found, point path to mount point.
	 */
	for (line = strtok_r(file_buf, "\n", &save_line);
	     line != NULL;
	     line = strtok_r(NULL, "\n", &save_line)) {
		/*
		 * Fields are device, mount point, filesystem type; parse them
		 * in place instead of copying into fixed-size stack buffers.
		 */
		if (strtok_r(line, " \t", &save_field) == NULL)
			continue;
		if ((mount_path = strtok_r(NULL, " \t", &save_field)) == NULL)
			continue;
		if ((fs = strtok_r(NULL, " \t", &save_field)) == NULL)
			continue;
		if (strcmp(fs, "cgroup2"))
			continue;
		path = mount_path;
		break;
	}

	/*
	 * No cgroup2 mount found, try to mount it ourselves at
	 * /tmp/quark_cgroup2_mount.XXXXX.
	 * If we succeed, we must pass the mounting point up to the caller, so
	 * it can umount after the probes are loaded.
	 */
	if (path == NULL) {
		if ((path = mkdtemp(template)) == NULL) {
			qwarn("mkdtemp %s", template);
			goto fail;
		}
		did_mkdir = 1;
		qwarnx("no cgroup2 mount found, will try mounting it "
		    "ourselves at %s", path);

		if (mount(NULL, path, "cgroup2", 0, NULL) == -1) {
			qwarn("mount %s", path);
			goto fail;
		}
		did_mount = 1;

		/*
		 * Dup the mounting point so that our caller can unmount it
		 * after it used the file descriptor.
		 */
		if ((*umount_path = strdup(path)) == NULL) {
			qwarn("strdup");
			goto fail;
		}
	}

	if ((fd = open(path, O_RDONLY)) == -1) {
		qwarn("open %s", path);
		goto fail;
	}

	free(file_buf);

	return (fd);

fail:
	if (fd != -1)
		close(fd);
	if (*umount_path != NULL) {
		free(*umount_path);
		*umount_path = NULL;
	}
	if (did_mount && umount(path) == -1)
		qwarn("can't umount temporary cgroup2 at %s, "
		    "mount point will dangle!", path);
	/* NOTE rmdir will fail if umount failed, we don't care */
	if (did_mkdir && rmdir(path) == -1)
		qwarn("can't unlink temporary cgroup2 at %s, "
		    "directory will dangle!", path);
	/* path may point into file_buf, only free after path is done */
	free(file_buf);

	return (-1);
}

/*
 * Look up the kallsyms type of each of names[], 0 if absent, '?' if it shows
 * more than once. Module symbols ("[module]" after the name) are skipped.
 * Returns -1 if /proc/kallsyms can't be read or gives no symbol, masked or
 * empty, so the caller can fall back to BTF alone.
 */
static int
kallsyms_types(const char *const names[], char types[], size_t n,
    const char *filter)
{
	char	 address[32], type, name[128], module[2], *line = NULL;
	size_t	 capacity = 0, i;
	int	 parsed = 0, bad;
	FILE	*fp;

	if ((fp = fopen("/proc/kallsyms", "re")) == NULL)
		return (-1);
	for (i = 0; i < n; i++)
		types[i] = 0;
	while (getline(&line, &capacity, fp) != -1) {
		parsed = 1;
		/* Most lines can't match, skip them before sscanf */
		if (strstr(line, filter) == NULL)
			continue;
		if (sscanf(line, "%31s %c %127s %1s", address, &type, name,
		    module) != 3)
			continue;
		for (i = 0; i < n; i++) {
			if (strcmp(name, names[i]) == 0)
				types[i] = types[i] == 0 ? type : '?';
		}
	}
	bad = ferror(fp) || !parsed;
	free(line);
	fclose(fp);

	return (bad ? -1 : 0);
}

enum link_hook {
	LINK_HOOK_NONE,
	LINK_HOOK_DO_LINKAT,
	LINK_HOOK_FILENAME_LINKAT
};

static const char *const link_syms[] = { "do_linkat", "filename_linkat" };

/* kallsyms types of link_syms[], read once per queue open */
struct link_kallsyms {
	int	ok;
	char	types[nitems(link_syms)];
};

/*
 * Where link sets its state: do_linkat, renamed filename_linkat in 7.0. From
 * 5.9 to 5.14 do_linkat is static, and the compiler may inline it or split it
 * (do_linkat.part.0), which leaves no symbol to probe. The kernels we checked
 * keep it whole, but rather than fail the queue, take the first name that is
 * in BTF and once in kallsyms, and give no link events if there is none.
 * kallsyms catches a split function that an older pahole still lists in BTF;
 * if it can't be read, BTF decides alone. vfs_link is exported.
 */
static enum link_hook
link_hook(struct btf *btf, const struct link_kallsyms *ks)
{
	enum link_hook		hooks[] = {
		LINK_HOOK_DO_LINKAT, LINK_HOOK_FILENAME_LINKAT
	};
	size_t			i;

	if (btf_number_of_params(btf, "vfs_link") == -1)
		return (LINK_HOOK_NONE);
	for (i = 0; i < nitems(hooks); i++) {
		if (btf_number_of_params(btf, link_syms[i]) == -1)
			continue;
		if (ks->ok && ks->types[i] != 't' && ks->types[i] != 'T')
			continue;
		return (hooks[i]);
	}

	return (LINK_HOOK_NONE);
}

static void
link_hook_autoload(struct bpf_probes *p, enum link_hook hook, int use_fentry)
{
	static const char *const hook_names[] = {
		"none", "do_linkat", "filename_linkat"
	};

	qdebugx("link hook: %s", hook_names[hook]);
	switch (hook) {
	case LINK_HOOK_NONE:
		return;
	case LINK_HOOK_DO_LINKAT:
		if (use_fentry) {
			bpf_program__set_autoload(p->progs.fentry__do_linkat, 1);
			bpf_program__set_autoload(p->progs.fexit__do_linkat, 1);
		} else {
			bpf_program__set_autoload(p->progs.kprobe__do_linkat, 1);
			bpf_program__set_autoload(p->progs.kretprobe__do_linkat, 1);
		}
		break;
	case LINK_HOOK_FILENAME_LINKAT:
		if (use_fentry) {
			bpf_program__set_autoload(p->progs.fentry__filename_linkat, 1);
			bpf_program__set_autoload(p->progs.fexit__filename_linkat, 1);
		} else {
			bpf_program__set_autoload(p->progs.kprobe__filename_linkat, 1);
			bpf_program__set_autoload(p->progs.kretprobe__filename_linkat, 1);
		}
		break;
	}
	if (use_fentry) {
		bpf_program__set_autoload(p->progs.fentry__vfs_link, 1);
		bpf_program__set_autoload(p->progs.fexit__vfs_link, 1);
	} else {
		bpf_program__set_autoload(p->progs.kprobe__vfs_link, 1);
		bpf_program__set_autoload(p->progs.kretprobe__vfs_link, 1);
	}
}

static int
relo_ret(struct btf *btf, int *loc, const char *func)
{
	*loc = btf_number_of_params(btf, func);
	if (*loc == -1)
		qwarnx("can't relocate return for %s", func);

	return (*loc);
}

static int
relo_param(struct btf *btf, int *loc, const char *func, const char *param)
{
	*loc = btf_index_of_param(btf, func, param);
	if (*loc == -1)
		qwarnx("can't relocate parameter %s on function %s",
		    param, func);

	return (*loc);
}

static int
relo_member(struct btf *btf, int *loc, const char *struct_name,
    const char *member)
{
	char dotname[512];

	*loc = -1;

	if (snprintf(dotname, sizeof(dotname), "%s.%s", struct_name, member)
	    >= (int)sizeof(dotname)) {
		qwarnx("buffer too small");
		return (-1);
	}

	*loc = btf_root_offset(btf, dotname, 0);

	return (*loc);
}

static struct bpf_probes *
open_probes(void)
{
	struct bpf_object_open_opts	 opts, *op;
	const char			*custom_path;

	op = NULL;
	if ((custom_path = getenv("QUARK_BTF_PATH")) != NULL) {
		bzero(&opts, sizeof(opts));
		opts.sz = sizeof(opts);
		opts.btf_custom_path = custom_path;
		op = &opts;
	}

	return (bpf_probes__open_opts(op));
}

/*
 * Two ways to take a map out of a stranger's hands, both since Linux 5.2:
 * BPF_F_RDONLY_PROG makes the verifier reject any program that writes to it,
 * BPF_MAP_FREEZE rejects any further write from userspace, through any fd.
 * Older kernels reject the flag and the command themselves, so probe with a
 * throwaway map and report what the kernel takes.
 */
#define BPF_HARDEN_RDONLY_PROG	(1 << 0)
#define BPF_HARDEN_FREEZE	(1 << 1)

static int
bpf_map_harden_supported(void)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_RDONLY_PROG);
	int	fd, r;

	r = 0;
	fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(u32), sizeof(u32),
	    1, &opts);
	if (fd < 0) {
		/* Only EINVAL means the kernel doesn't know the flag */
		if (errno != EINVAL)
			qwarn("bpf_map_create BPF_F_RDONLY_PROG probe");
		return (0);
	}
	r |= BPF_HARDEN_RDONLY_PROG;
	if (bpf_map_freeze(fd) == 0)
		r |= BPF_HARDEN_FREEZE;
	else if (errno != EINVAL)
		qwarn("bpf_map_freeze probe");
	close(fd);

	return (r);
}

/*
 * Everything but the trusted map and the ring buffer is written only by the
 * probes: state, scratch space, dedup and attribution tables. Freeze them so
 * no process can plant or erase our state through bpf(2); a stranger could
 * otherwise pre-mark its own mprotect transitions as seen, or poison socket
 * attribution. libbpf freezes its own .rodata already, skip the internal
 * maps. Maps that were not created (autocreate off) still have a placeholder
 * fd from libbpf, so skip them by autocreate, not by fd.
 *
 * Best effort: the probe above only proves the kernel freezes a plain hash
 * map, a backport could still refuse another type. A map left unfrozen is
 * the state we had before hardening, not a reason to refuse to open, so
 * warn and carry on.
 */
static void
bpf_maps_freeze(struct bpf_probes *p)
{
	struct bpf_map	*m;
	int		 fd;

	bpf_object__for_each_map(m, p->obj) {
		if (m == p->maps.elastic_ebpf_events_trusted_pids ||
		    m == p->maps.ringbuf || bpf_map__is_internal(m) ||
		    !bpf_map__autocreate(m))
			continue;
		if ((fd = bpf_map__fd(m)) < 0)
			continue;
		if (bpf_map_freeze(fd) != 0)
			qwarn("bpf_map_freeze %s, map stays writable "
			    "from userspace", bpf_map__name(m));
	}
}

/*
 * A kprobe attaches but never fires while kprobes are disabled.
 * Without debugfs, assume they are enabled.
 */
static int
kprobes_enabled(void)
{
	int	fd;
	char	c;

	c = '1';
	if ((fd = open("/sys/kernel/debug/kprobes/enabled",
	    O_RDONLY|O_CLOEXEC)) != -1) {
		if (read(fd, &c, 1) != 1)
			c = '1';
		close(fd);
	}

	return (c != '0');
}

/*
 * The exit kprobe, or fentry if kprobes are disabled, where a kprobe attaches
 * but never fires, or if the kprobe can't be attached.
 */
static int
bpf_attach_exit(struct bpf_probes *p)
{
	if (kprobes_enabled()) {
		p->links.kprobe__disassociate_ctty =
		    bpf_program__attach(p->progs.kprobe__disassociate_ctty);
		if (p->links.kprobe__disassociate_ctty != NULL)
			return (0);
		qwarn("bpf_program__attach kprobe__disassociate_ctty, "
		    "exit uses fentry");
	} else
		qwarnx("kprobes are disabled, exit uses fentry");
	p->links.fentry__disassociate_ctty =
	    bpf_program__attach(p->progs.fentry__disassociate_ctty);
	if (p->links.fentry__disassociate_ctty == NULL) {
		qwarn("bpf_program__attach fentry__disassociate_ctty");
		return (-1);
	}

	return (0);
}

static struct bpf_program *
bpf_boundary_program(struct bpf_probes *p, enum bpf_telemetry_abi abi)
{
	switch (abi) {
	case BPF_TELEMETRY_ABI_DIRECT:
		return (p->progs.bpf_call_enter_direct);
	case BPF_TELEMETRY_ABI_X86_NATIVE:
	case BPF_TELEMETRY_ABI_ARM64_WRAPPER:
		return (p->progs.bpf_call_enter_native);
#if defined(__x86_64__)
	case BPF_TELEMETRY_ABI_X86_COMPAT:
		return (p->progs.bpf_call_enter_compat);
#endif
	default:
		return (NULL);
	}
}

static int
bpf_trampoline_prepare(struct bpf_queue *bqq, struct btf *btf, size_t i)
{
	struct bpf_telemetry_boundary *boundary = &bqq->bpf_boundary[i];
	struct bpf_telemetry_trampoline_layout layout;
	struct bpf_probes *p = bqq->probes;
	struct bpf_program *entry = p->progs.bpf_call_fentry;
	struct bpf_program *exit;

	if (bpf_telemetry_trampoline_layout(btf, boundary, &layout) == -1) {
		qwarn("BPF trampoline signature %s", boundary->symbol);
		return (-1);
	}
	switch (layout.result_slot) {
	case 1:
		exit = p->progs.bpf_call_fexit1;
		break;
	case 3:
		exit = p->progs.bpf_call_fexit3;
		break;
	case 4:
		exit = p->progs.bpf_call_fexit4;
		break;
	case 7:
		exit = p->progs.bpf_call_fexit7;
		break;
	default:
		return (errno = EOPNOTSUPP, -1);
	}
#if defined(__x86_64__)
	if (boundary->abi == BPF_TELEMETRY_ABI_X86_COMPAT) {
		entry = p->progs.bpf_call_fentry_compat;
		exit = p->progs.bpf_call_fexit_compat;
	}
#endif
	if (boundary->abi != BPF_TELEMETRY_ABI_X86_COMPAT)
		p->rodata->bpf_trampoline_wrapper =
		    boundary->abi != BPF_TELEMETRY_ABI_DIRECT;
	bqq->bpf_fexit_program[i] = exit;
	if (bpf_program__set_attach_target(entry, 0, boundary->symbol) != 0 ||
	    bpf_program__set_attach_target(exit, 0, boundary->symbol) != 0)
		return (-1);
	bpf_program__set_autoload(entry, true);
	bpf_program__set_autoload(exit, true);
	/* Attach the pair manually, return first, as for the kprobe adapter. */
	bpf_program__set_autoattach(entry, false);
	bpf_program__set_autoattach(exit, false);
	return (0);
}

static int
bpf_telemetry_prepare(struct bpf_queue *bqq, struct btf *btf, int trampoline)
{
	struct bpf_probes *p = bqq->probes;
	struct bpf_program *entry;
	size_t i;

	/* All the hooks of the kprobe adapter are kprobes. */
	if (!trampoline && !kprobes_enabled()) {
		qwarnx("QQ_BPF: kprobes are disabled");
		return (errno = EOPNOTSUPP, -1);
	}
	if (bpf_telemetry_select_boundaries(btf, bqq->bpf_boundary,
	    nitems(bqq->bpf_boundary), &bqq->bpf_boundary_count) == -1) {
		qwarn("QQ_BPF: required operation/security hooks unavailable");
		return (-1);
	}
	bqq->bpf_trampoline = trampoline;
	for (i = 0; i < bqq->bpf_boundary_count; i++) {
		qdebugx("BPF operation boundary %s (%s)", bqq->bpf_boundary[i].symbol,
		    trampoline ? "fentry/fexit" : "kprobe/kretprobe");
		if (trampoline) {
			if (bpf_trampoline_prepare(bqq, btf, i) == -1)
				return (-1);
			continue;
		}
		entry = bpf_boundary_program(p, bqq->bpf_boundary[i].abi);
		if (entry == NULL)
			return (errno = EOPNOTSUPP, -1);
		bpf_program__set_autoload(entry, true);
		bpf_program__set_autoattach(entry, false);
	}
	if (trampoline) {
		bpf_program__set_autoload(p->progs.bpf_load_fentry_security, true);
		bpf_program__set_autoload(p->progs.bpf_load_fentry_prog, true);
	} else {
		bpf_program__set_autoload(p->progs.bpf_call_exit, true);
		bpf_program__set_autoattach(p->progs.bpf_call_exit, false);
		bpf_program__set_autoload(p->progs.bpf_load__security, true);
		bpf_program__set_autoload(p->progs.bpf_load__prog, true);
	}
	bpf_program__set_autoload(p->progs.bpf_call_task_exit, true);
	return (0);
}

static int
bpf_telemetry_attach(struct bpf_queue *bqq)
{
	struct bpf_telemetry_boundary *boundary;
	struct bpf_program *entry, *exit;
	size_t i;

	for (i = 0; i < bqq->bpf_boundary_count; i++) {
		boundary = &bqq->bpf_boundary[i];
		/* Arm the return before the entry to avoid stranded startup frames. */
		if (bqq->bpf_trampoline) {
			entry = bqq->probes->progs.bpf_call_fentry;
			exit = bqq->bpf_fexit_program[i];
#if defined(__x86_64__)
			if (boundary->abi == BPF_TELEMETRY_ABI_X86_COMPAT)
				entry = bqq->probes->progs.bpf_call_fentry_compat;
#endif
			bqq->bpf_exit[i] = bpf_program__attach_trace(exit);
			if (bqq->bpf_exit[i] == NULL) {
				qwarn("QQ_BPF: required fexit hook %s", boundary->symbol);
				return (-1);
			}
			bqq->bpf_entry[i] = bpf_program__attach_trace(entry);
		} else {
			if (bpf_telemetry_retprobe_attach(&bqq->bpf_return[i],
			    bqq->probes->progs.bpf_call_exit, boundary->symbol,
			    QUARK_BPF_RETPROBE_MAXACTIVE) == -1) {
				qwarn("QQ_BPF: required return hook %s", boundary->symbol);
				return (-1);
			}
			bqq->bpf_entry[i] = bpf_program__attach_kprobe(
			    bpf_boundary_program(bqq->probes, boundary->abi), false,
			    boundary->symbol);
		}
		if (bqq->bpf_entry[i] == NULL) {
			qwarn("QQ_BPF: required entry hook %s", boundary->symbol);
			return (-1);
		}
	}
	return (0);
}

static int
bpf_queue_open1(struct quark_queue *qq, int use_fentry, int bpf_fentry,
    const struct link_kallsyms *ks, bool *bpf_failure)
{
	int				 harden;
	struct bpf_queue		*bqq;
	struct bpf_probes		*p;
	struct bpf_program		*prog;
	int				 cgroup_fd, i, ncpu, off, ringbuf_fd, saved_errno;
	u32				 ringbuf_size;
	char				*cgroup_umount;
	const char			*btf_path;
	struct bpf_prog_skeleton	*ps;
	struct btf			*btf;
	struct epoll_event		 ev;

	*bpf_failure = false;

	setup_libbpf_logs();

	if ((bqq = calloc(1, sizeof(*bqq))) == NULL)
		return (-1);

	qq->queue_be = bqq;
	cgroup_fd = -1;
	cgroup_umount = NULL;
	btf = NULL;

	bqq->probes = open_probes();
	if (bqq->probes == NULL) {
		qwarn("bpf_probes__open");
		goto fail;
	}
	p = bqq->probes;

	/*
	 * BTF used for relocations
	 */
	btf_path = getenv("QUARK_BTF_PATH");
	btf = btf_path ? btf__parse(btf_path, NULL) : btf__load_vmlinux_btf();
	if (btf == NULL) {
		qwarn("load kernel BTF%s%s", btf_path ? " from " : "",
		    btf_path ? btf_path : "");
		goto fail;
	}

	/*
	 * Maps and other state
	 */
	p->rodata->consumer_pid = getpid();
	/*
	 * The probes read no more of a process environment than what
	 * userspace keeps (and nothing if max_env is zero). A bypass
	 * consumer reads the ring itself, as it always did.
	 */
	if (!(qq->flags & QQ_BYPASS))
		p->rodata->env_max = MIN(qq->max_env, UINT32_MAX);
	/* Paths from the mount namespace root, not the task's root */
	if (qq->flags & QQ_MNTNS_PATHS)
		p->rodata->path_mntns_root = 1;

	/*
	 * Unload everything since it has way more than we want
	 */
	bpf_object__for_each_program(prog, bqq->probes->obj) {
		bpf_program__set_autoload(prog, 0);
		if (quark_verbose >= QUARK_VL_DEBUG)
			bpf_program__set_log_level(prog, 1);
	}

	/*
	 * Load just the bits we want
	 */
	bpf_program__set_autoload(p->progs.sched_process_fork, 1);
	bpf_program__set_autoload(p->progs.sched_process_exec, 1);
	bpf_program__set_autoload(p->progs.tracepoint_syscalls_sys_exit_setsid, 1);

	/*
	 * Process exit is a kprobe if it can be: an fentry program is
	 * preemptible, and the kernel skips it for any other task exiting on
	 * that cpu, as recursion. A lost exit leaves the process cached until
	 * recycle. A kprobe can't be preempted, but can still be skipped while
	 * a task preempted on that cpu is in a bpf(2) map call: much rarer, as
	 * our program doesn't cause it (our fentry program often causes its
	 * own preemption when it writes to the ring). With fentry both
	 * programs are loaded, bpf_attach_exit() picks one.
	 */
	bpf_program__set_autoload(p->progs.kprobe__disassociate_ctty, 1);
	if (use_fentry) {
		bpf_program__set_autoload(p->progs.fentry__disassociate_ctty, 1);
		bpf_program__set_autoattach(p->progs.fentry__disassociate_ctty, 0);
		bpf_program__set_autoattach(p->progs.kprobe__disassociate_ctty, 0);
		bpf_program__set_autoload(p->progs.fentry__commit_creds, 1);
	} else
		bpf_program__set_autoload(p->progs.kprobe__commit_creds, 1);

	/* Used in process probes, so always on */
	if (relo_member(btf, &off, "iov_iter", "__iov") != -1)
		p->rodata->off__iov_iter____iov__ = off;

	if (qq->flags & QQ_SOCK_CONN) {
		if (use_fentry) {
			bpf_program__set_autoload(p->progs.fexit__inet_csk_accept, 1);
			bpf_program__set_autoload(p->progs.fexit__tcp_v4_connect, 1);
			if (ipv6_supported())
				bpf_program__set_autoload(p->progs.fexit__tcp_v6_connect, 1);
			bpf_program__set_autoload(p->progs.fentry__tcp_close, 1);
			bpf_program__set_autoload(p->progs.fentry__tcp_disconnect, 1);
		} else {
			bpf_program__set_autoload(p->progs.kretprobe__inet_csk_accept, 1);
			bpf_program__set_autoload(p->progs.kprobe__tcp_v4_connect, 1);
			bpf_program__set_autoload(p->progs.kretprobe__tcp_v4_connect, 1);
			if (ipv6_supported()) {
				bpf_program__set_autoload(p->progs.kprobe__tcp_v6_connect, 1);
				bpf_program__set_autoload(p->progs.kretprobe__tcp_v6_connect, 1);
			}
			bpf_program__set_autoload(p->progs.kprobe__tcp_close, 1);
			bpf_program__set_autoload(p->progs.kprobe__tcp_disconnect, 1);
		}

		if (relo_ret(btf, &p->rodata->ret__inet_csk_accept__,
		    "inet_csk_accept") == -1)
			goto fail;
	}

	if (qq->flags & QQ_FILE) {
		int fe = qq->file_events;
		int use_fsnotify =
		    (btf_number_of_params_of_ptr(btf, "inode_operations", "atomic_open") == 6);
		int unlink_renamed =
		    (btf_number_of_params(btf, "do_unlinkat") == -1);
		int filp_open_renamed =
		    (btf_number_of_params(btf, "do_filp_open") == -1);
		int renameat2_renamed =
		    (btf_number_of_params(btf, "do_renameat2") == -1);
		enum link_hook link = LINK_HOOK_NONE;

		if (fe & QQ_FE_LINK) {
			link = link_hook(btf, ks);
			if (link == LINK_HOOK_NONE) {
				qwarnx("no do_linkat or filename_linkat to probe, "
				    "no link events");
				/* qwarnx() is quiet, the caller reads this */
				qq->file_events &= ~QQ_FE_LINK;
			}
		}

		if (use_fentry) {
			if (renameat2_renamed) {
				bpf_program__set_autoload(p->progs.fentry__filename_renameat2, 1);
				bpf_program__set_autoload(p->progs.fexit__filename_renameat2, 1);
			} else {
				bpf_program__set_autoload(p->progs.fentry__do_renameat2, 1);
				bpf_program__set_autoload(p->progs.fexit__do_renameat2, 1);
			}
			if (unlink_renamed) {
				bpf_program__set_autoload(p->progs.fentry__filename_unlinkat, 1);
				bpf_program__set_autoload(p->progs.fexit__filename_unlinkat, 1);
			} else {
				bpf_program__set_autoload(p->progs.fentry__do_unlinkat, 1);
				bpf_program__set_autoload(p->progs.fexit__do_unlinkat, 1);
			}
			if (use_fsnotify) {
				bpf_program__set_autoload(p->progs.fentry__fsnotify, 1);
				bpf_program__set_autoload(p->progs.fentry__do_filp_open, 1);
			}
			bpf_program__set_autoload(p->progs.fentry__mnt_want_write, 1);
			bpf_program__set_autoload(p->progs.fentry__vfs_rename, 1);
			bpf_program__set_autoload(p->progs.fentry__vfs_unlink, 1);
			if (filp_open_renamed)
				bpf_program__set_autoload(p->progs.fexit__do_file_open, 1);
			else
				bpf_program__set_autoload(p->progs.fexit__do_filp_open, 1);
			bpf_program__set_autoload(p->progs.fexit__vfs_rename, 1);
			bpf_program__set_autoload(p->progs.fexit__vfs_unlink, 1);
			/* File event classes */
			if (fe & QQ_FE_CHMOD)
				bpf_program__set_autoload(p->progs.fexit__chmod_common, 1);
			if (fe & QQ_FE_CHOWN)
				bpf_program__set_autoload(p->progs.fexit__chown_common, 1);
			if (fe & QQ_FE_TRUNCATE) {
				bpf_program__set_autoload(p->progs.fexit__do_truncate, 1);
				bpf_program__set_autoload(p->progs.fexit__vfs_truncate, 1);
			}
			if (fe & QQ_FE_WRITE) {
				bpf_program__set_autoload(p->progs.fexit__vfs_write, 1);
				bpf_program__set_autoload(p->progs.fexit__vfs_writev, 1);
			}
			if (fe & QQ_FE_OPEN_WRITE) {
				bpf_program__set_autoload(p->progs.fexit__do_file_open_root, 1);
				if (use_fsnotify)
					bpf_program__set_autoload(p->progs.fentry__do_file_open_root, 1);
			}
		} else {
			if (use_fsnotify) {
				bpf_program__set_autoload(p->progs.kprobe__fsnotify, 1);
				bpf_program__set_autoload(p->progs.kprobe__do_filp_open, 1);
			}
			bpf_program__set_autoload(p->progs.kprobe__vfs_rename, 1);
			bpf_program__set_autoload(p->progs.kretprobe__vfs_rename, 1);
			bpf_program__set_autoload(p->progs.kprobe__vfs_unlink, 1);
			bpf_program__set_autoload(p->progs.kretprobe__vfs_unlink, 1);
			if (renameat2_renamed) {
				bpf_program__set_autoload(p->progs.kprobe__filename_renameat2, 1);
				bpf_program__set_autoload(p->progs.kretprobe__filename_renameat2, 1);
			} else {
				bpf_program__set_autoload(p->progs.kprobe__do_renameat2, 1);
				bpf_program__set_autoload(p->progs.kretprobe__do_renameat2, 1);
			}
			if (unlink_renamed) {
				bpf_program__set_autoload(p->progs.kprobe__filename_unlinkat, 1);
				bpf_program__set_autoload(p->progs.kretprobe__filename_unlinkat, 1);
			} else {
				bpf_program__set_autoload(p->progs.kprobe__do_unlinkat, 1);
				bpf_program__set_autoload(p->progs.kretprobe__do_unlinkat, 1);
			}
			bpf_program__set_autoload(p->progs.kprobe__mnt_want_write, 1);
			if (filp_open_renamed)
				bpf_program__set_autoload(p->progs.kretprobe__do_file_open, 1);
			else
				bpf_program__set_autoload(p->progs.kretprobe__do_filp_open, 1);
			/* File event classes */
			if (fe & QQ_FE_CHMOD) {
				bpf_program__set_autoload(p->progs.kprobe__chmod_common, 1);
				bpf_program__set_autoload(p->progs.kretprobe__chmod_common, 1);
			}
			if (fe & QQ_FE_CHOWN) {
				bpf_program__set_autoload(p->progs.kprobe__chown_common, 1);
				bpf_program__set_autoload(p->progs.kretprobe__chown_common, 1);
			}
			if (fe & QQ_FE_TRUNCATE) {
				bpf_program__set_autoload(p->progs.kprobe__do_truncate, 1);
				bpf_program__set_autoload(p->progs.kretprobe__do_truncate, 1);
				bpf_program__set_autoload(p->progs.kprobe__vfs_truncate, 1);
				bpf_program__set_autoload(p->progs.kretprobe__vfs_truncate, 1);
			}
			if (fe & QQ_FE_WRITE) {
				bpf_program__set_autoload(p->progs.kprobe__vfs_write, 1);
				bpf_program__set_autoload(p->progs.kretprobe__vfs_write, 1);
				bpf_program__set_autoload(p->progs.kprobe__vfs_writev, 1);
				bpf_program__set_autoload(p->progs.kretprobe__vfs_writev, 1);
			}
			if (fe & QQ_FE_OPEN_WRITE) {
				bpf_program__set_autoload(p->progs.kretprobe__do_file_open_root, 1);
				if (use_fsnotify)
					bpf_program__set_autoload(p->progs.kprobe__do_file_open_root, 1);
			}
		}
		/*
		 * Open for write shares the do_filp_open() probe with file
		 * creation, so it is switched in the probe.
		 */
		if (fe & QQ_FE_OPEN_WRITE)
			p->rodata->file_open_write = 1;

		/* vfs_unlink() */
		if (relo_ret(btf, &p->rodata->ret__vfs_unlink__, "vfs_unlink") == -1)
			goto fail;
		if (relo_param(btf, &p->rodata->arg__vfs_unlink__dentry__,
		    "vfs_unlink", "dentry") == -1)
			goto fail;
		/* vfs_rename() */
		if (relo_ret(btf, &p->rodata->ret__vfs_rename__, "vfs_rename") == -1)
			goto fail;
		if (btf_index_of_param(btf, "vfs_rename", "rd") != -1) {
			p->rodata->exists__vfs_rename__rd__ = 1;
		} else {
			if (relo_param(btf, &p->rodata->arg__vfs_rename__old_dentry__,
			    "vfs_rename", "old_dentry") == -1)
				goto fail;
			if (relo_param(btf, &p->rodata->arg__vfs_rename__new_dentry__,
			    "vfs_rename", "new_dentry") == -1)
				goto fail;
		}
		/* do_truncate(), vfs_truncate() */
		if (fe & QQ_FE_TRUNCATE) {
			if (relo_ret(btf, &p->rodata->ret__do_truncate__,
			    "do_truncate") == -1)
				goto fail;
			if (relo_param(btf, &p->rodata->arg__do_truncate__filp__,
			    "do_truncate", "filp") == -1)
				goto fail;
			if (relo_ret(btf, &p->rodata->ret__vfs_truncate__,
			    "vfs_truncate") == -1)
				goto fail;
			if (relo_param(btf, &p->rodata->arg__vfs_truncate__path__,
			    "vfs_truncate", "path") == -1)
				goto fail;
		}
		/* do_file_open_root(), the kretprobe needs no relocation */
		if (use_fentry && (fe & QQ_FE_OPEN_WRITE) && relo_ret(btf,
		    &p->rodata->ret__do_file_open_root__, "do_file_open_root") == -1)
			goto fail;
		/* vfs_link(), idmap or mnt_userns moved the dentries over time */
		if (link != LINK_HOOK_NONE) {
			link_hook_autoload(p, link, use_fentry);
			if (relo_ret(btf, &p->rodata->ret__vfs_link__,
			    "vfs_link") == -1)
				goto fail;
			if (relo_param(btf, &p->rodata->arg__vfs_link__old_dentry__,
			    "vfs_link", "old_dentry") == -1)
				goto fail;
			if (relo_param(btf, &p->rodata->arg__vfs_link__new_dentry__,
			    "vfs_link", "new_dentry") == -1)
				goto fail;
		}
	}

	if (qq->flags & QQ_DNS) {
		cgroup_fd = cgroup2_open_fd(&cgroup_umount);
		if (cgroup_fd == -1) {
			qwarn("open cgroup");
			goto fail;
		}
		bpf_program__set_autoload(p->progs.skb_egress, 1);
		bpf_program__set_autoload(p->progs.skb_ingress, 1);
		bpf_program__set_autoload(p->progs.sock_create, 1);
		bpf_program__set_autoload(p->progs.sock_release, 1);
		bpf_program__set_autoload(p->progs.sendmsg4, 1);
		bpf_program__set_autoload(p->progs.connect4, 1);
		bpf_program__set_autoload(p->progs.recvmsg4, 1);
		/*
		 * The AF_INET6 sockaddr hooks would attach fine without IPv6,
		 * they just never run, skip them like the tcp_v6 probes above.
		 */
		if (ipv6_supported()) {
			bpf_program__set_autoload(p->progs.sendmsg6, 1);
			bpf_program__set_autoload(p->progs.connect6, 1);
			bpf_program__set_autoload(p->progs.recvmsg6, 1);
		}
	}

	if (qq->flags & QQ_SHM) {
		bpf_program__set_autoload(p->progs.ksyscall__memfd_create, 1);
		bpf_program__set_autoload(p->progs.tracepoint_syscalls_sys_enter_shmget, 1);
		if (use_fentry) {
			bpf_program__set_autoload(p->progs.fentry__hugetlb_file_setup, 1);
			bpf_program__set_autoload(p->progs.fentry__shmem_file_setup, 1);
		} else {
			bpf_program__set_autoload(p->progs.kprobe__hugetlb_file_setup, 1);
			bpf_program__set_autoload(p->progs.kprobe__shmem_file_setup, 1);
		}
	}

	if (qq->flags & QQ_TTY) {
		int tty_write_nparams = btf_number_of_params(btf, "tty_write");
		if (tty_write_nparams != 4) {
			if (use_fentry)
				bpf_program__set_autoload(p->progs.fentry__tty_write, 1);
			else
				bpf_program__set_autoload(p->progs.kprobe__tty_write, 1);
		} else {
			if (use_fentry)
				bpf_program__set_autoload(p->progs.fentry__tty_write_old_sig, 1);
			else
				bpf_program__set_autoload(p->progs.kprobe__tty_write_old_sig, 1);
		}
	}

	if (qq->flags & QQ_PTRACE) {
		bpf_program__set_autoload(p->progs.kprobe__arch_ptrace, 1);
		bpf_program__set_autoload(p->progs.kprobe__ptrace_attach, 1);
	}

	if (qq->flags & QQ_MODULE_LOAD)
		bpf_program__set_autoload(p->progs.module_load, 1);

	if (qq->flags & QQ_BPF) {
		if (bpf_telemetry_prepare(bqq, btf, bpf_fentry) == -1) {
			*bpf_failure = true;
			goto fail;
		}
	} else if (bpf_map__set_autocreate(p->maps.bpf_calls, false) != 0) {
		qwarn("bpf_map__set_autocreate bpf_calls");
		goto fail;
	}

	if (qq->flags & QQ_MPROTECT) {
		if (use_fentry)
			bpf_program__set_autoload(
			    p->progs.fentry__security_file_mprotect, 1);
		else
			bpf_program__set_autoload(
			    p->progs.kprobe__security_file_mprotect, 1);
		/*
		 * Turns on the dedup bookkeeping in the always loaded exec
		 * and exit probes; the map is only sized (and created) here,
		 * so it costs nothing when the feature is off.
		 */
		p->rodata->mprotect_enabled = 1;
		if (bpf_map__set_max_entries(p->maps.mprotect_seen,
		    MPROTECT_SEEN_MAX_ENTRIES) != 0) {
			qwarn("bpf_map__set_max_entries mprotect_seen");
			goto fail;
		}
		if (bpf_map__set_max_entries(p->maps.mprotect_file_seen,
		    MPROTECT_FILE_SEEN_MAX_ENTRIES) != 0) {
			qwarn("bpf_map__set_max_entries mprotect_file_seen");
			goto fail;
		}
	} else {
		if (bpf_map__set_autocreate(p->maps.mprotect_seen, 0) != 0) {
			qwarn("bpf_map__set_autocreate mprotect_seen");
			goto fail;
		}
		if (bpf_map__set_autocreate(p->maps.mprotect_file_seen, 0) != 0) {
			qwarn("bpf_map__set_autocreate mprotect_file_seen");
			goto fail;
		}
	}

	if (qq->flags & QQ_GETPID)
		bpf_program__set_autoload(p->progs.tracepoint_syscalls_sys_exit_getpid, 1);

	/*
	 * After the ring, most of our kernel memory is in three maps
	 * that the always loaded process probes never touch: the scratch
	 * space of file renames (8MiB) with its init buffer, the entry to
	 * exit state, and the socket owners. Only create them if a
	 * user-selected feature uses them.
	 */
	if (!(qq->flags & QQ_FILE)) {
		if (bpf_map__set_autocreate(
		    p->maps.elastic_ebpf_events_scratch_space, 0) != 0 ||
		    bpf_map__set_autocreate(
		    p->maps.elastic_ebpf_events_init_buffer, 0) != 0) {
			qwarn("bpf_map__set_autocreate scratch_space");
			goto fail;
		}
	}
	/* The tcp connect probes only keep state as kprobes */
	if (!(qq->flags & (QQ_FILE | QQ_SHM)) &&
	    !((qq->flags & QQ_SOCK_CONN) && !use_fentry)) {
		if (bpf_map__set_autocreate(p->maps.elastic_ebpf_events_state,
		    0) != 0) {
			qwarn("bpf_map__set_autocreate state");
			goto fail;
		}
	}
	if (!(qq->flags & (QQ_SOCK_CONN | QQ_DNS))) {
		if (bpf_map__set_autocreate(p->maps.sk_to_tgid, 0) != 0) {
			qwarn("bpf_map__set_autocreate sk_to_tgid");
			goto fail;
		}
	}
	/* Only the DNS hooks use it, 12KiB per possible CPU */
	if (!(qq->flags & QQ_DNS)) {
		if (bpf_map__set_autocreate(p->maps.dns_ctx_map, 0) != 0) {
			qwarn("bpf_map__set_autocreate dns_ctx_map");
			goto fail;
		}
	}

	/*
	 * Older kernels account BPF maps against RLIMIT_MEMLOCK. libbpf
	 * tries to bump this itself but skips it when it (sometimes
	 * wrongly) thinks the kernel uses memcg accounting. Do it before the
	 * hardening probe below creates its throwaway map.
	 */
	bump_memlock();

	/*
	 * The trusted map is written from userspace and only ever read by the
	 * probes. Mark it read-only for programs so the verifier refuses any
	 * BPF writer, ours or a stranger's; a root process can still update it
	 * through bpf(2), but can't smuggle a writer in as BPF code. The init
	 * buffer is only ever copied from, by anyone, so it gets the flag too
	 * and is frozen below.
	 */
	harden = bpf_map_harden_supported();
	if (harden & BPF_HARDEN_RDONLY_PROG) {
		if (bpf_map__set_map_flags(p->maps.elastic_ebpf_events_trusted_pids,
		    BPF_F_RDONLY_PROG) != 0) {
			qwarn("bpf_map__set_map_flags trusted_pids");
			goto fail;
		}
		if (bpf_map__set_map_flags(p->maps.elastic_ebpf_events_init_buffer,
		    BPF_F_RDONLY_PROG) != 0) {
			qwarn("bpf_map__set_map_flags init_buffer");
			goto fail;
		}
	} else
		qdebugx("kernel lacks BPF_F_RDONLY_PROG, "
		    "trusted map stays writable by BPF programs");

	ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0) {
		qwarnx("bad libbpf_num_possible_cpus: %d", ncpu);
		goto fail;
	}
	if (bpf_map__set_max_entries(p->maps.event_buffer_map, ncpu) != 0) {
		qwarn("bpf_map__set_max_entries event_buffer_map");
		goto fail;
	}

	ringbuf_size = bpf_ringbuf_size(ncpu);
	if (bpf_map__set_max_entries(p->maps.ringbuf, ringbuf_size) != 0) {
		qwarn("bpf_map__set_max_entries ringbuf");
		goto fail;
	}
	qdebugx("eBPF ringbuf size %u bytes (%d cpus)", ringbuf_size, ncpu);

	if (bpf_probes__load(p) != 0) {
		qwarn("bpf_probes__load");
		goto fail;
	}

	if (harden & BPF_HARDEN_FREEZE)
		bpf_maps_freeze(p);
	else
		qdebugx("kernel lacks BPF_MAP_FREEZE, "
		    "state maps stay writable from userspace");

	if (cgroup_fd != -1) {
		for (i = 0; i < p->skeleton->prog_cnt; i++) {
			ps = &p->skeleton->progs[i];

			/* not every cgroup program is loaded, see sendmsg6 */
			if (!bpf_program__autoload(*ps->prog))
				continue;
			switch (bpf_program__get_type(*ps->prog)) {
			case BPF_PROG_TYPE_CGROUP_DEVICE:	/* FALLTHROUGH */
			case BPF_PROG_TYPE_CGROUP_SKB:		/* FALLTHROUGH */
			case BPF_PROG_TYPE_CGROUP_SOCK:		/* FALLTHROUGH */
			case BPF_PROG_TYPE_CGROUP_SOCKOPT:	/* FALLTHROUGH */
			case BPF_PROG_TYPE_CGROUP_SOCK_ADDR:	/* FALLTHROUGH */
			case BPF_PROG_TYPE_CGROUP_SYSCTL:
				break;
			default:
				continue;
			}

			*ps->link = bpf_program__attach_cgroup(*ps->prog,
			    cgroup_fd);
			if (*ps->link == NULL) {
				qwarn("bpf_program__attach_cgroup %s",
				    ps->name);
				goto fail;
			}
		}

		close(cgroup_fd);
		cgroup_fd = -1;
	}
	cgroup2_umount_tmp(&cgroup_umount);

	/*
	 * We attach the exit probe before any other probe. Attaching a kprobe
	 * takes tens of milliseconds, and if the fork probe is already
	 * attached by then, we record processes whose exit we never see. Those
	 * stay cached until recycled. An exit of a process we don't know is
	 * harmless.
	 */
	if (use_fentry && bpf_attach_exit(p) == -1)
		goto fail;
	if (bpf_probes__attach(p) != 0) {
		qwarn("bpf_probes__attach");
		goto fail;
	}

	if ((qq->flags & QQ_BPF) && bpf_telemetry_attach(bqq) == -1) {
		*bpf_failure = true;
		goto fail;
	}

	bqq->ringbuf = ring_buffer__new(bpf_map__fd(p->maps.ringbuf),
	    bpf_ringbuf_cb, qq, NULL);
	if (bqq->ringbuf == NULL) {
		qwarn("ring_buffer__new");
		goto fail;
	}

	ringbuf_fd = ring_buffer__epoll_fd(bqq->ringbuf);
	if (ringbuf_fd < 0) {
		qwarnx("ring_buffer__epoll_fd failed");
		goto fail;
	}
	bzero(&ev, sizeof(ev));
	ev.events = EPOLLIN;
	ev.data.fd = ringbuf_fd;
	if (epoll_ctl(qq->epollfd, EPOLL_CTL_ADD, ringbuf_fd, &ev) == -1) {
		qwarn("epoll_ctl");
		goto fail;
	}

	qq->queue_ops = &queue_ops_bpf;
	qq->stats.backend = QQ_EBPF;

	btf__free(btf);

	return (0);
fail:
	saved_errno = errno;
	if (cgroup_fd != -1) {
		close(cgroup_fd);
		cgroup_fd = -1;
	}
	cgroup2_umount_tmp(&cgroup_umount);
	if (btf != NULL)
		btf__free(btf);

	bpf_queue_close(qq);
	errno = saved_errno;

	return (-1);
}

/* Retry unrelated fentry hooks without repeating a failed BPF attachment. */
static int
bpf_queue_open_adapter(struct quark_queue *qq, int bpf_fentry,
    const struct link_kallsyms *ks)
{
	bool bpf_failure;

	if (bpf_queue_open1(qq, 1, bpf_fentry, ks, &bpf_failure) == 0)
		return (0);
	if (bpf_failure)
		return (-1);
	qwarn("bpf_queue_open failed with fentry, trying other probes as kprobes");
	return (bpf_queue_open1(qq, 0, bpf_fentry, ks, &bpf_failure));
}

int
bpf_queue_open(struct quark_queue *qq)
{
	struct link_kallsyms	ks;
	const char		*adapter;
	int			bpf_fentry = 1, forced = 0;
	bool			bpf_failure;

	if ((qq->flags & QQ_EBPF) == 0)
		return (errno = ENOTSUP, -1);

	/* Diagnostic override: a forced adapter must never silently fall back. */
	adapter = (qq->flags & QQ_BPF) ? getenv("QUARK_BPF_ADAPTER") : NULL;
	if (adapter != NULL && strcmp(adapter, "auto") != 0) {
		forced = 1;
		if (strcmp(adapter, "kprobe") == 0)
			bpf_fentry = 0;
		else if (strcmp(adapter, "trampoline") != 0)
			return (errno = EINVAL, -1);
	}

	/* Once for all the attempts, a static cache would race between queues */
	ks.ok = 0;
	if ((qq->flags & QQ_FILE) && (qq->file_events & QQ_FE_LINK) &&
	    kallsyms_types(link_syms, ks.types, nitems(link_syms),
	    "linkat") == 0)
		ks.ok = 1;

	if (getenv("QUARK_BPF_KPROBE") != NULL) {
		if (forced && bpf_fentry)
			return (errno = EINVAL, -1);
		qdebugx("QUARK_BPF_KPROBE is set, not trying fentry");
		return (bpf_queue_open1(qq, 0, 0, &ks, &bpf_failure));
	}
	if (bpf_queue_open_adapter(qq, bpf_fentry, &ks) == 0)
		return (0);
	if (!(qq->flags & QQ_BPF) || forced)
		return (-1);
	qwarn("BPF trampolines unavailable, trying kprobe/kretprobe adapter");
	return (bpf_queue_open_adapter(qq, 0, &ks));
}

static int
bpf_queue_populate(struct quark_queue *qq)
{
	struct bpf_queue	*bqq = qq->queue_be;
	int			 npop, space_left;

	space_left =
	    qq->flags & QQ_BYPASS ? 1 :
	    qq->length >= qq->max_length ? 0 :
	    qq->max_length - qq->length;
	if (space_left == 0)
		return (0);

	npop = ring_buffer__consume_n(bqq->ringbuf, space_left);

	return (npop < 0 ? -1 : npop);
}

static int
bpf_queue_update_retprobe_stats(struct quark_queue *qq)
{
	struct bpf_queue *bqq = qq->queue_be;
	uint64_t missed, total = 0;
	size_t i;

	qq->stats.bpf_retprobe_stats_valid = 0;
	for (i = 0; !bqq->bpf_trampoline && i < bqq->bpf_boundary_count; i++) {
		if (bpf_telemetry_retprobe_missed(bqq->bpf_return[i], &missed) == -1) {
			qwarn("BPF telemetry return-probe statistics unavailable");
			return (-1);
		}
		total += missed;
	}
	qq->stats.bpf_retprobe_missed = total;
	qq->stats.bpf_retprobe_stats_valid =
	    bqq->bpf_boundary_count != 0 && !bqq->bpf_trampoline;
	return (0);
}

static int
bpf_queue_update_stats(struct quark_queue *qq)
{
	struct bpf_queue	*bqq  = qq->queue_be;
	struct ebpf_event_stats	*pcpu_ees;
	u32			 zero = 0;
	u64			 lost, state_lost, metadata_lost;
	int			 i, num_cpus, retprobe_result;

	/* Older kernels can deny map lookups after a uid drop; tracefs is separate. */
	retprobe_result = bpf_queue_update_retprobe_stats(qq);
	if ((num_cpus = libbpf_num_possible_cpus()) <= 0) {
		qwarnx("bad libbpf_num_possible_cpus: %d", num_cpus);
		return (-1);
	}
	if ((pcpu_ees = calloc(num_cpus, sizeof(*pcpu_ees))) == NULL) {
		qwarn("calloc");
		return (-1);
	}

#ifdef HAVE_STATIC_ASSERT
	static_assert(sizeof(*pcpu_ees) % 8 == 0,
	    "struct ebpf_event_stats must be 8 byte aligned");
#endif

	if (bpf_map__lookup_elem(bqq->probes->maps.ringbuf_stats, &zero,
	    sizeof(zero), pcpu_ees, sizeof(*pcpu_ees) * num_cpus, 0) != 0) {
		qwarn("bpf_map__lookup_elem");
		goto fail;
	}

	state_lost = metadata_lost = lost = 0;
	for (i = 0; i < num_cpus; i++) {
		lost += pcpu_ees[i].lost;
		state_lost += pcpu_ees[i].bpf_state_lost;
		metadata_lost += pcpu_ees[i].bpf_metadata_lost;
	}
	qq->stats.lost = lost;
	qq->stats.bpf_state_lost = state_lost;
	qq->stats.bpf_metadata_lost = metadata_lost;
	free(pcpu_ees);

	return (retprobe_result);

fail:
	free(pcpu_ees);

	return (-1);
}

static void
bpf_queue_close(struct quark_queue *qq)
{
	struct bpf_queue	*bqq = qq->queue_be;
	size_t i;
	int saved_errno = errno;

	if (bqq == NULL)
		return;
	for (i = 0; i < nitems(bqq->bpf_entry); i++) {
		bpf_link__destroy(bqq->bpf_entry[i]);
		bpf_link__destroy(bqq->bpf_exit[i]);
		bpf_telemetry_retprobe_detach(bqq->bpf_return[i]);
	}
	if (bqq->probes != NULL) {
		bpf_probes__destroy(bqq->probes);
		bqq->probes = NULL;
	}
	if (bqq->ringbuf != NULL) {
		int	ringbuf_fd;

		ringbuf_fd = ring_buffer__epoll_fd(bqq->ringbuf);
		if (ringbuf_fd >= 0) {
			if (epoll_ctl(qq->epollfd, EPOLL_CTL_DEL, ringbuf_fd,
			    NULL) == -1)
				qwarn("epoll_ctl EPOLL_CTL_DEL");
		}
		/* this closes ringbuf_fd! */
		ring_buffer__free(bqq->ringbuf);
		ringbuf_fd = -1;
		bqq->ringbuf = NULL;
	}
	free(bqq);
	errno = saved_errno;
	bqq = NULL;
	qq->queue_be = NULL;
}

struct bpf_probes *
quark_get_bpf_probes(struct quark_queue *qq)
{
	struct bpf_queue *bqq = qq->queue_be;

	if (!(qq->flags & QQ_EBPF))
		return (errno = EINVAL, NULL);

	return (bqq->probes);
}

int
quark_queue_trusted_pid_reset(struct quark_queue *qq)
{
	struct bpf_probes	*p;
	struct bpf_map		*m;
	u32			 k;
	int			 r;

	if ((p = quark_get_bpf_probes(qq)) == NULL)
		return (-1);
	if ((m = p->maps.elastic_ebpf_events_trusted_pids) == NULL)
		return (errno = EINVAL, -1);
	while ((r = bpf_map__get_next_key(m, NULL, &k, sizeof(k))) == 0) {
		if (bpf_map__delete_elem(m, &k, sizeof(k), 0) != 0)
			return (-1);
	}

	return (r == -ENOENT ? 0 : -1);
}

int
quark_queue_trusted_pid_add(struct quark_queue *qq, u32 pid)
{
	struct bpf_probes	*p;
	struct bpf_map		*m;
	u32			 v;

	if ((p = quark_get_bpf_probes(qq)) == NULL)
		return (-1);
	if ((m = p->maps.elastic_ebpf_events_trusted_pids) == NULL)
		return (errno = EINVAL, -1);
	v = 1;
	if (bpf_map__update_elem(m, &pid, sizeof(pid),
	    &v, sizeof(v), BPF_ANY) < 0)
		return (-1);

	return (0);
}
