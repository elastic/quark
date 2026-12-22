// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2025 Elastic NV */

#include <arpa/inet.h>

#include <errno.h>
#include <string.h>
#include <time.h>

#include "quark.h"
#include "file_access.h"

#define S(_a)	#_a
static const char *cap_to_string[64] = {
	[0]  = S(CAP_CHOWN),
	[1]  = S(CAP_DAC_OVERRIDE),
	[2]  = S(CAP_DAC_READ_SEARCH),
	[3]  = S(CAP_FOWNER),
	[4]  = S(CAP_FSETID),
	[5]  = S(CAP_KILL),
	[6]  = S(CAP_SETGID),
	[7]  = S(CAP_SETUID),
	[8]  = S(CAP_SETPCAP),
	[9]  = S(CAP_LINUX_IMMUTABLE),
	[10] = S(CAP_NET_BIND_SERVICE),
	[11] = S(CAP_NET_BROADCAST),
	[12] = S(CAP_NET_ADMIN),
	[13] = S(CAP_NET_RAW),
	[14] = S(CAP_IPC_LOCK),
	[15] = S(CAP_IPC_OWNER),
	[16] = S(CAP_SYS_MODULE),
	[17] = S(CAP_SYS_RAWIO),
	[18] = S(CAP_SYS_CHROOT),
	[19] = S(CAP_SYS_PTRACE),
	[20] = S(CAP_SYS_PACCT),
	[21] = S(CAP_SYS_ADMIN),
	[22] = S(CAP_SYS_BOOT),
	[23] = S(CAP_SYS_NICE),
	[24] = S(CAP_SYS_RESOURCE),
	[25] = S(CAP_SYS_TIME),
	[26] = S(CAP_SYS_TTY_CONFIG),
	[27] = S(CAP_MKNOD),
	[28] = S(CAP_LEASE),
	[29] = S(CAP_AUDIT_WRITE),
	[30] = S(CAP_AUDIT_CONTROL),
	[31] = S(CAP_SETFCAP),
	[32] = S(CAP_MAC_OVERRIDE),
	[33] = S(CAP_MAC_ADMIN),
	[34] = S(CAP_SYSLOG),
	[35] = S(CAP_WAKE_ALARM),
	[36] = S(CAP_BLOCK_SUSPEND),
	[37] = S(CAP_AUDIT_READ),
	[38] = S(CAP_PERFMON),
	[39] = S(CAP_BPF),
	[40] = S(CAP_CHECKPOINT_RESTORE),
};
#undef S

static int
is_interactive(const struct quark_process *qp)
{
	u32	major, minor;

	major = qp->proc_tty_major;
	minor = qp->proc_tty_minor;

	if (major >= 136 && major <= 143)
		return (1);
	if (major == 4) {
		if (minor <= 63)
			return (1);
		else if (minor <= 255)
			return (1);
	}

	return (0);
}

static int
ecs_date(u64 ns, char *buf, size_t buf_len)
{
	struct tm	tm;
	int		r;
	time_t		s;
	u64		ms;
	char		tmp[64];

	s = ns / NS_PER_S;
	if (gmtime_r(&s, &tm) == NULL)
		goto bad;

	/* reference: 2016-05-23T08:05:34.853Z */
	if (strftime(tmp, sizeof(tmp), "%Y-%m-%dT%H:%M:%S.", &tm) == 0)
		goto bad;
	ms = ns % NS_PER_S;
	ms = ms / NS_PER_MS;

	/* A fraction of a second, so three digits: 5ms is .005, not .5 */
	r = snprintf(buf, buf_len, "%s%03lluZ", tmp, ms);
	if (r < 0 || r >= (int)buf_len)
		goto bad;

	return (0);
bad:
	/* So we can call this without checking error */
	strlcpy(buf, "invalid", buf_len);

	return (-1);
}


/*
 * One quark event can encapsulate several operations: a process that forked,
 * exec'd and exited within the hold time is delivered as one event, and so
 * is a file that was created and then written.
 *
 * We emit event.action as a JSON array with one value per operation. It is
 * always an array, even when there is only one value. This way a query for a
 * single action, say event.action:"exec", also matches an event that
 * aggregates exec with something else. The process and file operations have
 * these values, always in this order:
 *
 *	QUARK_EV_FORK			"fork"
 *	QUARK_EV_EXEC			"exec"
 *	QUARK_EV_EXIT			"end"
 *	QUARK_FILE_OP_CREATE		"creation"
 *	QUARK_FILE_OP_MODIFY		"open" and/or "modification", see below
 *	QUARK_FILE_OP_MOVE		"rename"
 *	QUARK_FILE_OP_LINK		"link"
 *	QUARK_FILE_OP_REMOVE		"deletion"
 *	QUARK_EV_FILE_ACCESS		"open"
 *
 * A MODIFY is split by its change_mask. QUARK_FILE_CH_OPEN_WRITE gives
 * "open": the file was opened for write, so it may change, but we don't know
 * that it did. Any other change bit (a write, a truncate, a chmod or a
 * chown) gives "modification": the file did change. A MODIFY with no change
 * bit at all is taken as a change too. An event with both lists both, "open"
 * first.
 *
 * QUARK_EV_FILE_ACCESS also gives "open", even for a read-only or O_PATH
 * open. Only these events have file.Ext.access, the decoded open flags.
 *
 * A connection event has one value, "connection-established" or
 * "connection-closed". We don't aggregate the two today. If an event ever
 * carries both, we list both, in this order. A packet event has one value,
 * like "packet-dns-received".
 *
 * An operation that is not mentioned here has no value: a process event that
 * also aggregates a QUARK_EV_SETPROCTITLE lists only its fork, exec or exit.
 * If nothing at all matches, the array holds "unknown".
 */
static int
ecs_event_action(struct hanson *h, const struct quark_event *qev, int *first)
{
	u64	ev = qev->events;
	char	buf[64];
	int	r, action_first;

	r = 0;
	action_first = 1;
	hanson_add_array(h, "action", first);

	if (ev & (QUARK_EV_FORK | QUARK_EV_EXEC | QUARK_EV_EXIT)) {
		if (ev & QUARK_EV_FORK)
			hanson_add_string(h, "fork", &action_first);
		if (ev & QUARK_EV_EXEC)
			hanson_add_string(h, "exec", &action_first);
		if (ev & QUARK_EV_EXIT)
			hanson_add_string(h, "end", &action_first);
	} else if (ev & (QUARK_EV_SOCK_CONN_ESTABLISHED |
	    QUARK_EV_SOCK_CONN_CLOSED)) {
		if (ev & QUARK_EV_SOCK_CONN_ESTABLISHED)
			hanson_add_string(h, "connection-established",
			    &action_first);
		if (ev & QUARK_EV_SOCK_CONN_CLOSED)
			hanson_add_string(h, "connection-closed",
			    &action_first);
	} else if (ev & QUARK_EV_PACKET) {
		strlcpy(buf, "packet", sizeof(buf));
		if (qev->packet->origin == QUARK_PACKET_ORIGIN_DNS)
			strlcat(buf, "-dns", sizeof(buf));
		if (qev->packet->direction == QUARK_PACKET_DIR_INGRESS)
			strlcat(buf, "-received", sizeof(buf));
		else if (qev->packet->direction == QUARK_PACKET_DIR_EGRESS)
			strlcat(buf, "-sent", sizeof(buf));
		hanson_add_string(h, buf, &action_first);
	} else if (ev & QUARK_EV_FILE) {
		u32 mask = qev->file->op_mask;
		u32 change = qev->file->change_mask;

		if (mask & QUARK_FILE_OP_CREATE)
			hanson_add_string(h, "creation", &action_first);
		if (mask & QUARK_FILE_OP_MODIFY) {
			if (change & QUARK_FILE_CH_OPEN_WRITE)
				hanson_add_string(h, "open", &action_first);
			if (change == 0 ||
			    (change & ~QUARK_FILE_CH_OPEN_WRITE))
				hanson_add_string(h, "modification",
				    &action_first);
		}
		if (mask & QUARK_FILE_OP_MOVE)
			hanson_add_string(h, "rename", &action_first);
		if (mask & QUARK_FILE_OP_LINK)
			hanson_add_string(h, "link", &action_first);
		if (mask & QUARK_FILE_OP_REMOVE)
			hanson_add_string(h, "deletion", &action_first);
	} else if (ev & QUARK_EV_FILE_ACCESS) {
		hanson_add_string(h, "open", &action_first);
	}

	if (action_first) {
		hanson_add_string(h, "unknown", &action_first);
		r = -1;
	}
	hanson_close_array(h);

	return (r);
}

static int
ecs_cloud(struct hanson *h, struct quark_kube *qkube, int *first)
{
	struct quark_kube_node *node = &qkube->node;

	if (node->provider != NULL)
		hanson_add_key_value(h, "provider", node->provider, first);
	if (node->zone != NULL)
		hanson_add_key_value(h, "availability_zone", node->zone, first);
	if (node->region != NULL)
		hanson_add_key_value(h, "region", node->region, first);
	hanson_add_object(h, "instance", first);
	{
		int	instance_first = 1;

		hanson_add_key_value(h, "name", node->name, &instance_first);
	}
	hanson_close_object(h);

	if (node->project != NULL) {
		hanson_add_object(h, "project", first);
		{
			int	project_first = 1;

			hanson_add_key_value(h, "name", node->project, &project_first);
			if (node->project_id != NULL)
				hanson_add_key_value(h, "id", node->project_id,
				    &project_first);
		}
		hanson_close_object(h);

		/* Account is identical to project apparently */
		hanson_add_object(h, "account", first);
		{
			int	account_first = 1;

			hanson_add_key_value(h, "name", node->project, &account_first);
			if (node->project_id != NULL)
				hanson_add_key_value(h, "id", node->project_id,
				    &account_first);
		}
		hanson_close_object(h);
	}

	/* missing project.id, account.name and account.id */

	return (0);
}

static int
ecs_capabilities(struct quark_queue *qq, struct hanson *h, u64 caps, int *first)
{
	int		 c, bit;
	const char	*name;
	char		 buf[32];

	while ((bit = ffsll(caps)) != 0) {
		c = bit - 1;
		caps &= ~(1ULL << c);
		name = cap_to_string[c];

		if (unlikely(name == NULL)) {
			snprintf(buf, sizeof(buf), "CAP_%d", c);
			name = buf;
		}

		hanson_add_string(h, name, first);
	}

	return (0);
}

static int
ecs_thread(struct quark_queue *qq, struct hanson *h,
    const struct quark_process *qp, int *first)
{
	int	r = 0;

	hanson_add_object(h, "thread", first);
	{
		int	thread_first = 1;

		hanson_add_object(h, "capabilities", &thread_first);
		{
			int	capabilities_first = 1;

			hanson_add_array(h, "effective", &capabilities_first);
			{
				int	effective_first = 1;

				r |= ecs_capabilities(qq, h,
				    qp->proc_cap_effective, &effective_first);
			}
			hanson_close_array(h);

			hanson_add_array(h, "permitted", &capabilities_first);
			{
				int	permitted_first = 1;

				r |= ecs_capabilities(qq, h,
				    qp->proc_cap_permitted, &permitted_first);
			}
			hanson_close_array(h);
		}
		hanson_close_object(h);
	}
	hanson_close_object(h);

	return (r);
}

static const char *
ecs_entry_leader_type(int type)
{
	switch (type) {
	case QUARK_ELT_INIT:
		return "init";
	case QUARK_ELT_KTHREAD:
		return "kthread";
	case QUARK_ELT_SSHD:
		return "sshd";
	case QUARK_ELT_SSM:
		return "ssm";
	case QUARK_ELT_CONTAINER:
		return "container";
	case QUARK_ELT_TERM:
		return "terminal";
	case QUARK_ELT_CONSOLE:
		return "console";
	default:
		return "unknown";
	}
}

/*
 * Some ECS ids are keywords, send them as strings.
 */
static void
ecs_add_keyword(struct hanson *h, const char *k, u64 id, int *first)
{
	char	buf[24];

	snprintf(buf, sizeof(buf), "%llu", (unsigned long long)id);
	hanson_add_key_value(h, k, buf, first);
}

static int
ecs_process_user(struct quark_queue *qq, struct hanson *h,
    const struct quark_process *qp, int *first)
{
	struct quark_passwd	*e_pw, *r_pw, *s_pw;
	struct quark_group	*e_gr, *r_gr, *s_gr;

	/*
	 * Fetch usernames
	 */
	r_pw = quark_passwd_lookup(qq, qp->proc_uid);

	if (qp->proc_euid == qp->proc_uid)
		e_pw = r_pw;
	else
		e_pw = quark_passwd_lookup(qq, qp->proc_euid);

	if (qp->proc_suid == qp->proc_uid)
		s_pw = r_pw;
	else if (qp->proc_suid == qp->proc_euid)
		s_pw = e_pw;
	else
		s_pw = quark_passwd_lookup(qq, qp->proc_suid);

	/*
	 * Fetch group names
	 */
	r_gr = quark_group_lookup(qq, qp->proc_gid);

	if (qp->proc_egid == qp->proc_gid)
		e_gr = r_gr;
	else
		e_gr = quark_group_lookup(qq, qp->proc_egid);

	if (qp->proc_sgid == qp->proc_gid)
		s_gr = r_gr;
	else if (qp->proc_sgid == qp->proc_egid)
		s_gr = e_gr;
	else
		s_gr = quark_group_lookup(qq, qp->proc_sgid);


	/*
	 * NOTE process.user.id and process.group.id are effective, not real.
	 */

	/* process.user.* */
	hanson_add_object(h, "user", first);
	{
		int	user_first = 1;

		ecs_add_keyword(h, "id", qp->proc_euid, &user_first);
		if (e_pw != NULL)
			hanson_add_key_value(h, "name", e_pw->name,
			    &user_first);
	}
	hanson_close_object(h);

	/* process.group.* */
	hanson_add_object(h, "group", first);
	{
		int	group_first = 1;

		ecs_add_keyword(h, "id", qp->proc_egid, &group_first);
		if (e_gr != NULL)
			hanson_add_key_value(h, "name", e_gr->name,
			    &group_first);
	}
	hanson_close_object(h);

	/* process.real_user.* */
	hanson_add_object(h, "real_user", first);
	{
		int	real_first = 1;

		ecs_add_keyword(h, "id", qp->proc_uid, &real_first);
		if (r_pw != NULL)
			hanson_add_key_value(h, "name", r_pw->name,
			    &real_first);
	}
	hanson_close_object(h);

	/* process.real_group.* */
	hanson_add_object(h, "real_group", first);
	{
		int	real_group_first = 1;

		ecs_add_keyword(h, "id", qp->proc_gid, &real_group_first);
		if (r_gr != NULL)
			hanson_add_key_value(h, "name", r_gr->name,
			    &real_group_first);
	}
	hanson_close_object(h);

	/* process.saved_user.* */
	hanson_add_object(h, "saved_user", first);
	{
		int	saved_first = 1;

		ecs_add_keyword(h, "id", qp->proc_suid, &saved_first);
		if (s_pw != NULL)
			hanson_add_key_value(h, "name", s_pw->name,
			    &saved_first);
	}
	hanson_close_object(h);

	/* process.saved_group.* */
	hanson_add_object(h, "saved_group", first);
	{
		int	saved_group_first = 1;

		ecs_add_keyword(h, "id", qp->proc_sgid, &saved_group_first);
		if (s_gr != NULL)
			hanson_add_key_value(h, "name", s_gr->name,
			    &saved_group_first);
	}
	hanson_close_object(h);

	return (0);
}

static int
ecs_process_tty(struct hanson *h, const struct quark_process *qp, int *first)
{
	hanson_add_object(h, "tty", first);
	{
		int	tty_first = 1;

		hanson_add_object(h, "char_device", &tty_first);
		{
			int	char_device_first = 1;

			hanson_add_key_value_int(h, "major", qp->proc_tty_major,
			    &char_device_first);
			hanson_add_key_value_int(h, "minor", qp->proc_tty_minor,
			    &char_device_first);
		}
		hanson_close_object(h);
	}
	hanson_close_object(h);

	return (0);
}

static const char *
container_runtime(struct quark_container *container)
{
	if (!strncmp(container->container_id, "docker://", 9))
		return "docker";
	else if (!strncmp(container->container_id, "cri-o://", 8))
		return "cri-o";
	else if (!strncmp(container->container_id, "containerd://", 13))
		return "containerd";

	return "unknown";
}

static int
ecs_container(struct hanson *h, struct quark_container *container, int *first)
{
	struct quark_pod	*pod;
	struct label_node	*label;

	pod = container->pod;

	hanson_add_key_value(h, "id", container->container_id, first);
	if (container->name != NULL)
		hanson_add_key_value(h, "name", container->name, first);
	hanson_add_key_value(h, "runtime", container_runtime(container), first);

	if (container->privileged != QUARK_PRIV_UNKNOWN) {
		hanson_add_object(h, "security_context", first);
		{
			int	sc_first = 1;

			hanson_add_key_value_bool(h, "privileged",
			    container->privileged == QUARK_PRIV_YES, &sc_first);
		}
		hanson_close_object(h);
	}

	/* container.label.* */
	if (pod != NULL) {
		hanson_add_object(h, "labels", first);
		{
			int	label_first = 1;

			RB_FOREACH(label, label_tree, &pod->labels) {
				hanson_add_key_value(h, label->key, label->value, &label_first);
			}
		}
		hanson_close_object(h);
	}

	/* container image */
	hanson_add_object(h, "image", first);
	{
		int	image_first = 1;

		if (container->image != NULL)
			hanson_add_key_value(h, "full_id", container->image,
			    &image_first);
		if (container->image_name != NULL)
			hanson_add_key_value(h, "name", container->image_name,
			    &image_first);
		if (container->image_tag != NULL)
			hanson_add_key_value(h, "tag", container->image_tag,
			    &image_first);
		if (container->image_hash != NULL) {
			hanson_add_object(h, "hash", &image_first);
			{
				int	hash_first = 1;

				hanson_add_array(h, "all", &hash_first);
				{
					int	all_first = 1;

					hanson_add_string(h,
					    container->image_hash, &all_first);
				}
				hanson_close_array(h);

			}
			hanson_close_object(h);
		}
	}
	hanson_close_object(h);

	return (0);
}

static int
ecs_orchestrator(struct quark_kube *qkube, struct hanson *h, struct quark_pod *pod, int *first)
{
	struct label_node	*label;
	char			*cluster_name, *cluster_uid, *cluster_version;

	cluster_name = qkube->node.cluster_name;
	cluster_uid = qkube->node.cluster_uid;
	cluster_version = qkube->node.cluster_version;

	if (cluster_name != NULL ||
	    cluster_uid != NULL ||
	    cluster_version != NULL) {
		hanson_add_object(h, "cluster", first);
		{
			int	cluster_first = 1;

			if (cluster_name != NULL)
				hanson_add_key_value(h, "name", cluster_name,
				    &cluster_first);
			if (cluster_uid != NULL)
				hanson_add_key_value(h, "id", cluster_uid,
				    &cluster_first);
			if (cluster_version != NULL)
				hanson_add_key_value(h, "version", cluster_version,
				    &cluster_first);
		}
		hanson_close_object(h);
	}

	if (pod->ns != NULL)
		hanson_add_key_value(h, "namespace", pod->ns, first);

	hanson_add_object(h, "resource", first);
	{
		int	resource_first = 1;

		hanson_add_key_value(h, "type", "pod", &resource_first);
		if (pod->name != NULL)
			hanson_add_key_value(h, "name", pod->name,
			    &resource_first);

		hanson_add_array(h, "ip", &resource_first);
		{
			int	ip_first = 1;

			if (*pod->addr4_a != 0)
				hanson_add_string(h, pod->addr4_a, &ip_first);
			if (*pod->addr6_a != 0)
				hanson_add_string(h, pod->addr6_a, &ip_first);
		}
		hanson_close_array(h);

		hanson_add_object(h, "label", &resource_first);
		{
			int	label_first = 1;

			RB_FOREACH(label, label_tree, &pod->labels) {
				hanson_add_key_value(h,
				    label->key, label->value, &label_first);
			}
		}
		hanson_close_object(h);
	}
	hanson_close_object(h);

	return (0);
}

enum ecs_process_kind {
	ECS_PROC_TOP_LEVEL,
	ECS_PROC_PARENT,
	ECS_PROC_LEADER,	/* group_leader, session_leader, or entry_leader */
};

/*
 * Return a related process: with QQ_RELATIONS its pointer, otherwise a lookup
 * by pid, which finds nothing if the process is gone, or another process if a
 * new one took the pid.
 */
static const struct quark_process *
ecs_related(struct quark_queue *qq, const struct quark_process *rel, u32 pid)
{
	if (qq->flags & QQ_RELATIONS)
		return (rel);

	return (quark_process_lookup(qq, pid));
}

/*
 * process.* where qp is the actual process we are filling, and orig_qp is the
 * top level process, this is only relevant for session view, where we must
 * compare them and add same_as_process: bool. Kind expresses what kind of
 * process we are dealing it, TOP_LEVEL being the top level.
 */
static int
ecs_process(struct quark_queue *qq, struct hanson *h,
    const struct quark_process *qp, int kind, u64 boottime, int *first)
{
	const struct quark_process	*group_leader;
	const struct quark_process	*session_leader;
	const struct quark_process	*entry_leader;

	hanson_add_key_value_int(h, "pid", qp->pid, first);

	if (qp->flags & QUARK_F_PROC) {
		char	start_time[32];

		hanson_add_key_value(h, "entity_id", qp->proc_entity_id,
		    first);

		ecs_date(qp->proc_time_boot + boottime,
		    start_time, sizeof(start_time));
		hanson_add_key_value(h, "start", start_time, first);
		hanson_add_key_value_bool(h, "interactive", is_interactive(qp),
		    first);
		/* process.user.* */
		ecs_process_user(qq, h, qp, first);
		/* process.tty.* */
		ecs_process_tty(h, qp, first);
		/* process.thread.* */
		if (kind == ECS_PROC_TOP_LEVEL)
			ecs_thread(qq, h, qp, first);
	}

	if (qp->comm[0] != 0)
		hanson_add_key_value(h, "name", qp->comm, first);

	if (qp->exe != NULL)
		hanson_add_key_value(h, "executable", qp->exe, first);

	if (qp->cmdline != NULL) {
		int				 count;
		struct quark_cmdline_iter	 qcmdi;
		const char			*arg;

		/* process.args */
		hanson_add_array(h, "args", first);
		{
			int	args_first = 1;

			quark_cmdline_iter_init(&qcmdi, qp->cmdline, qp->cmdline_len);
			count = 0;
			while ((arg = quark_cmdline_iter_next(&qcmdi)) != NULL) {
				hanson_add_string(h, arg, &args_first);
				count++;
			}
		}
		hanson_close_array(h);
		hanson_add_key_value_int(h, "args_count", count, first);

		/* process.command_line */
		hanson_add_string(h, "command_line", first);
		hanson_add_ascii(h, ':');
		hanson_add_ascii(h, '"');
		quark_cmdline_iter_init(&qcmdi, qp->cmdline, qp->cmdline_len);
		count = 0;
		while ((arg = quark_cmdline_iter_next(&qcmdi)) != NULL) {
			if (count > 0)
				hanson_add_ascii(h, ' ');
			hanson_add_escaped(h, arg);
			count++;
		}
		hanson_add_ascii(h, '"');
	}

	if (qp->cwd != NULL)
		hanson_add_key_value(h, "working_directory", qp->cwd, first);

	if (qp->flags & QUARK_F_EXIT) {
		char	end_time[32];

		ecs_date(qp->exit_time_event + boottime,
		    end_time, sizeof(end_time));
		hanson_add_key_value(h, "end", end_time, first);

		hanson_add_key_value_int(h, "exit_code", qp->exit_code, first);
	}

	/* Done if no QUARK_F_PROC */
	if ((qp->flags & QUARK_F_PROC) == 0)
		return (0);

	/* Done if we're not top level */
	if (kind != ECS_PROC_TOP_LEVEL)
		return (0);

	/* process.parent.* */
	hanson_add_object(h, "parent", first);
	{
		int				 parent_first = 1;
		const struct quark_process	*parent;

		if ((parent = ecs_related(qq, qp->parent,
		    qp->proc_ppid)) != NULL)
			ecs_process(qq, h, parent,
			    ECS_PROC_PARENT, boottime, &parent_first);
	}
	hanson_close_object(h);

	/* Done if entry leader hasn't been opted in */
	if ((qq->flags & QQ_ENTRY_LEADER) == 0)
		return (0);

	group_leader = ecs_related(qq, qp->group_leader, qp->proc_pgid);
	session_leader = ecs_related(qq, qp->session_leader, qp->proc_sid);
	entry_leader = ecs_related(qq, qp->entry_leader, qp->proc_entry_leader);

	/* process.group_leader.* */
	if (group_leader != NULL) {
		hanson_add_object(h, "group_leader", first);
		{
			int	group_leader_first = 1;

			ecs_process(qq, h, group_leader,
			    ECS_PROC_LEADER, boottime, &group_leader_first);
			hanson_add_key_value_bool(h, "same_as_process",
			    group_leader == qp, &group_leader_first);
		}
		hanson_close_object(h);
	}
	/* process.session_leader.* */
	if (session_leader != NULL) {
		hanson_add_object(h, "session_leader", first);
		{
			int	session_leader_first = 1;

			ecs_process(qq, h, session_leader,
			    ECS_PROC_LEADER, boottime, &session_leader_first);
			hanson_add_key_value_bool(h, "same_as_process",
			    session_leader == qp, &session_leader_first);
		}
		hanson_close_object(h);
	}
	/* process.entry_leader.* */
	if (entry_leader != NULL) {
		hanson_add_object(h, "entry_leader", first);
		{
			int	entry_leader_first = 1;

			ecs_process(qq, h, entry_leader,
			    ECS_PROC_LEADER, boottime, &entry_leader_first);
			hanson_add_key_value_bool(h, "same_as_process",
			    entry_leader == qp, &entry_leader_first);
			/* process.entry_leader.entry_meta.* */
			hanson_add_object(h, "entry_meta", &entry_leader_first);
			{
				int		 entry_meta_first = 1;
				const char	*type;

				type = ecs_entry_leader_type(qp->proc_entry_leader_type);
				hanson_add_key_value(h, "type", type, &entry_meta_first);
			}
			hanson_close_object(h);
		}
		hanson_close_object(h);
	}

	return (0);
}

static int
ecs_socket(struct hanson *h, const struct quark_event *qev, int *first)
{
	const struct quark_socket	*qsk;
	char				 buf[INET6_ADDRSTRLEN];

	qsk = qev->socket;

	/* source.* */
	hanson_add_object(h, "source", first);
	{
		int	source_first = 1;

		if (inet_ntop(qsk->local.af, &qsk->local.u,
		    buf, sizeof(buf)) != NULL) {
			hanson_add_key_value(h, "address", buf, &source_first);
			hanson_add_key_value(h, "ip", buf, &source_first);
			hanson_add_key_value_int(h, "port", ntohs(qsk->local.port), &source_first);
		}
	}
	hanson_close_object(h);

	/* destination.* */
	hanson_add_object(h, "destination", first);
	{
		int	destination_first = 1;

		if (inet_ntop(qsk->remote.af, &qsk->remote.u,
		    buf, sizeof(buf)) != NULL) {
			hanson_add_key_value(h, "address", buf, &destination_first);
			hanson_add_key_value(h, "ip", buf, &destination_first);
			hanson_add_key_value_int(h, "port", ntohs(qsk->remote.port), &destination_first);
		}
	}
	hanson_close_object(h);

	/* network.* */
	hanson_add_object(h, "network", first);
	{
		int	 network_first = 1;
		char	*afs;

		/* we only have tcp for now */
		hanson_add_key_value(h, "transport", "tcp", &network_first);

		switch(qsk->local.af) {
		case AF_INET:
			afs = "ipv4";
			break;
		case AF_INET6:
			afs = "ipv6";
			break;
		default:
			afs = "unknown";
			break;
		}

		hanson_add_key_value(h, "type", afs, &network_first);
		/* XXX missing direction */
	}
	hanson_close_object(h);

	return (0);
}

/*
 * The part of the last path component after its last dot, NULL if none.
 */
static const char *
ecs_file_extension(const char *path)
{
	const char	*ext;

	if ((ext = safe_basename(path)) == NULL)
		return (NULL);
	ext = strrchr(ext, '.');
	if (ext == NULL || ext[1] == 0)
		return (NULL);

	return (ext + 1);
}

/*
 * The old path of a rename or a link goes in file.Ext.original, as Elastic
 * Defend has it for a rename, and the target of a symlink in
 * file.target_path.
 */
static int
ecs_file(struct quark_queue *qq, struct hanson *h,
    const struct quark_event *qev, int *first)
{
	struct quark_file	*file = qev->file;
	char			 buf[32];
	const char		*ext;
	struct quark_passwd	*pw;
	struct quark_group	*gr;

	pw = quark_passwd_lookup(qq, file->uid);
	gr = quark_group_lookup(qq, file->gid);
	ext = ecs_file_extension(file->path);

	hanson_add_key_value(h, "path", file->path, first);
	if (ext != NULL)
		hanson_add_key_value(h, "extension", ext, first);
	if (file->sym_target != NULL)
		hanson_add_key_value(h, "target_path", file->sym_target, first);
	if (file->old_path != NULL) {
		ext = ecs_file_extension(file->old_path);
		hanson_add_object(h, "Ext", first);
		{
			int	ext_first = 1;

			hanson_add_object(h, "original", &ext_first);
			{
				int	original_first = 1;

				hanson_add_key_value(h, "path", file->old_path,
				    &original_first);
				if (ext != NULL)
					hanson_add_key_value(h, "extension",
					    ext, &original_first);
			}
			hanson_close_object(h);
		}
		hanson_close_object(h);
	}
	ecs_add_keyword(h, "inode", file->inode, first);
	hanson_add_key_value_int(h, "size", file->size, first);
	ecs_add_keyword(h, "uid", file->uid, first);
	if (pw != NULL)
		hanson_add_key_value(h, "owner", pw->name, first);
	ecs_add_keyword(h, "gid", file->gid, first);
	if (gr != NULL)
		hanson_add_key_value(h, "group", gr->name, first);

	snprintf(buf, sizeof(buf), "0%o", file->mode);
	hanson_add_key_value(h, "mode", buf, first);

	ecs_date(file->ctime, buf, sizeof(buf));
	hanson_add_key_value(h, "ctime", buf, first);
	ecs_date(file->mtime, buf, sizeof(buf));
	hanson_add_key_value(h, "mtime", buf, first);
	ecs_date(file->atime, buf, sizeof(buf));
	hanson_add_key_value(h, "atime", buf, first);

	return (0);
}

static int
ecs_file_access(struct quark_queue *qq, struct hanson *h,
    const struct quark_file_access *access, int *first)
{
	struct quark_passwd	*pw;
	struct quark_group	*gr;
	char			 buf[32];
	const char		*ext;
	int			 ext_first = 1;

	/* Fields shared with ecs_file() use the same forms. No file times. */
	hanson_add_key_value(h, "path", access->path, first);
	if ((ext = ecs_file_extension(access->path)) != NULL)
		hanson_add_key_value(h, "extension", ext, first);
	ecs_add_keyword(h, "inode", access->inode, first);
	hanson_add_key_value_int(h, "size", access->size, first);
	ecs_add_keyword(h, "uid", access->uid, first);
	if ((pw = quark_passwd_lookup(qq, access->uid)) != NULL)
		hanson_add_key_value(h, "owner", pw->name, first);
	ecs_add_keyword(h, "gid", access->gid, first);
	if ((gr = quark_group_lookup(qq, access->gid)) != NULL)
		hanson_add_key_value(h, "group", gr->name, first);
	snprintf(buf, sizeof(buf), "0%o", access->mode);
	hanson_add_key_value(h, "mode", buf, first);
	if (access->sym_target != NULL)
		hanson_add_key_value(h, "target_path", access->sym_target, first);

	hanson_add_object(h, "Ext", first);
	hanson_add_key_value_int(h, "open_flags", access->open_flags, &ext_first);
	hanson_add_key_value_int(h, "fmode", access->fmode, &ext_first);
	hanson_add_array(h, "access", &ext_first);
	{
		int	access_first = 1;
		size_t	i;

		for (i = 0; i < nitems(file_access_flags); i++) {
			if (file_access_has_flag(access->open_flags,
			    file_access_flags[i].flag))
				hanson_add_string(h, file_access_flags[i].name,
				    &access_first);
		}
	}
	hanson_close_array(h);
	hanson_close_object(h);

	return (0);
}

static int
ecs_host(struct quark_queue *qq, struct hanson *h, int *first)
{
	struct quark_sysinfo	*si = &qq->sysinfo;
	size_t			 i;

	if (si->hostname != NULL) {
		hanson_add_key_value(h, "hostname", si->hostname, first);
		hanson_add_key_value(h, "name", si->hostname, first);
	}
	if (si->uts_machine != NULL)
		hanson_add_key_value(h, "architecture", si->uts_machine, first);

	if (si->boot_id != NULL) {
		hanson_add_object(h, "boot", first);
		{
			int	boot_first = 1;

			hanson_add_key_value(h, "id", si->boot_id, &boot_first);
		}
		hanson_close_object(h);
	}

	hanson_add_array(h, "ip", first);
	{
		int	ip_first = 1;

		for (i = 0; i < si->ip_addrs_len; i++) {
			hanson_add_string(h, si->ip_addrs[i], &ip_first);
		}
	}
	hanson_close_array(h);

	hanson_add_array(h, "mac", first);
	{
		int	mac_first = 1;

		for (i = 0; i < si->mac_addrs_len; i++) {
			hanson_add_string(h, si->mac_addrs[i], &mac_first);
		}
	}
	hanson_close_array(h);

	hanson_add_object(h, "os", first);
	{
		int	os_first = 1;

		if (si->uts_release)
			hanson_add_key_value(h, "kernel",
			    si->uts_release, &os_first);
		if (si->os_name)
			hanson_add_key_value(h, "name",
			    si->os_name, &os_first);
		if (si->os_version_id)
			hanson_add_key_value(h, "version",
			    si->os_version_id, &os_first);
		if (si->os_pretty_name)
			hanson_add_key_value(h, "full",
			    si->os_pretty_name, &os_first);
		if (si->os_release_type)
			hanson_add_key_value(h, "release_type",
			    si->os_release_type, &os_first);
	}
	hanson_close_object(h);

	/* XXX missing bootid, boot.id, id */
	return (0);
}

int
quark_event_to_ecs(struct quark_queue *qq, const struct quark_event *qev,
    char **buf, size_t *buf_len)
{
	struct hanson	h;
	u64		boottime;
	int		top_first;

	if (qev->events == QUARK_EV_BYPASS)
		return (errno = EINVAL, -1);

	if (hanson_open(&h) == -1)
		return (-1);

	/* Fetched once per event, shared by every process it describes */
	boottime = quark_get_boottime();
	top_first = 1;
	hanson_add_object(&h, "event", &top_first);
	{
		int	event_first = 1;

		ecs_event_action(&h, qev, &event_first);
		hanson_add_key_value(&h, "kind", "event", &event_first);
	}
	hanson_close_object(&h);


	if (qq->qkube != NULL) {
		hanson_add_object(&h, "cloud", &top_first);
		{
			int	cloud_first = 1;

			ecs_cloud(&h, qq->qkube, &cloud_first);
		}
		hanson_close_object(&h);
	}

	if (qev->process != NULL) {
		if (qev->process->container != NULL) {
			hanson_add_object(&h, "container", &top_first);
			{
				int	container_first = 1;

				ecs_container(&h, qev->process->container,
				    &container_first);
			}
			hanson_close_object(&h);

			if (qq->qkube != NULL && qev->process->container->pod != NULL) {
				hanson_add_object(&h, "orchestrator", &top_first);
				{
					int	orchestrator_first = 1;

					ecs_orchestrator(qq->qkube, &h,
					    qev->process->container->pod,
					    &orchestrator_first);
				}
				hanson_close_object(&h);
			}
		}

		hanson_add_object(&h, "process", &top_first);
		{
			int	process_first = 1;

			ecs_process(qq, &h, qev->process,
			    ECS_PROC_TOP_LEVEL, boottime, &process_first);
		}
		hanson_close_object(&h);
	} else if (qev->file_access != NULL) {
		int	process_first = 1;

		hanson_add_object(&h, "process", &top_first);
		hanson_add_key_value_int(&h, "pid", qev->file_access->pid,
		    &process_first);
		hanson_close_object(&h);
	}

	if (qev->socket != NULL)
		ecs_socket(&h, qev, &top_first);

	if (qev->file != NULL || qev->file_access != NULL) {
		hanson_add_object(&h, "file", &top_first);
		{
			int	file_first = 1;

			if (qev->file != NULL)
				ecs_file(qq, &h, qev, &file_first);
			else
				ecs_file_access(qq, &h, qev->file_access,
				    &file_first);
		}
		hanson_close_object(&h);
	}

	hanson_add_object(&h, "host", &top_first);
	{
		int	host_first = 1;

		ecs_host(qq, &h, &host_first);
	}
	hanson_close_object(&h);

	if (hanson_close(&h, buf, buf_len) == -1)
		return (-1);

	return (0);
}
