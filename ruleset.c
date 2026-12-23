// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <sys/stat.h>
#include <sys/types.h>

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "quark.h"
#include "rule_fields.h"

/* The values of event.scope, see event_scope() */
static const struct rule_field_word scope_words[] = {
	{ "container",	QUARK_RULE_SCOPE_CONTAINER,	0 },
	{ "host",	QUARK_RULE_SCOPE_HOST,		0 },
	{ "unknown",	QUARK_RULE_SCOPE_UNKNOWN,	0 },
	{ NULL,		0,				0 }
};

/* The values of process.operation, each an event bit */
static const struct rule_field_word operation_words[] = {
	{ "fork",	QUARK_EV_FORK,	0 },
	{ "exec",	QUARK_EV_EXEC,	0 },
	{ "exit",	QUARK_EV_EXIT,	0 },
	{ NULL,		0,		0 }
};

/*
 * The values of process.interactive, see quark_process_interactive(), and
 * of file.executable
 */
static const struct rule_field_word boolean_words[] = {
	{ "true",	1,	0 },
	{ "false",	0,	0 },
	{ NULL,		0,	0 }
};

/*
 * Every class but QQ_FE_LINK gives modify events. A class added later
 * counts as one, so that a rule on modify opens the queue.
 */
#define FE_MODIFY	(QQ_FE_ALL & ~QQ_FE_LINK)

/*
 * The values of file.operation, each a QUARK_FILE_OP_* bit. Create, remove
 * and move events are always collected.
 */
static const struct rule_field_word file_operation_words[] = {
	{ "create",	QUARK_FILE_OP_CREATE,	0 },
	{ "modify",	QUARK_FILE_OP_MODIFY,	FE_MODIFY },
	{ "delete",	QUARK_FILE_OP_REMOVE,	0 },
	{ "rename",	QUARK_FILE_OP_MOVE,	0 },
	{ "link",	QUARK_FILE_OP_LINK,	QQ_FE_LINK },
	{ NULL,		0,			0 }
};

/*
 * The values of file.change, each a QUARK_FILE_CH_* bit, xattrs has none.
 * A write and a truncate change the content.
 */
static const struct rule_field_word file_change_words[] = {
	{ "open_write",	QUARK_FILE_CH_OPEN_WRITE, QQ_FE_OPEN_WRITE },
	{ "content",	QUARK_FILE_CH_CONTENT,	QQ_FE_WRITE | QQ_FE_TRUNCATE },
	{ "perms",	QUARK_FILE_CH_PERMS,	QQ_FE_CHMOD },
	{ "owner",	QUARK_FILE_CH_OWNER,	QQ_FE_CHOWN },
	{ NULL,		0,			0 }
};

/*
 * The values of file.action, each a QUARK_FILE_ACTION_* value, see
 * file_action_conds[]. Each value has a condition on a create, delete or
 * move event, which are always collected, so no value needs a class.
 */
static const struct rule_field_word file_action_words[] = {
	{ "create",	 QUARK_FILE_ACTION_CREATE,	0 },
	{ "delete",	 QUARK_FILE_ACTION_DELETE,	0 },
	{ "modify",	 QUARK_FILE_ACTION_MODIFY,	0 },
	{ "exec_create", QUARK_FILE_ACTION_EXEC_CREATE,	0 },
	{ "exec_modify", QUARK_FILE_ACTION_EXEC_MODIFY,	0 },
	{ NULL,		 0,				0 }
};

/*
 * The conditions of the values of file.action, a value matches when one of
 * its conditions matches. A condition is one file field, and with exec also
 * "file.executable true". The id of file.operation and file.change is a mask
 * here: it matches one of its bits, as the value list of the field does.
 */
#define FA(_a)	QUARK_FILE_ACTION_ ## _a
#define RF(_f)	QUARK_RF_FILE_ ## _f
#define OP(_o)	QUARK_FILE_OP_ ## _o
#define CH(_c)	QUARK_FILE_CH_ ## _c
static const struct {
	u32	action;		/* QUARK_FILE_ACTION_* */
	u64	code;		/* QUARK_RF_* */
	u32	id;
	int	exec;		/* and file.executable true */
} file_action_conds[] = {
	{ FA(CREATE),	   RF(OPERATION), OP(CREATE) | OP(MOVE) | OP(LINK), 0 },
	{ FA(DELETE),	   RF(OPERATION), OP(REMOVE) | OP(MOVE),	    0 },
	{ FA(MODIFY),	   RF(CHANGE),
	    CH(OPEN_WRITE) | CH(CONTENT) | CH(PERMS),			    0 },
	{ FA(MODIFY),	   RF(OPERATION), OP(CREATE) | OP(LINK),	    0 },
	{ FA(EXEC_CREATE), RF(EXEC_CHANGE), 0,				    0 },
	{ FA(EXEC_CREATE), RF(OPERATION), OP(MOVE),			    1 },
	{ FA(EXEC_MODIFY), RF(CHANGE),	  CH(OPEN_WRITE) | CH(CONTENT),	    1 },
	{ FA(EXEC_MODIFY), RF(OPERATION), OP(CREATE) | OP(LINK),	    1 },
};
#undef FA
#undef RF
#undef OP
#undef CH

/* The values of file.type, the type bits of a mode, named as in ECS */
static const struct rule_field_word file_type_words[] = {
	{ "file",	S_IFREG,	0 },
	{ "dir",	S_IFDIR,	0 },
	{ "symlink",	S_IFLNK,	0 },
	{ NULL,		0,		0 }
};

/*
 * The fields of a rule, one entry per QUARK_RF_* code. The parser, the
 * checks of a value and the checks of the backends at queue open read the
 * field from here. A new field needs:
 * - its QUARK_RF_* bit in nova.h;
 * - its entry, with the flag of each backend that takes it at queue open,
 *   see kprobe_check_ruleset() and validate_ruleset(), and RFK_WILD if it
 *   takes text: each text field of the language takes one * wildcard;
 * - its case in quark_rule_field_match(), which reads the member of its
 *   kind, else the field loads and never matches;
 * - with words, the file event class of a word that matches only the
 *   events of that class, see rule_check_file_events();
 * - for a file field, RFF_FILE, so that the EBPF backend rejects it without
 *   QQ_FILE, see rule_check_file_events();
 * - in ruleset-test.c, its keyword case and a bad value in t_rule_parser(),
 *   a match test of its own with good values, and the verdict of each
 *   backend written out, as in t_nova_ruleset_validation() and
 *   t_rule_container_kprobe();
 * - with RFF_NOVA, its case in nova_rule_from_quark() and in the BPF
 *   program, and with a wildcard also its META_RF_* in nova.h, counted in
 *   NOVA_PATH_FIELDS, and its case in alloc_path();
 * - its description in quark-ruleset(5).
 * A new kind also needs a case in each switch on enum rule_field_kind.
 */
const struct rule_field_def rule_field_defs[] = {
	/* code				name			kind */
	{ QUARK_RF_PID,			"process.pid",		RFK_PID,
	    RFF_KPROBE | RFF_NOVA, NULL },
	{ QUARK_RF_PPID,		"process.ppid",		RFK_PID,
	    RFF_KPROBE | RFF_NOVA, NULL },
	{ QUARK_RF_UID,			"process.uid",		RFK_ID,
	    RFF_KPROBE | RFF_NOVA, NULL },
	{ QUARK_RF_GID,			"process.gid",		RFK_ID,
	    RFF_KPROBE | RFF_NOVA, NULL },
	{ QUARK_RF_SID,			"process.sid",		RFK_ID,
	    RFF_KPROBE | RFF_NOVA, NULL },
	{ QUARK_RF_COMM,		"QUARK_RF_COMM",	RFK_COMM,
	    RFF_KPROBE | RFF_API, NULL },
	{ QUARK_RF_EXE,			"process.exe",		RFK_WILD,
	    RFF_KPROBE | RFF_NOVA, NULL },
	{ QUARK_RF_FILEPATH,		"file.path",		RFK_WILD,
	    RFF_KPROBE, NULL },
	{ QUARK_RF_POISON,		"poison",		RFK_POISON,
	    RFF_KPROBE, NULL },
	{ QUARK_RF_FILE_EXEC_CHANGE,	"file.exec_change",	RFK_NONE,
	    RFF_KPROBE, NULL },
	{ QUARK_RF_EVENT_SCOPE,		"event.scope",		RFK_WORD,
	    0, scope_words },
	{ QUARK_RF_POD_NAME,		"pod.name",		RFK_WILD,
	    0, NULL },
	{ QUARK_RF_CONTAINER_IMAGE,	"container.image",	RFK_WILD,
	    0, NULL },
	{ QUARK_RF_POD_NAMESPACE,	"pod.namespace",	RFK_WILD,
	    0, NULL },
	{ QUARK_RF_PROCESS_OPERATION,	"process.operation",	RFK_WORD,
	    RFF_KPROBE, operation_words },
	{ QUARK_RF_PROCESS_COMM,	"process.comm",		RFK_WILD,
	    RFF_KPROBE | RFF_COMM, NULL },
	{ QUARK_RF_PROCESS_NAME,	"process.name",		RFK_WILD,
	    RFF_KPROBE, NULL },
	{ QUARK_RF_PROCESS_INTERACTIVE,	"process.interactive",	RFK_WORD,
	    RFF_KPROBE, boolean_words },
	{ QUARK_RF_FILE_OPERATION,	"file.operation",	RFK_WORD,
	    RFF_FILE, file_operation_words },
	{ QUARK_RF_FILE_CHANGE,		"file.change",		RFK_WORD,
	    RFF_FILE, file_change_words },
	{ QUARK_RF_FILE_EXECUTABLE,	"file.executable",	RFK_WORD,
	    RFF_FILE, boolean_words },
	{ QUARK_RF_FILE_TYPE,		"file.type",		RFK_WORD,
	    RFF_FILE, file_type_words },
	{ QUARK_RF_FILE_OLD_PATH,	"file.old_path",	RFK_WILD,
	    RFF_FILE, NULL },
	{ QUARK_RF_CONTAINER_IMAGE_NAME, "container.image.name", RFK_WILD,
	    0, NULL },
	{ QUARK_RF_CONTAINER_IMAGE_FULL_NAME, "container.image.full_name",
	    RFK_WILD, 0, NULL },
	{ QUARK_RF_CONTAINER_IMAGE_TAG,	"container.image.tag",	RFK_WILD,
	    0, NULL },
	{ QUARK_RF_FILE_TARGET,		"file.target",		RFK_WILD,
	    RFF_FILE, NULL },
	{ QUARK_RF_FILE_ACTION,		"file.action",		RFK_WORD,
	    RFF_FILE, file_action_words },
	{ 0 }
};

/* The field of a QUARK_RF_* code, or NULL */
const struct rule_field_def *
rule_field_def_by_code(u64 code)
{
	const struct rule_field_def	*def;

	for (def = rule_field_defs; def->code != 0; def++) {
		if (def->code == code)
			return (def);
	}

	return (NULL);
}

/* The word of a value of an RFK_WORD field, or NULL */
static const struct rule_field_word *
rule_field_word_by_value(const struct rule_field_def *def, u32 value)
{
	const struct rule_field_word	*w;

	for (w = def->words; w->word != NULL; w++) {
		if (w->value == value)
			return (w);
	}

	return (NULL);
}

/* The field of a name in the rule language, or NULL */
const struct rule_field_def *
rule_field_def_by_name(const char *name)
{
	const struct rule_field_def	*def;

	for (def = rule_field_defs; def->code != 0; def++) {
		if (!(def->flags & RFF_API) && !strcmp(def->name, name))
			return (def);
	}

	return (NULL);
}

/* The names of the file event classes, for the warnings */
static const struct {
	int		 fe;
	const char	*name;
} fe_names[] = {
	{ QQ_FE_WRITE,		"QQ_FE_WRITE" },
	{ QQ_FE_TRUNCATE,	"QQ_FE_TRUNCATE" },
	{ QQ_FE_CHMOD,		"QQ_FE_CHMOD" },
	{ QQ_FE_CHOWN,		"QQ_FE_CHOWN" },
	{ QQ_FE_OPEN_WRITE,	"QQ_FE_OPEN_WRITE" },
	{ QQ_FE_LINK,		"QQ_FE_LINK" },
};

/*
 * Fail if a condition of the ruleset matches no event that the file event
 * classes fe, QQ_FE_*, collect: each value is a word that needs a class
 * that fe leaves out. A value list with one value that can match passes.
 * An fe of 0 is a queue without QQ_FILE: an RFF_FILE field fails.
 * Returns -1 with errno set to EINVAL, and a warning that names the field
 * and the classes that it needs.
 */
int
rule_check_file_events(const struct quark_ruleset *ruleset, int fe)
{
	const struct rule_field_def	*def;
	const struct rule_field_word	*w;
	const struct quark_rule_cond	*cond;
	char				 classes[128];
	size_t				 i, j, k;
	int				 need;

	if (ruleset == NULL)
		return (0);
	for (i = 0; i < ruleset->n_rules; i++) {
		for (j = 0; j < ruleset->rules[i].n_conds; j++) {
			cond = &ruleset->rules[i].conds[j];
			def = rule_field_def_by_code(cond->code);
			if (def == NULL)
				continue;
			if (fe == 0 && (def->flags & RFF_FILE)) {
				qwarnx("%s matches no event: the queue needs "
				    "QQ_FILE", def->name);
				return (errno = EINVAL, -1);
			}
			if (def->kind != RFK_WORD)
				continue;
			need = 0;
			for (k = 0; k < cond->n_values; k++) {
				w = rule_field_word_by_value(def,
				    cond->values[k].id);
				if (w == NULL || w->fe == 0 || (w->fe & fe))
					break;
				need |= w->fe;
			}
			if (k < cond->n_values)
				continue;
			classes[0] = 0;
			for (k = 0; k < nitems(fe_names); k++) {
				if (!(need & fe_names[k].fe))
					continue;
				if (classes[0] != 0)
					strlcat(classes, ", ", sizeof(classes));
				strlcat(classes, fe_names[k].name,
				    sizeof(classes));
			}
			qwarnx("%s matches no event: file_events needs %s%s",
			    def->name, (need & (need - 1)) ? "one of " : "",
			    classes);
			return (errno = EINVAL, -1);
		}
	}

	return (0);
}

/*
 * If a text value of the field is short enough to ever match. An RFF_COMM
 * value has at most RULE_COMM_MAX bytes besides a *, the length of a task
 * name. A NULL text fits, the check of the value rejects it.
 */
int
rule_field_text_fits(const struct rule_field_def *def, const char *text)
{
	size_t	len;

	if (!(def->flags & RFF_COMM) || text == NULL)
		return (1);
	len = strlen(text);
	if (strchr(text, '*') != NULL)
		len--;

	return (len <= RULE_COMM_MAX);
}

void
quark_ruleset_init(struct quark_ruleset *ruleset)
{
	bzero(ruleset, sizeof(*ruleset));
}

/* Free what rule_field_validate() allocated for one value */
static void
rule_field_free(struct quark_rule_field *rf)
{
	const struct rule_field_def	*def;

	if ((def = rule_field_def_by_code(rf->code)) == NULL)
		return;
	switch (def->kind) {
	case RFK_WILD:
		free(rf->wild.pre);
		rf->wild.pre = NULL;
		break;
	case RFK_NONE:		/* FALLTHROUGH */
	case RFK_PID:		/* FALLTHROUGH */
	case RFK_ID:		/* FALLTHROUGH */
	case RFK_WORD:		/* FALLTHROUGH */
	case RFK_POISON:	/* FALLTHROUGH */
	case RFK_COMM:
		break;
	}
}

void
quark_ruleset_clear(struct quark_ruleset *ruleset)
{
	struct quark_rule	*rule;
	struct quark_rule_cond	*cond;
	size_t			 i, j, k;

	for (i = 0; i < ruleset->n_rules; i++) {
		rule = ruleset->rules + i;
		for (j = 0; j < rule->n_conds; j++) {
			cond = rule->conds + j;
			for (k = 0; k < cond->n_values; k++)
				rule_field_free(cond->values + k);
			free(cond->values);
		}
		free(rule->conds);
	}

	free(ruleset->rules);
	quark_ruleset_init(ruleset);
}

int
quark_ruleset_parse(struct quark_ruleset *ruleset, FILE *in,
    char *err_buf, size_t err_buf_len)
{
	struct quark_parser_ctx	 ctx;
	size_t			 i;
	int			 quark_parse(struct quark_parser_ctx *);

	quark_ruleset_init(ruleset);
	bzero(&ctx, sizeof(ctx));
	ctx.in = in;
	ctx.ruleset = ruleset;

	quark_parse(&ctx);

	/* Free up parser arena */
	for (i = 0; i < ctx.n_allocs; i++)
		free(ctx.allocs[i]);
	free(ctx.allocs);
	free(ctx.strs);

	if (ctx.error) {
		quark_ruleset_clear(ctx.ruleset);
		if (err_buf != NULL)
			strlcpy(err_buf, ctx.errorbuf, err_buf_len);

		return (-1);
	}

	return (0);
}

static int
path_match(struct quark_rule_field *field, const char *a)
{
	struct quark_wild	*w = &field->wild;
	size_t			 alen;

	/*
	 * Include NUL in the comparison. Without it, "foo" would match "foobar"
	 * as a prefix. pre_len includes the NUL when it's an exact match. If
	 * post_len is 0, NUL is not included (hence zero), if post_len is
	 * positive, NUL is included.
	 */
	alen = strlen(a) + 1;	/* include NUL */

	if (w->pre_len + w->post_len > alen)
		return (0);
	if (memcmp(w->pre, a, w->pre_len) != 0)
		return (0);
	if (memcmp(w->post, a + alen - w->post_len, w->post_len) != 0)
		return (0);

	return (1);
}

/*
 * The event.scope of an event, one of QUARK_RULE_SCOPE_*. The values are
 * disjoint, a value needs positive evidence, and "not a container" is
 * { host unknown }:
 *   container	the last cgroup component names a container, including in
 *		a path relative to a cgroup namespace
 *   host	the cgroup is in the systemd host layout, see cgroup_is_host()
 *   unknown	everything else: no process, no or empty cgroup, an
 *		unrecognized layout, a cgroup nested in a container, or
 *		the container ID could not be stored
 *		(process_container_id() tries again next time)
 */
static int
event_scope(struct quark_event *qev)
{
	struct quark_process	*qp;

	qp = (struct quark_process *)qev->process;
	if (qp == NULL || qp->cgroup == NULL || *qp->cgroup == 0)
		return (QUARK_RULE_SCOPE_UNKNOWN);
	if (process_container_id(qp) != NULL)
		return (QUARK_RULE_SCOPE_CONTAINER);
	if (qp->host_scope == QUARK_RULE_SCOPE_INVALID)
		qp->host_scope = cgroup_is_host(qp->cgroup) ?
		    QUARK_RULE_SCOPE_HOST : QUARK_RULE_SCOPE_UNKNOWN;

	return (qp->host_scope);
}

/*
 * 1 if the file has an execute bit, for the user, the group or others, 0 if
 * not, -1 if its mode has no type: a mode without a type is unknown.
 */
static int
file_executable(const struct quark_file *file)
{
	if ((file->mode & S_IFMT) == 0)
		return (-1);

	return ((file->mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0);
}

static int	file_action_match(struct quark_rule *, u32,
		    struct quark_event *);

/* 1 for match, 0 for non match */
static int
quark_rule_field_match(struct quark_rule *rule, struct quark_rule_field *field,
    struct quark_event *qev)
{
	const struct quark_process	*qp;
	const char			*name;
	char				 name_buf[NAME_MAX + 1];

	qp = qev->process;

#define MATCH_PROC_FIELD(_p, _n, _v)					\
	((_p) != NULL && ((_p)->flags & QUARK_F_PROC) && (_p)->_n == (_v))

	switch (field->code) {
	case QUARK_RF_PID:
		if (qp != NULL)
			return (qp->pid == field->pid);
		break;
	case QUARK_RF_PPID:
		return (MATCH_PROC_FIELD(qp, proc_ppid, field->pid));
	case QUARK_RF_EXE:
		if (qp != NULL && qp->exe != NULL)
			return (path_match(field, qp->exe));
		break;
	case QUARK_RF_UID:
		return (MATCH_PROC_FIELD(qp, proc_uid, field->id));
	case QUARK_RF_GID:
		return (MATCH_PROC_FIELD(qp, proc_gid, field->id));
	case QUARK_RF_SID:
		return (MATCH_PROC_FIELD(qp, proc_sid, field->id));
		break;
	case QUARK_RF_COMM:
		if (qp != NULL)
			return (!strcmp(field->comm, qp->comm));
		break;
	case QUARK_RF_PROCESS_COMM:
		if (qp != NULL && qp->comm[0] != 0)
			return (path_match(field, qp->comm));
		break;
	case QUARK_RF_PROCESS_NAME:
		if (qp != NULL && (name = process_name(qp, name_buf,
		    sizeof(name_buf))) != NULL)
			return (path_match(field, name));
		break;
	case QUARK_RF_PROCESS_INTERACTIVE:
		/* -1 without QUARK_F_PROC matches neither value */
		return (quark_process_interactive(qp) == (int)field->id);
	case QUARK_RF_FILEPATH:
		if (qev->file != NULL)
			return (path_match(field, qev->file->path));
		break;
	case QUARK_RF_FILE_EXEC_CHANGE:
		if (qev->file != NULL)
			return (((qev->file->op_mask & QUARK_FILE_OP_CREATE) ||
			    (qev->file->change_mask & QUARK_FILE_CH_PERMS)) &&
			    file_executable(qev->file) == 1);
		break;
	case QUARK_RF_FILE_OPERATION:
		/* An aggregated event has several, each one matches */
		if (qev->file != NULL)
			return ((qev->file->op_mask & field->id) != 0);
		break;
	case QUARK_RF_FILE_CHANGE:
		if (qev->file != NULL)
			return ((qev->file->change_mask & field->id) != 0);
		break;
	case QUARK_RF_FILE_EXECUTABLE:
		/* A mode without a type is unknown, no value matches */
		if (qev->file != NULL)
			return (file_executable(qev->file) == (int)field->id);
		break;
	case QUARK_RF_FILE_TYPE:
		if (qev->file != NULL)
			return ((qev->file->mode & S_IFMT) == field->id);
		break;
	case QUARK_RF_FILE_OLD_PATH:
		if (qev->file != NULL && qev->file->old_path != NULL)
			return (path_match(field, qev->file->old_path));
		break;
	case QUARK_RF_FILE_TARGET:
		/* file.path or file.old_path */
		if (qev->file != NULL)
			return (path_match(field, qev->file->path) ||
			    (qev->file->old_path != NULL &&
			    path_match(field, qev->file->old_path)));
		break;
	case QUARK_RF_FILE_ACTION:
		return (file_action_match(rule, field->id, qev));
	case QUARK_RF_POD_NAME:
		if (qp != NULL && qp->container != NULL &&
		    qp->container->pod != NULL &&
		    qp->container->pod->name != NULL)
			return (path_match(field, qp->container->pod->name));
		break;
	case QUARK_RF_POD_NAMESPACE:
		if (qp != NULL && qp->container != NULL &&
		    qp->container->pod != NULL &&
		    qp->container->pod->ns != NULL)
			return (path_match(field, qp->container->pod->ns));
		break;
	case QUARK_RF_CONTAINER_IMAGE:
		if (qp != NULL && qp->container != NULL &&
		    qp->container->image != NULL)
			return (path_match(field, qp->container->image));
		break;
	case QUARK_RF_CONTAINER_IMAGE_NAME:
		if (qp != NULL && qp->container != NULL &&
		    qp->container->image_name != NULL)
			return (path_match(field, qp->container->image_name));
		break;
	case QUARK_RF_CONTAINER_IMAGE_FULL_NAME:
		if (qp != NULL && qp->container != NULL &&
		    qp->container->image_full_name != NULL)
			return (path_match(field,
			    qp->container->image_full_name));
		break;
	case QUARK_RF_CONTAINER_IMAGE_TAG:
		if (qp != NULL && qp->container != NULL &&
		    qp->container->image_tag != NULL)
			return (path_match(field, qp->container->image_tag));
		break;
	case QUARK_RF_EVENT_SCOPE:
		return ((int)field->id == event_scope(qev));
	case QUARK_RF_PROCESS_OPERATION:
		/* An aggregated event has several, each one matches */
		return ((qev->events & field->id) != 0);
	case QUARK_RF_POISON:
		if (qp != NULL)
			return (qp->poison_tag == field->poison_tag);
		break;
	default:
		break;
	}

#undef MATCH_PROC_FIELD

	return (0);
}

/*
 * 1 when a condition of the file.action value matches, see
 * file_action_conds[]. Each field of a condition is matched as the field.
 */
static int
file_action_match(struct quark_rule *rule, u32 action, struct quark_event *qev)
{
	struct quark_rule_field	rf, exec;
	size_t			i;

	bzero(&exec, sizeof(exec));
	exec.code = QUARK_RF_FILE_EXECUTABLE;
	exec.id = 1;
	for (i = 0; i < nitems(file_action_conds); i++) {
		if (file_action_conds[i].action != action)
			continue;
		bzero(&rf, sizeof(rf));
		rf.code = file_action_conds[i].code;
		rf.id = file_action_conds[i].id;
		if (quark_rule_field_match(rule, &rf, qev) &&
		    (!file_action_conds[i].exec ||
		    quark_rule_field_match(rule, &exec, qev)))
			return (1);
	}

	return (0);
}

/* 1 when one of the values matches, the values of a field are ORed */
static int
cond_match(struct quark_rule *rule, struct quark_rule_cond *cond,
    struct quark_event *qev)
{
	size_t	i;

	for (i = 0; i < cond->n_values; i++) {
		if (quark_rule_field_match(rule, cond->values + i, qev))
			return (1);
	}

	return (0);
}

/* 1 when every condition matches, the conditions of a rule are ANDed */
static int
rule_match(struct quark_rule *rule, struct quark_event *qev)
{
	size_t	i;

	for (i = 0; i < rule->n_conds; i++) {
		if (!cond_match(rule, rule->conds + i, qev))
			return (0);
	}

	return (1);
}

/*
 * Evaluate the ruleset on an event, top to bottom. Set qev->tags and return
 * the first pass or drop rule that matches, or NULL. Poison rules and tag
 * blocks don't end the evaluation, all of them apply.
 *
 * A tag block sets its tag when no "except on" line matches and one "on"
 * line matches. The except lines come first, so the first match in a
 * block decides it: an except line leaves the block, an on line sets the
 * tag and leaves the block too, the rest can't add anything. A block whose
 * tag is already set is skipped, an except line is local to its block and
 * never removes a tag.
 *
 * The caller decides delivery: a drop removes only an event without tags.
 */
struct quark_rule *
quark_ruleset_match(struct quark_ruleset *ruleset, struct quark_event *qev)
{
	struct quark_rule	*rule;
	size_t			 i;
	struct quark_process	*qp;

	qev->tags = 0;

	for (i = 0; i < ruleset->n_rules; i++) {
		rule = ruleset->rules + i;
		if ((rule->action == QUARK_RA_TAG ||
		    rule->action == QUARK_RA_EXCEPT) &&
		    (qev->tags & rule->tags) == rule->tags) {
			i = rule->skip_to - 1;
			continue;
		}
		rule->evals++;
		if (!rule_match(rule, qev))
			continue;
		rule->hits++;
		switch (rule->action) {
		case QUARK_RA_EXCEPT:
			i = rule->skip_to - 1;
			break;
		case QUARK_RA_TAG:
			/* The check above skips the rest of the block */
			qev->tags |= rule->tags;
			break;
		case QUARK_RA_POISON:
			/* Poison this process */
			qp = (struct quark_process *)qev->process;
			if (qp != NULL)
				qp->poison_tag = rule->poison_tag;
			break;
		default:
			/* Pass and drop are done */
			return (rule);
		}
	}

	return (NULL);
}

/*
 * Append a rule. QUARK_RA_TAG and QUARK_RA_EXCEPT are the "on" and
 * "except on" lines of the open tag block, see quark_ruleset_tag_begin(),
 * the except lines come first. The other actions are outside of a block.
 * Returns NULL with errno set.
 */
struct quark_rule *
quark_ruleset_append_rule(struct quark_ruleset *ruleset, int action, u64 poison_tag)
{
	struct quark_rule	*new_rules, *rule;
	size_t			 new_n_rules;

	switch (action) {
	case QUARK_RA_DROP:		/* FALLTHROUGH */
	case QUARK_RA_PASS:		/* FALLTHROUGH */
	case QUARK_RA_POISON:
		if (ruleset->block_open)
			return (errno = EINVAL, NULL);
		break;
	case QUARK_RA_EXCEPT:
		if (!ruleset->block_open || ruleset->block_has_on)
			return (errno = EINVAL, NULL);
		break;
	case QUARK_RA_TAG:
		if (!ruleset->block_open)
			return (errno = EINVAL, NULL);
		break;
	default:
		return (errno = EINVAL, NULL);
	}
	new_n_rules = ruleset->n_rules + 1;
	new_rules = reallocarray(ruleset->rules, new_n_rules,
	    sizeof(*ruleset->rules));
	if (new_rules == NULL)
		return (NULL);

	ruleset->rules = new_rules;
	ruleset->n_rules = new_n_rules;

	rule = &ruleset->rules[ruleset->n_rules - 1];
	rule->conds = NULL;
	rule->n_conds = 0;
	rule->action = action;
	rule->number = ruleset->n_rules - 1;
	rule->evals = 0;
	rule->hits = 0;
	rule->tags = 0;
	/*
	 * Past this rule until quark_ruleset_tag_end() sets the end of the
	 * block, so that a match on an open block can't loop.
	 */
	rule->skip_to = ruleset->n_rules;
	if (action == QUARK_RA_POISON)
		rule->poison_tag = poison_tag;
	else
		rule->poison_tag = 0;
	if (action == QUARK_RA_TAG || action == QUARK_RA_EXCEPT)
		rule->tags = ruleset->block_tag;
	if (action == QUARK_RA_TAG)
		ruleset->block_has_on = 1;

	return (rule);
}

/*
 * The tag names by QUARK_TAG_* bit. Adding a name is a compatible change,
 * removing one or moving its bit is not.
 */
static const struct {
	u64		 tag;
	const char	*name;
} tag_table[] = {
	{ QUARK_TAG_LOG,	"log" },
	{ QUARK_TAG_ALERT,	"alert" },
};

/*
 * The name of tag, one QUARK_TAG_* bit, or NULL if tag is not one.
 */
const char *
quark_tag_name(u64 tag)
{
	size_t	i;

	for (i = 0; i < nitems(tag_table); i++) {
		if (tag_table[i].tag == tag)
			return (tag_table[i].name);
	}

	return (NULL);
}

/*
 * Open a tag block, the rules appended until quark_ruleset_tag_end() are
 * its lines. The name is log or alert, the block sets QUARK_TAG_LOG or
 * QUARK_TAG_ALERT. Returns -1 with errno set to EINVAL for another name or
 * a block already open.
 */
int
quark_ruleset_tag_begin(struct quark_ruleset *ruleset, const char *name)
{
	size_t	i;

	if (ruleset->block_open || name == NULL)
		return (errno = EINVAL, -1);
	for (i = 0; i < nitems(tag_table); i++) {
		if (!strcmp(tag_table[i].name, name))
			break;
	}
	if (i == nitems(tag_table))
		return (errno = EINVAL, -1);
	ruleset->block_open = 1;
	ruleset->block_has_on = 0;
	ruleset->block_start = ruleset->n_rules;
	ruleset->block_tag = tag_table[i].tag;

	return (0);
}

/*
 * Close the open tag block. It needs an "on" line, and an "except on" line
 * needs a field, otherwise it matches every event and the block is dead.
 * Returns -1 with errno set to EINVAL.
 */
int
quark_ruleset_tag_end(struct quark_ruleset *ruleset)
{
	size_t	i;

	if (!ruleset->block_open || !ruleset->block_has_on)
		return (errno = EINVAL, -1);
	for (i = ruleset->block_start; i < ruleset->n_rules; i++) {
		if (ruleset->rules[i].action == QUARK_RA_EXCEPT &&
		    ruleset->rules[i].n_conds == 0)
			return (errno = EINVAL, -1);
	}
	for (i = ruleset->block_start; i < ruleset->n_rules; i++)
		ruleset->rules[i].skip_to = ruleset->n_rules;
	ruleset->block_open = 0;
	ruleset->block_has_on = 0;
	ruleset->block_tag = 0;

	return (0);
}

/*
 * Initialize a wildcard from the user string in w->pre, which is copied.
 * As in foo*bar: pre = foo, post = bar. Only one * is allowed. On error
 * w->pre is left untouched and nothing is allocated. Returns -1 with
 * errno set.
 */
static int
wild_init(struct quark_wild *w)
{
	char	*copy, *star;
	size_t	 len;

	w->post = NULL;
	w->pre_len = w->post_len = 0;

	if (w->pre == NULL || (len = strlen(w->pre)) == 0 || len >= PATH_MAX)
		return (errno = EINVAL, -1);
	star = strchr(w->pre, '*');
	if (star != NULL && strchr(star + 1, '*') != NULL)
		return (errno = EINVAL, -1);
	if ((copy = strdup(w->pre)) == NULL)
		return (-1);
	/* Rebase star into the copy */
	if (star != NULL)
		star = copy + (star - w->pre);
	w->pre = copy;
	w->post = w->pre + len;
	if (star != NULL) {
		*star = 0;
		w->post = star + 1;
	}
	/* Don't move this up, as the block above might shorten "pre" */
	w->pre_len = strlen(w->pre);
	w->post_len = strlen(w->post);
	if (star == NULL)
		w->pre_len++; /* Include NUL in the comparison */
	if (w->post_len > 0)
		w->post_len++; /* Include NUL in the comparison */

	return (0);
}

/*
 * Check one value and prepare it for matching. A wildcard is copied, see
 * wild_init(). On error nothing is allocated. Returns -1 with errno set.
 */
static int
rule_field_validate(struct quark_rule_field *rf)
{
	const struct rule_field_def	*def;

	if ((def = rule_field_def_by_code(rf->code)) == NULL)
		return (errno = EINVAL, -1);
	switch (def->kind) {
	case RFK_NONE:		/* FALLTHROUGH */
	case RFK_ID:
		break;
	case RFK_PID:
		if (rf->pid == 0)
			return (errno = EINVAL, -1);
		break;
	case RFK_WORD:
		if (rule_field_word_by_value(def, rf->id) == NULL)
			return (errno = EINVAL, -1);
		break;
	case RFK_WILD:
		if (!rule_field_text_fits(def, rf->wild.pre))
			return (errno = EINVAL, -1);
		if (wild_init(&rf->wild) == -1)
			return (-1);
		break;
	case RFK_POISON:
		if (rf->poison_tag == 0)
			return (errno = EINVAL, -1);
		break;
	case RFK_COMM:
		if (strlen(rf->comm) == 0)
			return (errno = EINVAL, -1);
		break;
	}

	return (0);
}

/*
 * Add one field with a list of values to the rule. The field matches when
 * one of the values matches. Every value must have the same code. The
 * values are copied, a wildcard string is copied too. On error the rule
 * is unchanged. Returns -1 with errno set.
 */
int
quark_rule_match_field_list(struct quark_rule *rule,
    const struct quark_rule_field *rfs, size_t n)
{
	struct quark_rule_cond	*new_conds;
	struct quark_rule_field	*values;
	size_t			 i, j;
	int			 saved_errno;

	if (rfs == NULL || n == 0)
		return (errno = EINVAL, -1);
	for (i = 1; i < n; i++) {
		if (rfs[i].code != rfs[0].code)
			return (errno = EINVAL, -1);
	}
	if ((values = calloc(n, sizeof(*values))) == NULL)
		return (-1);
	for (i = 0; i < n; i++) {
		values[i] = rfs[i];
		if (rule_field_validate(&values[i]) == -1)
			goto bad;
	}

	new_conds = reallocarray(rule->conds, rule->n_conds + 1,
	    sizeof(*rule->conds));
	if (new_conds == NULL)
		goto bad;
	rule->conds = new_conds;
	rule->conds[rule->n_conds].code = rfs[0].code;
	rule->conds[rule->n_conds].values = values;
	rule->conds[rule->n_conds].n_values = n;
	rule->n_conds++;

	return (0);

bad:
	/* The values before values[i] are prepared, free them */
	saved_errno = errno;
	for (j = 0; j < i; j++)
		rule_field_free(&values[j]);
	free(values);
	errno = saved_errno;

	return (-1);
}

int
quark_rule_match_field(struct quark_rule *rule, struct quark_rule_field rf)
{
	return (quark_rule_match_field_list(rule, &rf, 1));
}
