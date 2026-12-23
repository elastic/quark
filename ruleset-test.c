// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2025-2026 Elastic NV */

/* The tests of the rule engine, all_tests[] of quark-test.c runs them */
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <assert.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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
#include "rule_fields.h"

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

/*
 * The nova backend only evaluates pass and drop rules on some fields. Each
 * rejected field has a policy of its own, where it is alone in a drop rule
 * with a single value outside of a tag block, so that the rejection of tag
 * blocks, poison rules and value lists can't hide a field that is let
 * through.
 */
int
t_nova_ruleset_validation(const struct test *t, struct quark_queue_attr *unused)
{
	struct quark_queue	 qq;
	struct quark_queue_attr	 attr;
	struct quark_ruleset	 ruleset;
	struct quark_rule	*rule;
	struct quark_rule_field	 rf;
	size_t			 i;
	char			*policies[] = {
		"tag log {\n on any\n}\n",
		"drop on process.pid { 1 2 }\n",
		"drop on file.path /tmp/x\n",
		"drop on poison 1\n",
		"poison 1 on process.pid 1\n",
		"drop on file.exec_change\n",
		"drop on event.scope container\n",
		"drop on pod.name test\n",
		"drop on pod.namespace test\n",
		"drop on container.image test\n",
		"drop on process.operation exec\n",
		"drop on process.comm sh\n",
		"drop on process.name sh\n",
		"drop on process.interactive true\n",
		"drop on file.operation create\n",
		"drop on file.change content\n",
		"drop on file.executable true\n",
		"drop on file.type file\n",
		"drop on file.old_path /tmp/*\n",
		"drop on container.image.name nginx\n",
		"drop on container.image.full_name docker.io/library/nginx\n",
		"drop on container.image.tag 1.25\n",
		"drop on file.target /tmp/*\n",
		"drop on file.action create\n",
		/* After a supported field, and in a later rule */
		"drop on process.sid 1 file.path /tmp/x\n",
		"drop on process.exe /bin/sh\ndrop on file.path /tmp/x\n",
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

	/* QUARK_RF_COMM has no word in the rule language, only the API */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_COMM;
	strlcpy(rf.comm, "sh", sizeof(rf.comm));
	assert(quark_rule_match_field(rule, rf) == 0);
	errno = 0;
	assert(quark_queue_open(&qq, &attr) == -1);
	assert(errno == ENOTSUP);
	quark_ruleset_clear(&ruleset);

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

/*
 * Fork a child that starts a session with setsid(2) and waits until a byte
 * is written to *go, then runs n fork_exec_nop() and exits. Returns the pid
 * of the child, which is the sid of the session.
 */
static pid_t
sid_session_fork(int n, int *go)
{
	pid_t	child;
	int	fds[2];
	char	c;

	if (pipe(fds) == -1)
		err(1, "pipe");
	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		close(fds[1]);
		if (setsid() == -1 || read(fds[0], &c, 1) != 1)
			_exit(1);
		while (n-- > 0)
			fork_exec_nop();
		_exit(0);
	}
	close(fds[0]);
	*go = fds[1];

	return (child);
}

/*
 * A process.sid rule matches the events of its session only. A session
 * leader has its new sid on exit, and its children inherit the sid. In the
 * kernel, each child is one task_alloc, fork, exec and exit, and the leader
 * one exit.
 */
int
t_nova_rule_sid(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_queue_stats	 stats;
	struct quark_ruleset		 ruleset;
	char				*rules;
	pid_t				 sid[2];
	int				 go[2], n[2] = { 1, 2 }, i, status;

	for (i = 0; i < 2; i++)
		sid[i] = sid_session_fork(n[i], &go[i]);
	if (asprintf(&rules, "drop on process.sid %d\ndrop on process.sid %d\n",
	    sid[0], sid[1]) == -1)
		err(1, "asprintf");
	ruleset_from_string(&ruleset, rules);
	free(rules);
	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	for (i = 0; i < 2; i++) {
		if (write(go[i], "", 1) != 1)
			err(1, "write");
		close(go[i]);
		if (waitpid(sid[i], &status, 0) == -1)
			err(1, "waitpid");
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			errx(1, "session %d failed", sid[i]);
	}

	quark_queue_get_stats(&qq, &stats);
	for (i = 0; i < 2; i++)
		if (ruleset.rules[i].hits != (u64)(4 * n[i] + 1))
			errx(1, "sid %d: %llu hits, want %d", sid[i],
			    ruleset.rules[i].hits, 4 * n[i] + 1);

	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * The field table: each code is a bit of its own, the codes and the names
 * are unique, and the words of a field are distinct. These checks follow
 * the entries, so a wrong entry passes them; the facts an entry holds are
 * written out where the language is tested: the kinds and the names in
 * t_rule_parser(), the nova verdicts in t_nova_ruleset_validation(), the
 * kprobe verdicts in t_rule_container_kprobe(), and the kind of the comm of
 * the C API at the end here.
 */
int
t_rule_fields(const struct test *t, struct quark_queue_attr *unused)
{
	/* Values of a task name, good if 15 bytes or less besides a * */
	const struct {
		const char	*value;
		int		 good;
	} comm_cases[] = {
		{ "123456789012345",	1 },
		{ "123456789012345*",	1 },
		{ "*123456789012345",	1 },
		{ "1234567*89012345",	1 },
		{ "1234567890123456",	0 },
		{ "1234567890123456*",	0 },
		{ "12345678*90123456",	0 },
	};
	const struct rule_field_def	*def, *def2;
	const struct rule_field_word	*w, *w2;
	struct quark_ruleset		 ruleset;
	struct quark_rule		*rule;
	struct quark_rule_field		 rf;
	size_t				 i, n;
	int				 good, r;

	for (def = rule_field_defs; def->code != 0; def++) {
		/* nova keeps the fields of a rule in a mask */
		if (def->code & (def->code - 1))
			errx(1, "code 0x%llx is not one bit", def->code);
		if (def->name == NULL)
			errx(1, "code 0x%llx has no name", def->code);
		for (def2 = def + 1; def2->code != 0; def2++) {
			if (def->code == def2->code)
				errx(1, "%s and %s have code 0x%llx", def->name,
				    def2->name, def->code);
			if (!strcmp(def->name, def2->name))
				errx(1, "two fields are %s", def->name);
		}
		/* A field of the C API only is no word of the rule language */
		if (def->flags & RFF_API)
			assert(rule_field_def_by_name(def->name) == NULL);
		else
			assert(rule_field_def_by_name(def->name) == def);
		/* A task name is text with a wildcard */
		if ((def->flags & RFF_COMM) && def->kind != RFK_WILD)
			errx(1, "%s: RFF_COMM only with RFK_WILD", def->name);
		/* The words of a field are distinct, and their values too */
		if ((def->kind == RFK_WORD) != (def->words != NULL))
			errx(1, "%s: words only with RFK_WORD", def->name);
		if (def->words != NULL && def->words[0].word == NULL)
			errx(1, "%s: no words", def->name);
		for (w = def->words; w != NULL && w->word != NULL; w++) {
			for (w2 = w + 1; w2->word != NULL; w2++) {
				if (!strcmp(w->word, w2->word) ||
				    w->value == w2->value)
					errx(1, "%s: %s and %s", def->name,
					    w->word, w2->word);
			}
		}
	}
	assert(rule_field_def_by_code(QUARK_RF_PID | QUARK_RF_PPID) == NULL);
	/* The parser reads poison from the table by its code */
	assert(rule_field_def_by_code(QUARK_RF_POISON) != NULL);

	/*
	 * A task name has at most 15 bytes: a field of one rejects a value
	 * with more besides a *, which would never match, and the other
	 * wildcard fields take it
	 */
	assert(RULE_COMM_MAX == 15);
	n = 0;
	for (def = rule_field_defs; def->code != 0; def++) {
		if (def->kind != RFK_WILD)
			continue;
		if (def->flags & RFF_COMM)
			n++;
		quark_ruleset_init(&ruleset);
		rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
		assert(rule != NULL);
		for (i = 0; i < nitems(comm_cases); i++) {
			good = comm_cases[i].good || !(def->flags & RFF_COMM);
			bzero(&rf, sizeof(rf));
			rf.code = def->code;
			rf.wild.pre = (char *)comm_cases[i].value;
			errno = 0;
			r = quark_rule_match_field(rule, rf);
			if ((r == 0) != good || (r == -1 && errno != EINVAL))
				errx(1, "%s: %s %s", def->name,
				    comm_cases[i].value,
				    good ? "rejected" : "taken");
		}
		quark_ruleset_clear(&ruleset);
	}
	assert(n > 0);

	/*
	 * The comm of the C API is text: one that starts with a NUL is empty,
	 * though the bytes after it make a number of any other kind
	 */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_COMM;
	rf.comm[1] = 'x';
	errno = 0;
	if (quark_rule_match_field(rule, rf) != -1 || errno != EINVAL)
		errx(1, "QUARK_RF_COMM: a comm of \"\\0x\" taken");
	quark_ruleset_clear(&ruleset);

	return (0);
}

int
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

int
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

int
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
int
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
int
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

int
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

int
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

int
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

int
t_rule_parser(const struct test *t, struct quark_queue_attr *qa)
{
	const struct rule_field_def	 *def;
	struct quark_ruleset		  ruleset;
	int				  i;
	size_t				  j;
	char				**s;
	char				  parser_error[1024];
	char *good_cases[] = {
		"drop on any",
		"pass on any\n",
		"drop on process.pid 77\n",
		"pass on process.ppid 84\n",
		"drop on process.uid 230000\n",
		"drop on process.gid 1313\n",
		"pass on process.sid 11\n",
		"pass on process.sid 0\n",	/* only a pid rejects 0 */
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
		/* process.operation takes words, one or a list */
		"drop on process.operation fork\n",
		"pass on process.operation { fork exec exit }\n",
		"drop on process.operation exec process.exe /usr/bin/*\n",
		"tag log {\n\texcept on process.operation exit\n"
		    "\ton process.operation { fork exec }\n}\n",
		/* process.comm takes a wildcard, up to 15 bytes besides it */
		"drop on process.comm sh\n",
		"pass on process.comm { sh *sh kworker/* }\n",
		"drop on process.comm 123456789012345\n",
		"drop on process.comm 123456789012345*\n",
		"drop on process.comm \"my app\"\n",
		"tag log {\n\texcept on process.comm sshd\n"
		    "\ton process.comm { sh bash }\n}\n",
		/* process.name takes a wildcard, of any length */
		"drop on process.name busybox\n",
		"pass on process.name { sh python3* *d }\n",
		"drop on process.name systemd-journald\n",
		"drop on process.name /bin/busybox\n",
		"tag log {\n\texcept on process.name sshd\n"
		    "\ton process.name { sh bash } process.comm sh\n}\n",
		/* process.interactive takes true or false */
		"drop on process.interactive false\n",
		"pass on process.interactive { true false }\n",
		"tag alert {\n\texcept on process.interactive false\n"
		    "\ton process.uid 0 process.interactive true\n}\n",
		/* the file fields take words, one or a list */
		"drop on file.operation { create link }\n",
		"pass on file.change open_write file.operation modify\n",
		"drop on file.executable { true false }\n",
		"drop on file.type { file dir symlink } file.executable true\n",
		"drop on file.old_path { /tmp/* */.bashrc } file.path /x\n",
		/* the parts of an image take text and a wildcard */
		"drop on container.image.name { nginx ngin* }\n",
		"drop on container.image a:1 container.image.name a\n",
		"pass on container.image.full_name docker.io/library/*\n",
		"drop on container.image.tag { 1.* latest }\n",
		"drop on file.target { /etc/* *.conf } file.path /x\n",
		"drop on file.action { create exec_modify } file.target /x\n",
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
		"pass on process.ppid 0\n",	/* 0 is no process */
		"drop on poison 0\n",		/* 0 is no tag */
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
		"drop on pod.namespace a*b*\n",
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
		"drop on process.operation\n",
		"drop on process.operation Fork\n",
		"drop on process.operation { fork clone }\n",
		"drop on process.operation 1\n",
		"drop on process.comm 1234567890123456\n",
		"drop on process.comm { sh 1234567890123456* }\n",
		"drop on process.comm a**\n",
		"drop on process.name\n",
		"drop on process.name a*b*\n",
		"drop on process.interactive\n",
		"drop on process.interactive yes\n",
		"drop on process.interactive 1\n",
		"drop on process.interactive TRUE\n",
		"drop on file.operation move\n",
		"drop on file.change xattrs\n",
		"drop on file.executable yes\n",
		"drop on file.type regular\n",
		"drop on file.old_path a**\n",
		"drop on container.image.name a*b*\n",
		"drop on container.image.full_name\n",
		"drop on container.image.tag { 1 a** }\n",
		"drop on file.target a**\n",
		"drop on file.action rename\n",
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
		/* the hint in a list follows the field of the list */
		{ "drop on pod.name a process.pid { 1 any }\n",
		    "any is not a value in a list, if the list lacks its }, "
		    "end it before the next rule at" },
		{ "drop on process.pid 1 pod.name { a any }\n",
		    "any is not a value in a list, quote it to match the word "
		    "any" },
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
		/* the ids take numbers only, and a pid takes 32 bits */
		{ "drop on process.gid abc\n",
		    "bad number: abc: invalid at line 1 column 24" },
		{ "drop on process.sid abc\n",
		    "bad number: abc: invalid at line 1 column 24" },
		{ "drop on process.ppid 4294967296\n",
		    "bad number: 4294967296: too large at line 1 column 32" },
		/* a bad word names the field as written in a rule */
		{ "drop on event.scope guest\n",
		    "bad event.scope: guest at line 1 column 26" },
		/* a missing value after except on */
		{ "tag log {\n\texcept on pod.name event.scope host\n"
		    "\ton any\n}\n", "missing value before event.scope" },
		{ "drop on pod.name {\n\tfile.path\n}\n",
		    "file.path is a field name" },
		/* pod.namespace takes text and a wildcard, like pod.name */
		{ "pass on pod.namespace any\ndrop on any\n",
		    "use * to match every value" },
		/* bison names a field by its token: FIELD, FLAG or POISON */
		{ "drop process.pid\n", "syntax error, unexpected FIELD, "
		    "expecting ON at line 1 column 17" },
		{ "drop file.exec_change\n",
		    "syntax error, unexpected FLAG, expecting ON" },
		{ "drop poison\n",
		    "syntax error, unexpected POISON, expecting ON" },
		{ "drop on\n", "syntax error, unexpected '\\n', expecting "
		    "POISON or ANY or FIELD or FLAG at line 1 column 8" },
		{ "tag log {\n\texcept on\n}\n", "syntax error, unexpected "
		    "'\\n', expecting POISON or FIELD or FLAG at line 2 "
		    "column 11" },
		/* process.operation takes fork, exec or exit */
		{ "drop on process.operation\n",
		    "missing value at line 1 column 26" },
		{ "drop on process.operation clone\n",
		    "bad process.operation: clone at line 1 column 32" },
		{ "drop on process.operation { fork exit execve }\n",
		    "bad process.operation: execve at line 1 column" },
		{ "drop on process.operation any\n",
		    "any matches every event only after on, leave the field "
		    "out to match every value, or write on any if it is the "
		    "only field at line 1" },
		/* process.comm is a task name, 15 bytes besides a * */
		{ "drop on process.comm 1234567890123456\n",
		    "bad process.comm: 1234567890123456: a task name has at "
		    "most 15 bytes at line 1 column 38" },
		{ "drop on process.comm { sh 123456789012345*6 }\n",
		    "bad process.comm: 123456789012345*6: a task name has at "
		    "most 15 bytes at line 1 column" },
		{ "drop on process.comm a**\n", "can't add match field" },
		{ "drop on process.comm any\n",
		    "any matches every event only after on, use * to match "
		    "every value, or quote it at line 1" },
		{ "drop on process.name\n",
		    "missing value at line 1 column 21" },
		{ "drop on process.name { sh a*b* }\n",
		    "can't add match field" },
		{ "drop on process.name any\n",
		    "any matches every event only after on, use * to match "
		    "every value, or quote it at line 1" },
		{ "drop on process.interactive\n",
		    "missing value at line 1 column 28" },
		{ "drop on process.interactive 1\n",
		    "bad process.interactive: 1 at line 1 column 30" },
		{ "drop on process.interactive { true yes }\n",
		    "bad process.interactive: yes at line 1 column" },
		{ "drop on file.executable\n",
		    "missing value at line 1 column 24" },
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
		{ "pod.namespace", 'f' },
		{ "container.image", 'f' },
		{ "process.operation", 'f' },
		{ "process.comm", 'f' },
		{ "process.name", 'f' },
		{ "process.interactive", 'f' },
		{ "file.operation", 'f' },
		{ "file.change", 'f' },
		{ "file.executable", 'f' },
		{ "file.type", 'f' },
		{ "file.old_path", 'f' },
		{ "container.image.name", 'f' },
		{ "container.image.full_name", 'f' },
		{ "container.image.tag", 'f' },
		{ "file.target", 'f' },
		{ "file.action", 'f' },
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
	 * keywords[] and the names of rule_field_defs[]: the loop below
	 * fails on a field name without its case.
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

	/*
	 * Each field name of rule_field_defs[] has its case here: a new
	 * field is tested as a keyword, and an extra or misspelt entry
	 * fails.
	 */
	for (def = rule_field_defs; def->code != 0; def++) {
		if (def->flags & RFF_API)
			continue;
		for (j = 0; keyword_cases[j].word != NULL; j++) {
			if (keyword_cases[j].kind == 'f' &&
			    !strcmp(keyword_cases[j].word, def->name))
				break;
		}
		if (keyword_cases[j].word == NULL)
			errx(1, "%s: no keyword case", def->name);
	}

	return (0);
}

/*
 * The values of a field are ORed, the fields of a rule are ANDed.
 */
int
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

/*
 * An event of a process with pid, its file is NULL unless path is set, and
 * then a regular file with mode
 */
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
		file->mode = S_IFREG | mode;
		file->op_mask = op;
		qev->file = file;
	}
}

/*
 * Tag blocks: an except line applies to its own block only, so an event
 * excluded from one tag can still get another.
 */
int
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
int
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
int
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

int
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
	assert(!strcmp(qp.container_id, "abc123"));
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
	assert(!strcmp(qp.container_id, "abc123"));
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
 * every container field, the parts of an image too. kprobe has no file
 * events: it rejects file.operation, file.change, file.executable, file.type,
 * file.old_path, file.target and file.action, and takes file.path and
 * file.exec_change, which never match there. It takes every other field,
 * QUARK_RF_COMM of the C API too.
 */
int
t_rule_container_kprobe(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	  qq;
	struct quark_ruleset	  ruleset;
	struct quark_rule_field	  rf;
	char			**r, *rules[] = {
		"pass on event.scope container\ndrop on any\n",
		"drop on pod.name nginx-*\n",
		"drop on pod.namespace kube-system\n",
		"drop on container.image docker.io/library/nginx:1.25\n",
		"drop on file.operation create\n",
		"drop on file.change content\n",
		"drop on file.executable true\n",
		"drop on file.type file\n",
		"drop on file.old_path /tmp/*\n",
		"drop on container.image.name nginx\n",
		"drop on container.image.full_name docker.io/library/nginx\n",
		"drop on container.image.tag 1.25\n",
		"drop on file.target /tmp/*\n",
		"drop on file.action create\n",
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

	ruleset_from_string(&ruleset, "drop on process.pid 1 process.ppid 1 "
	    "process.uid 0 process.gid 0 process.sid 1 process.exe /bin/sh "
	    "file.path /tmp/x poison 1 file.exec_change process.operation exec "
	    "process.comm sh process.name sh process.interactive true\n");
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_COMM;
	strlcpy(rf.comm, "sh", sizeof(rf.comm));
	assert(quark_rule_match_field(&ruleset.rules[0], rf) == 0);
	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);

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

/*
 * Created as kubelet reports it, docker://<cid>. It is stored as the
 * bare <cid> that the cgroup docker-<cid>.scope parses into.
 */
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

int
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

/*
 * As rule_kube_process(), the pod is created first through the public API
 * with the namespace ns, which may be NULL. The container and pod ids come
 * from pid, which must be unique within a test.
 */
static struct quark_process *
rule_kube_ns_process(struct quark_queue *qq, u32 pid, const char *pod_name,
    const char *ns)
{
	char	cid[16], pod_uid[32];

	snprintf(cid, sizeof(cid), "%06x", pid);
	snprintf(pod_uid, sizeof(pod_uid), "pod-%u", pid);
	assert(quark_pod_create(qq, pod_uid, NULL, ns, NULL) != NULL);

	return (rule_kube_process(qq, pid, cid, pod_uid, pod_name, NULL));
}

/* pod.namespace matches like pod.name, one * is a wildcard. */
int
t_rule_pod_namespace(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue	 qq;
	struct quark_event	 qev;
	struct quark_process	 bare;
	struct quark_process	*qp;
	struct quark_rule	*rule;
	struct quark_ruleset	 ruleset;
	size_t			 i;
	int			 got;
	struct {
		const char	*name;
		const char	*ns;
		int		 rule;	/* -1 for no match */
		u64		 poison_tag;
	} cases[] = {
		/* No namespace, the name doesn't help */
		{ "kube-proxy", NULL, -1, 0 },
		/* Prefix wildcard, a pod without a name still matches */
		{ NULL, "kube-system", 0, 0 },
		{ NULL, "kube", -1, 0 },
		/* A list, its exact value and its suffix wildcard */
		{ "web-1", "default", 1, 0 },
		{ NULL, "team-staging", 1, 0 },
		{ NULL, "defaults", -1, 0 },
		/* With pod.name, both must match */
		{ "web-1", "prod", -1, 7 },
		{ "api-1", "prod", -1, 0 },
		{ "web-1", "production", -1, 0 },
	};

	quark_queue_init_bare(&qq);
	bzero(&qev, sizeof(qev));
	bzero(&bare, sizeof(bare));

	ruleset_from_string(&ruleset,
	    "pass on pod.namespace kube-*\n"
	    "drop on pod.namespace { default *-staging }\n"
	    "poison 7 on pod.namespace prod pod.name web-*\n");

	/* No process, no match. */
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Process without a container, no match. */
	qev.process = &bare;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	/* Container without a pod, no match. */
	qp = rule_kube_process(&qq, 100, "aaa", NULL, NULL, NULL);
	qev.process = qp;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);

	for (i = 0; i < nitems(cases); i++) {
		qp = rule_kube_ns_process(&qq, 101 + i, cases[i].name,
		    cases[i].ns);
		qev.process = qp;
		rule = quark_ruleset_match(&ruleset, &qev);
		got = rule == NULL ? -1 : (int)rule->number;
		if (got != cases[i].rule ||
		    qp->poison_tag != cases[i].poison_tag)
			errx(1, "pod %s in namespace %s: rule %d, poison %llu, "
			    "want rule %d, poison %llu",
			    cases[i].name ? cases[i].name : "without a name",
			    cases[i].ns ? cases[i].ns : "none", got,
			    qp->poison_tag, cases[i].rule, cases[i].poison_tag);
	}

	quark_ruleset_clear(&ruleset);
	quark_queue_close(&qq);

	return (0);
}

int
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

/*
 * container.image.name, container.image.full_name and container.image.tag
 * match the parts of the image that the caller gives. A container with the
 * image alone has no parts and matches container.image only.
 */
int
t_rule_container_image_parts(const struct test *t, struct quark_queue_attr *qa)
{
	const struct quark_container_image nginx = {
		"nginx:1.25", "nginx", "docker.io/library/nginx", "1.25"
	};
	const struct {
		const char	*cond;
		int		 parts;	/* matches with the parts */
		int		 raw;	/* matches with the image alone */
	} cases[] = {
		{ "container.image.name nginx",				1, 0 },
		{ "container.image.full_name docker.io/library/nginx",	1, 0 },
		{ "container.image.tag 1.25",				1, 0 },
		/* The short name and the full name are distinct */
		{ "container.image.name docker.io/library/nginx",	0, 0 },
		{ "container.image.full_name nginx",			0, 0 },
		{ "container.image.name ngin*",				1, 0 },
		{ "container.image.full_name */nginx",			1, 0 },
		{ "container.image.tag 1.*",				1, 0 },
		{ "container.image nginx:*",				1, 1 },
		{ "container.image.tag { latest 1.25 }",		1, 0 },
		{ "container.image.name { busybox alpine }",		0, 0 },
		{ "container.image.tag 1.2",				0, 0 },
		/* * matches every value, and no value is no match */
		{ "container.image.name *",				1, 0 },
		{ "container.image.full_name *",			1, 0 },
		{ "container.image.tag *",				1, 0 },
	};
	const char		*what[] = {
		"parts", "the image alone", "no container", "no process"
	};
	struct quark_queue	 qq;
	struct quark_event	 qev;
	struct quark_process	 bare;
	struct quark_process	*procs[4];
	struct quark_ruleset	 ruleset;
	char			 rule[128];
	size_t			 i, j;
	int			 got, want;

	quark_queue_init_bare(&qq);
	bzero(&qev, sizeof(qev));
	bzero(&bare, sizeof(bare));
	procs[0] = rule_kube_process(&qq, 100, "aaa", NULL, NULL, NULL);
	assert(quark_container_set_image(&qq, "aaa", &nginx) == 0);
	procs[1] = rule_kube_process(&qq, 101, "bbb", NULL, NULL, nginx.raw);
	procs[2] = &bare;
	procs[3] = NULL;

	for (i = 0; i < nitems(cases); i++) {
		snprintf(rule, sizeof(rule), "pass on %s\n", cases[i].cond);
		ruleset_from_string(&ruleset, rule);
		for (j = 0; j < nitems(procs); j++) {
			qev.process = procs[j];
			got = quark_ruleset_match(&ruleset, &qev) != NULL;
			want = j == 0 ? cases[i].parts :
			    j == 1 ? cases[i].raw : 0;
			if (got != want)
				errx(1, "%s with %s: %s", cases[i].cond,
				    what[j], got ? "match" : "no match");
		}
		quark_ruleset_clear(&ruleset);
	}

	quark_queue_close(&qq);

	return (0);
}

/*
 * process.operation matches the fork, exec and exit bits of the event, each
 * bit of an aggregated event, and no event without one of them, as the one
 * that the queue makes at start-up for each process read from /proc.
 */
int
t_rule_process_operation(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_rule	*rule;
	struct quark_rule_field	 rf, rfs[2];
	struct quark_ruleset	 ruleset;
	char			 exe[] = "/usr/bin/curl";
	size_t			 i;
	int			 number;
	const struct {
		u64	events;
		int	number;		/* of the rule that ends, -1 if none */
		u64	poison;
	} cases[] = {
		{ QUARK_EV_FORK,				1, 0 },
		{ QUARK_EV_EXEC,				2, 0 },
		{ QUARK_EV_EXIT,				2, 9 },
		{ QUARK_EV_FORK | QUARK_EV_EXEC,		1, 0 },
		{ QUARK_EV_FORK | QUARK_EV_EXEC | QUARK_EV_EXIT, 1, 9 },
		{ QUARK_EV_EXEC | QUARK_EV_EXIT,		2, 9 },
		{ QUARK_EV_FORK | QUARK_EV_ID_CHANGE,		1, 0 },
		{ QUARK_EV_EXEC | QUARK_EV_SETPROCTITLE,	2, 0 },
		{ QUARK_EV_SETPROCTITLE,			-1, 0 },
		{ QUARK_EV_ID_CHANGE,				-1, 0 },
		{ QUARK_EV_FILE,				-1, 0 },
		{ 0,						-1, 0 },
	};
	const struct {
		u64		 events;
		const char	*exe;
		u64		 tags;
	} tag_cases[] = {
		{ QUARK_EV_FORK, "/bin/sh", QUARK_TAG_LOG },
		{ QUARK_EV_FORK | QUARK_EV_EXEC, "/bin/sh", QUARK_TAG_LOG },
		{ QUARK_EV_EXEC | QUARK_EV_SETPROCTITLE, "/bin/sh",
		    QUARK_TAG_LOG },
		{ QUARK_EV_FORK | QUARK_EV_EXIT, "/usr/bin/x",
		    QUARK_TAG_ALERT },
		{ QUARK_EV_EXIT, "/bin/sh", 0 },
		{ QUARK_EV_SETPROCTITLE, "/usr/bin/x", 0 },
		{ 0, "/usr/bin/x", 0 },
	};

	bzero(&qev, sizeof(qev));
	bzero(&qp, sizeof(qp));
	qp.pid = 1;
	qp.flags = QUARK_F_PROC;
	qev.process = &qp;

	ruleset_from_string(&ruleset,
	    "poison 9 on process.operation exit\n"
	    "pass on process.operation fork\n"
	    "drop on process.operation { exec exit }\n");
	assert(ruleset.rules[2].conds[0].n_values == 2);
	for (i = 0; i < nitems(cases); i++) {
		qev.events = cases[i].events;
		qp.poison_tag = 0;
		rule = quark_ruleset_match(&ruleset, &qev);
		number = rule == NULL ? -1 : (int)rule->number;
		if (number != cases[i].number ||
		    qp.poison_tag != cases[i].poison)
			errx(1, "case %zu: events 0x%llx: rule %d poison %llu",
			    i, cases[i].events, number, qp.poison_tag);
	}
	quark_ruleset_clear(&ruleset);

	/* An except line, and with process.exe both must match */
	ruleset_from_string(&ruleset,
	    "tag log {\n"
	    "\texcept on process.operation exit\n"
	    "\ton process.operation { fork exec }\n"
	    "}\n"
	    "tag alert {\n"
	    "\ton process.operation exit process.exe /usr/bin/*\n"
	    "}\n");
	for (i = 0; i < nitems(tag_cases); i++) {
		qev.events = tag_cases[i].events;
		strlcpy(exe, tag_cases[i].exe, sizeof(exe));
		qp.exe = exe;
		assert(quark_ruleset_match(&ruleset, &qev) == NULL);
		if (qev.tags != tag_cases[i].tags)
			errx(1, "tag case %zu: tags 0x%llx", i, qev.tags);
	}
	quark_ruleset_clear(&ruleset);

	/*
	 * A fork and the exec after it are one event with the default
	 * aggregation, which has the executable after the exec
	 */
	ruleset_from_string(&ruleset,
	    "pass on process.operation fork process.exe /usr/bin/curl\n");
	strlcpy(exe, "/usr/bin/curl", sizeof(exe));
	qev.events = QUARK_EV_FORK | QUARK_EV_EXEC;
	assert(quark_ruleset_match(&ruleset, &qev) == &ruleset.rules[0]);
	qev.events = QUARK_EV_EXEC;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	strlcpy(exe, "/bin/sh", sizeof(exe));
	qev.events = QUARK_EV_FORK;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	qp.exe = NULL;
	quark_ruleset_clear(&ruleset);

	/* The field API takes one event bit of a word in id */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_PROCESS_OPERATION;
	rf.id = 0;
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1 && errno == EINVAL);
	rf.id = QUARK_EV_FORK | QUARK_EV_EXEC;
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1 && errno == EINVAL);
	rf.id = QUARK_EV_SETPROCTITLE;
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1 && errno == EINVAL);
	assert(rule->n_conds == 0);
	rfs[0] = rfs[1] = rf;
	rfs[0].id = QUARK_EV_FORK;
	rfs[1].id = QUARK_EV_EXIT;
	assert(quark_rule_match_field_list(rule, rfs, 2) == 0);
	qev.events = QUARK_EV_EXIT;
	assert(quark_ruleset_match(&ruleset, &qev) == rule);
	qev.events = QUARK_EV_EXEC;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * Fail unless the rule "pass on" fmt matches a copy of qev if want is set,
 * or misses it if not. what names the event in the error.
 */
static void
expect_rule(const char *what, const struct quark_event *qev, int want,
    const char *fmt, ...)
{
	struct quark_ruleset	 ruleset;
	struct quark_event	 copy;
	va_list			 ap;
	char			 rules[PATH_MAX + 256], fields[PATH_MAX + 128];
	int			 got;

	va_start(ap, fmt);
	vsnprintf(fields, sizeof(fields), fmt, ap);
	va_end(ap);
	snprintf(rules, sizeof(rules), "pass on %s\n", fields);
	ruleset_from_string(&ruleset, rules);
	copy = *qev;
	got = quark_ruleset_match(&ruleset, &copy) != NULL;
	quark_ruleset_clear(&ruleset);
	if (got != want)
		errx(1, "%s, events 0x%llx: %s%s", what, qev->events,
		    want ? "no match for " : "unexpected match for ", rules);
}

/*
 * The process fields on the events of a child that forks and execs true:
 * with the default aggregation its fork, exec and exit are one event, with
 * QQ_MIN_AGG each is an event of its own. The processes that the queue
 * reads at start-up have a name and a task name, but no operation.
 */
int
t_rule_process_events(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_ruleset		 ruleset;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	char				 self_exe[PATH_MAX], rules[PATH_MAX];
	char				 self_comm[16];
	const char			*self_name;
	pid_t				 child;

	/* The task name of the child before its exec */
	bzero(self_comm, sizeof(self_comm));
	if (prctl(PR_GET_NAME, self_comm) == -1)
		err(1, "prctl");

	/* One event matches each operation, and the exe after the exec */
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	/* Our exe as quark sees it, valgrind's under valgrind */
	qp = quark_process_lookup(&qq, getpid());
	assert(qp != NULL && qp->exe != NULL);
	strlcpy(self_exe, qp->exe, sizeof(self_exe));
	self_name = strrchr(self_exe, '/');
	assert(self_name != NULL && strcmp(self_name, "/true"));
	self_name++;
	child = fork_exec_nop();
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_FORK);
	assert(qev->events & QUARK_EV_EXEC);
	assert(qev->events & QUARK_EV_EXIT);
	expect_rule("aggregated", qev, 1, "process.operation fork");
	expect_rule("aggregated", qev, 1, "process.operation exec");
	expect_rule("aggregated", qev, 1, "process.operation exit");
	expect_rule("aggregated", qev, 1,
	    "process.operation fork process.exe */true");
	expect_rule("aggregated", qev, 0,
	    "process.operation fork process.exe \"%s\"", self_exe);
	expect_rule("aggregated", qev, 1, "process.comm true");
	expect_rule("aggregated", qev, 0, "process.comm \"%s\"", self_comm);
	expect_rule("aggregated", qev, 1, "process.name true");
	expect_rule("aggregated", qev, 0, "process.name \"%s\"", self_name);
	quark_queue_close(&qq);

	/* One event per operation, the fork has the exe of the parent */
	qa->flags |= QQ_MIN_AGG;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	child = fork_exec_nop();
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_FORK);
	expect_rule("fork", qev, 1, "process.operation fork");
	expect_rule("fork", qev, 0, "process.operation { exec exit }");
	expect_rule("fork", qev, 0,
	    "process.operation fork process.exe */true");
	expect_rule("fork", qev, 1,
	    "process.operation fork process.exe \"%s\"", self_exe);
	expect_rule("fork", qev, 1, "process.comm \"%s\"", self_comm);
	expect_rule("fork", qev, 0, "process.comm true");
	expect_rule("fork", qev, 1, "process.name \"%s\"", self_name);
	expect_rule("fork", qev, 0, "process.name true");
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_EXEC);
	expect_rule("exec", qev, 1, "process.operation exec");
	expect_rule("exec", qev, 0, "process.operation { fork exit }");
	expect_rule("exec", qev, 1,
	    "process.operation exec process.exe */true");
	expect_rule("exec", qev, 1, "process.name true");
	expect_rule("exec", qev, 0, "process.name \"%s\"", self_name);
	expect_rule("exec", qev, 1, "process.comm true");
	qev = drain_for_pid(&qq, child);
	assert(qev->events & QUARK_EV_EXIT);
	expect_rule("exit", qev, 1, "process.operation exit");
	expect_rule("exit", qev, 0, "process.operation { fork exec }");
	expect_rule("exit", qev, 1,
	    "process.operation exit process.exe */true");
	expect_rule("exit", qev, 1, "process.comm true");
	expect_rule("exit", qev, 0, "process.comm \"%s\"", self_comm);
	expect_rule("exit", qev, 1, "process.name true");
	quark_queue_close(&qq);

	/*
	 * At start-up our process matches by its names, not by operation,
	 * each poison rule overrides the tag of the one before
	 */
	snprintf(rules, sizeof(rules),
	    "poison 6 on process.pid %d\n"
	    "poison 5 on process.pid %d process.operation { fork exec exit }\n"
	    "poison 4 on process.pid %d process.comm \"%s\"\n"
	    "poison 3 on process.pid %d process.name \"%s\"\n",
	    getpid(), getpid(), getpid(), self_comm, getpid(), self_name);
	ruleset_from_string(&ruleset, rules);
	qa->ruleset = &ruleset;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	qp = quark_process_lookup(&qq, getpid());
	assert(qp != NULL && qp->poison_tag == 3);
	assert(ruleset.rules[0].hits == 1 && ruleset.rules[1].hits == 0 &&
	    ruleset.rules[2].hits == 1 && ruleset.rules[3].hits == 1);
	quark_queue_close(&qq);
	quark_ruleset_clear(&ruleset);
	qa->ruleset = NULL;

	return (0);
}

/*
 * process.comm matches the task name with one * as a wildcard. busybox run
 * as /bin/sh has the task name sh. QUARK_RF_COMM of the C API, set as
 * before, still matches the whole task name.
 */
int
t_rule_process_comm(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_ruleset	 ruleset;
	struct quark_rule	*rule;
	struct quark_rule_field	 rf;
	char			 exe[] = "/bin/busybox";
	size_t			 i;
	const struct {
		const char	*comm;
		const char	*fields;
		int		 match;
	} cases[] = {
		{ "sh",		"process.comm sh",			1 },
		{ "sh",		"process.comm busybox",			0 },
		{ "sh",		"process.exe /bin/busybox process.comm sh", 1 },
		{ "sh",		"process.comm s",			0 },
		{ "sh",		"process.comm sh2",			0 },
		{ "sh",		"process.comm Sh",			0 },
		{ "bash",	"process.comm *sh",			1 },
		{ "bash",	"process.comm ba*",			1 },
		{ "bash",	"process.comm b*h",			1 },
		{ "bash",	"process.comm bash*",			1 },
		{ "bash",	"process.comm *",			1 },
		{ "bash",	"process.comm z*",			0 },
		{ "bash",	"process.comm { sh dash }",		0 },
		{ "dash",	"process.comm { sh dash }",		1 },
		{ "kworker/0:1",	"process.comm kworker/*",	1 },
		/* 15 bytes, the longest task name */
		{ "123456789012345", "process.comm 123456789012345",	1 },
		{ "123456789012345", "process.comm 12345678901234",	0 },
		{ "123456789012345", "process.comm 123456789012345*",	1 },
		{ "123456789012345", "process.comm *123456789012345",	1 },
		{ "12345678901234", "process.comm 123456789012345*",	0 },
		/* No task name, not even * matches */
		{ "",		"process.comm *",			0 },
	};
	struct quark_rule_field	 old = { .code = QUARK_RF_COMM, .comm = "s*" };

	bzero(&qev, sizeof(qev));
	bzero(&qp, sizeof(qp));
	qp.pid = 1;
	qp.flags = QUARK_F_PROC;
	qp.exe = exe;
	qev.process = &qp;
	qev.events = QUARK_EV_EXEC;

	for (i = 0; i < nitems(cases); i++) {
		strlcpy(qp.comm, cases[i].comm, sizeof(qp.comm));
		expect_rule(cases[i].comm, &qev, cases[i].match, "%s",
		    cases[i].fields);
	}

	/* An except line, and no process */
	ruleset_from_string(&ruleset,
	    "tag log {\n"
	    "\texcept on process.comm sshd\n"
	    "\ton process.comm { *sh sshd }\n"
	    "}\n");
	strlcpy(qp.comm, "bash", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == QUARK_TAG_LOG);
	strlcpy(qp.comm, "sshd", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 0);
	qev.process = NULL;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 0);
	qev.process = &qp;
	quark_ruleset_clear(&ruleset);

	/*
	 * QUARK_RF_COMM in comm, copied as before and with an initializer,
	 * matches whole: its * is no wildcard
	 */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_COMM;
	strlcpy(rf.comm, "sh", sizeof(rf.comm));
	assert(quark_rule_match_field(rule, rf) == 0);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_PASS, 0);
	assert(rule != NULL);
	assert(quark_rule_match_field(rule, old) == 0);
	strlcpy(qp.comm, "sh", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == &ruleset.rules[0]);
	strlcpy(qp.comm, "s*", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == &ruleset.rules[1]);
	strlcpy(qp.comm, "sh2", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	strlcpy(qp.comm, "ssh", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	quark_ruleset_clear(&ruleset);

	/* process.comm in the C API, a long value fails with EINVAL */
	quark_ruleset_init(&ruleset);
	rule = quark_ruleset_append_rule(&ruleset, QUARK_RA_DROP, 0);
	assert(rule != NULL);
	bzero(&rf, sizeof(rf));
	rf.code = QUARK_RF_PROCESS_COMM;
	rf.wild.pre = "1234567890123456";
	errno = 0;
	assert(quark_rule_match_field(rule, rf) == -1 && errno == EINVAL);
	rf.wild.pre = "s*";
	assert(quark_rule_match_field(rule, rf) == 0);
	strlcpy(qp.comm, "ssh", sizeof(qp.comm));
	assert(quark_ruleset_match(&ruleset, &qev) == rule);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * process.name matches the last component of the executable, at any
 * length, with one * as a wildcard, and nothing without an executable.
 * busybox run as /bin/sh has the name busybox and the task name sh. The
 * name drops the " (deleted)" that the kernel puts after a removed file,
 * process.exe keeps it.
 */
int
t_rule_process_name(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_ruleset	 ruleset;
	char			 exe[PATH_MAX], fields[PATH_MAX];
	size_t			 i;
	const struct {
		const char	*exe;
		const char	*comm;
		const char	*fields;
		int		 match;
	} cases[] = {
		{ "/bin/busybox", "sh", "process.name busybox",		1 },
		{ "/bin/busybox", "sh", "process.comm sh",		1 },
		{ "/bin/busybox", "sh", "process.exe /bin/busybox",	1 },
		{ "/bin/busybox", "sh", "process.exe /bin/busybox "
		    "process.name busybox process.comm sh",		1 },
		/* The two names swapped */
		{ "/bin/busybox", "sh", "process.name sh",		0 },
		{ "/bin/busybox", "sh", "process.comm busybox",		0 },
		/* The name, not the path */
		{ "/bin/busybox", "sh", "process.name /bin/busybox",	0 },
		{ "/bin/busybox", "sh", "process.name bin/busybox",	0 },
		{ "/bin/busybox", "sh", "process.name */busybox",	0 },
		{ "/bin/busybox", "sh", "process.name busy",		0 },
		{ "/bin/busybox", "sh", "process.name box",		0 },
		{ "/bin/busybox", "sh", "process.name Busybox",		0 },
		/* Wildcards and lists */
		{ "/usr/bin/python3.12", "python3", "process.name py*", 1 },
		{ "/usr/bin/python3.12", "python3", "process.name *.12", 1 },
		{ "/usr/bin/python3.12", "python3", "process.name py*12", 1 },
		{ "/usr/bin/python3.12", "python3", "process.name *",	1 },
		{ "/usr/bin/python3.12", "python3", "process.name python3", 0 },
		{ "/usr/bin/python3.12", "python3",
		    "process.name { perl python3.12 }",			1 },
		{ "/usr/bin/python3.12", "python3",
		    "process.name { perl python3 }",			0 },
		/* Longer than a task name, which is cut at 15 bytes */
		{ "/usr/lib/systemd/systemd-journald", "systemd-journal",
		    "process.name systemd-journald",			1 },
		{ "/usr/lib/systemd/systemd-journald", "systemd-journal",
		    "process.name systemd-journal",			0 },
		{ "/usr/lib/systemd/systemd-journald", "systemd-journal",
		    "process.comm systemd-journal",			1 },
		{ "/usr/lib/systemd/systemd-journald", "systemd-journal",
		    "process.name systemd-journal*",			1 },
		/* An executable without a / is its own name */
		{ "busybox", "sh", "process.name busybox",		1 },
		/* No name in a path that ends with a / */
		{ "/usr/bin/", "x", "process.name *",			0 },
		/* A removed file, the name without the suffix */
		{ "/usr/sbin/sshd (deleted)", "sshd", "process.name sshd", 1 },
		{ "/usr/sbin/sshd (deleted)", "sshd",
		    "process.name \"sshd (deleted)\"",			0 },
		{ "/usr/sbin/sshd (deleted)", "sshd",
		    "process.exe /usr/sbin/sshd",			0 },
		{ "/usr/sbin/sshd (deleted)", "sshd",
		    "process.exe \"/usr/sbin/sshd (deleted)\"",		1 },
		{ "/memfd:helper (deleted)", "helper",
		    "process.name memfd:helper",			1 },
		{ "/memfd:helper (deleted)", "helper",
		    "process.exe \"/memfd:helper (deleted)\"",		1 },
		{ "sshd (deleted)", "sshd", "process.name sshd",	1 },
		/* A wildcard where the suffix was */
		{ "/usr/sbin/sshd (deleted)", "sshd", "process.name ss*", 1 },
		{ "/usr/sbin/sshd (deleted)", "sshd", "process.name *hd", 1 },
		{ "/usr/sbin/sshd (deleted)", "sshd",
		    "process.name \"sshd *\"",				0 },
		{ "/usr/sbin/sshd (deleted)", "sshd",
		    "process.name \"*(deleted)\"",			0 },
		/* One suffix at the end, not in the middle */
		{ "/bin/a (deleted) (deleted)", "a",
		    "process.name \"a (deleted)\"",			1 },
		{ "/bin/a (deleted) (deleted)", "a", "process.name a",	0 },
		{ "/bin/a (deleted)b", "a",
		    "process.name \"a (deleted)b\"",			1 },
		{ "/bin/a (deleted)b", "a", "process.name ab",		0 },
		/* Only the suffix: nothing left, it stays */
		{ "/tmp/ (deleted)", "x", "process.name \" (deleted)\"", 1 },
		{ "/tmp/x (deleted)", "x", "process.name x",		1 },
	};

	bzero(&qev, sizeof(qev));
	bzero(&qp, sizeof(qp));
	qp.pid = 1;
	qp.flags = QUARK_F_PROC;
	qev.process = &qp;
	qev.events = QUARK_EV_EXEC;

	for (i = 0; i < nitems(cases); i++) {
		strlcpy(exe, cases[i].exe, sizeof(exe));
		qp.exe = exe;
		strlcpy(qp.comm, cases[i].comm, sizeof(qp.comm));
		expect_rule(cases[i].exe, &qev, cases[i].match, "%s",
		    cases[i].fields);
	}

	/* A name of 200 bytes, as in a path of PATH_MAX */
	memset(exe, 'a', sizeof(exe));
	exe[0] = '/';
	exe[201] = 0;
	snprintf(fields, sizeof(fields), "process.name %s", exe + 1);
	expect_rule("long", &qev, 1, "%s", fields);
	fields[strlen(fields) - 1] = 0;
	expect_rule("long", &qev, 0, "%s", fields);
	expect_rule("long", &qev, 1, "%s*", fields);

	/* The longest file name, removed */
	memset(exe, 'a', sizeof(exe));
	exe[0] = '/';
	strlcpy(exe + 1 + NAME_MAX, " (deleted)", sizeof(exe) - 1 - NAME_MAX);
	expect_rule("longest", &qev, 1, "process.name %.*s", NAME_MAX, exe + 1);
	expect_rule("longest", &qev, 0, "process.name \"%s\"", exe + 1);
	/* Longer than any file name, only a test can set it: kept whole */
	memset(exe, 'a', sizeof(exe));
	exe[0] = '/';
	strlcpy(exe + 2 + NAME_MAX, " (deleted)", sizeof(exe) - 2 - NAME_MAX);
	expect_rule("too long", &qev, 1, "process.name \"%s\"", exe + 1);
	expect_rule("too long", &qev, 0, "process.name %.*s", NAME_MAX + 1,
	    exe + 1);

	/*
	 * No executable, as for a kernel thread: no name, but a task name,
	 * and no process at all
	 */
	qp.exe = NULL;
	strlcpy(qp.comm, "kworker/0:1", sizeof(qp.comm));
	expect_rule("no exe", &qev, 0, "process.name *");
	expect_rule("no exe", &qev, 0, "process.name kworker*");
	expect_rule("no exe", &qev, 1, "process.comm kworker/*");
	qev.process = NULL;
	expect_rule("no process", &qev, 0, "process.name *");
	qev.process = &qp;

	/* An except line, and no executable */
	ruleset_from_string(&ruleset,
	    "tag log {\n"
	    "\texcept on process.name sshd\n"
	    "\ton process.name { *sh sshd }\n"
	    "}\n");
	strlcpy(exe, "/bin/bash", sizeof(exe));
	qp.exe = exe;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == QUARK_TAG_LOG);
	strlcpy(exe, "/usr/sbin/sshd", sizeof(exe));
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 0);
	qp.exe = NULL;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 0);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * A process that runs a removed file, read from /proc when the queue
 * opens: the kernel ends its exe with " (deleted)", and process.name
 * matches the file name without it. The copy keeps a second name until
 * the queue has read it, so it still has a link, like a removed file with
 * another hard link or one removed from a lower layer of an overlay. The
 * copy is of true, which every test system has, held at its exec by ptrace.
 */
int
t_rule_process_name_deleted(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_event		 qev;
	struct stat			 st;
	const struct quark_process	*qp;
	char				 dir[] = "/tmp/quark-test-gone.XXXXXX";
	char				 path[sizeof(dir) + 5];
	char				 keep[sizeof(dir) + 5];
	char				 exe_link[64], target[PATH_MAX];
	char *const			 argv[] = { "true", NULL };
	const char			*name = "gone";
	void				*bin;
	size_t				 size;
	pid_t				 child, parent;
	int				 fd, status;

	bin = load_file_path_nostat("/usr/bin/true", &size);
	if (bin == NULL)
		bin = load_file_path_nostat("/bin/true", &size);
	if (bin == NULL)
		errx(1, "can't find true binary");
	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	snprintf(keep, sizeof(keep), "%s/keep", dir);
	if ((fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0755)) == -1)
		err(1, "open %s", path);
	if (qwrite(fd, bin, size) == -1)
		err(1, "copy true");
	close(fd);
	free(bin);
	if (link(path, keep) == -1)
		err(1, "link");

	parent = getpid();
	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		/*
		 * Stop at the exec until we detach. If we die, the kernel
		 * detaches it and it dies of the SIGTRAP of its stop. Had we
		 * died before the ptrace, its new parent would trace it.
		 */
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1 ||
		    getppid() != parent)
			_exit(1);
		execv(path, argv);
		err(1, "execv");
	}
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
		/* The exec failed, as on a noexec /tmp: leave nothing there */
		(void)unlink(path);
		(void)unlink(keep);
		(void)rmdir(dir);
		errx(1, "child didn't stop at its exec, status 0x%x", status);
	}
	/* Remove the name it runs from */
	if (unlink(path) == -1)
		err(1, "unlink");
	/* The kernel adds the suffix though the file still has a link */
	snprintf(exe_link, sizeof(exe_link), "/proc/%d/exe", child);
	if (stat(exe_link, &st) == -1)
		err(1, "stat %s", exe_link);
	if (st.st_nlink == 0)
		errx(1, "%s has no link left", exe_link);

	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");
	/* The queue has read the process, remove the last name of the copy */
	if (unlink(keep) == -1 || rmdir(dir) == -1)
		err(1, "remove %s", keep);
	qp = quark_process_lookup(&qq, child);
	if (qp == NULL || qp->exe == NULL)
		errx(1, "no exe for pid %d", child);
	snprintf(target, sizeof(target), "%s (deleted)", path);
	if (strcmp(qp->exe, target))
		errx(1, "exe is \"%s\", not \"%s\"", qp->exe, target);
	bzero(&qev, sizeof(qev));
	qev.process = qp;
	expect_rule("removed", &qev, 1, "process.name %s", name);
	expect_rule("removed", &qev, 0, "process.name \"%s (deleted)\"", name);
	expect_rule("removed", &qev, 1, "process.exe \"%s\"", target);
	expect_rule("removed", &qev, 0, "process.exe %s", path);
	quark_queue_close(&qq);

	/* Let the copy run true to its end */
	if (ptrace(PTRACE_DETACH, child, NULL, NULL) == -1)
		err(1, "PTRACE_DETACH");
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "copy of true didn't exit cleanly, status 0x%x",
		    status);

	return (0);
}

/*
 * process.interactive matches the terminal that quark_process_interactive()
 * reads, the one of ECS process.interactive: a pseudo terminal, a virtual
 * console or a serial line. Without QUARK_F_PROC neither value matches.
 */
int
t_rule_process_interactive(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_process	 qp;
	struct quark_ruleset	 ruleset;
	char			 what[64];
	size_t			 i;
	const struct {
		u32	major;
		u32	minor;
		int	want;
	} cases[] = {
		{ 136,	0,	1 },	/* /dev/pts/0 */
		{ 136,	255,	1 },
		{ 139,	7,	1 },
		{ 143,	1048575, 1 },
		{ 4,	0,	1 },	/* /dev/tty0 */
		{ 4,	63,	1 },	/* /dev/tty63 */
		{ 4,	64,	1 },	/* /dev/ttyS0 */
		{ 4,	255,	1 },	/* /dev/ttyS191 */
		{ 4,	256,	0 },
		{ 135,	0,	0 },
		{ 144,	0,	0 },
		{ 5,	0,	0 },	/* /dev/tty */
		{ 5,	1,	0 },	/* /dev/console */
		{ 3,	0,	0 },
		{ 0,	0,	0 },	/* no terminal */
	};

	bzero(&qev, sizeof(qev));
	bzero(&qp, sizeof(qp));
	qp.pid = 1;
	qev.process = &qp;
	qev.events = QUARK_EV_EXEC;

	for (i = 0; i < nitems(cases); i++) {
		qp.flags = QUARK_F_PROC;
		qp.proc_tty_major = cases[i].major;
		qp.proc_tty_minor = cases[i].minor;
		snprintf(what, sizeof(what), "tty %u:%u", cases[i].major,
		    cases[i].minor);
		if (quark_process_interactive(&qp) != cases[i].want)
			errx(1, "%s: interactive %d", what,
			    quark_process_interactive(&qp));
		expect_rule(what, &qev, cases[i].want,
		    "process.interactive true");
		expect_rule(what, &qev, !cases[i].want,
		    "process.interactive false");
		expect_rule(what, &qev, 1,
		    "process.interactive { true false }");
		/* No process data, no terminal to tell */
		qp.flags = 0;
		assert(quark_process_interactive(&qp) == -1);
		expect_rule(what, &qev, 0, "process.interactive true");
		expect_rule(what, &qev, 0, "process.interactive false");
		expect_rule(what, &qev, 0,
		    "process.interactive { true false }");
	}
	assert(quark_process_interactive(NULL) == -1);
	qev.process = NULL;
	expect_rule("no process", &qev, 0,
	    "process.interactive { true false }");
	qev.process = &qp;

	/* An except line, which a process without data does not match */
	ruleset_from_string(&ruleset,
	    "tag alert {\n"
	    "\texcept on process.interactive false\n"
	    "\ton process.pid 1\n"
	    "}\n");
	qp.flags = QUARK_F_PROC;
	qp.proc_tty_major = 136;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == QUARK_TAG_ALERT);
	qp.proc_tty_major = 0;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == 0);
	qp.flags = 0;
	assert(quark_ruleset_match(&ruleset, &qev) == NULL);
	assert(qev.tags == QUARK_TAG_ALERT);
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * Fork a session leader, with a pseudo terminal as its controlling terminal
 * if tty is set, that runs true in a child of its own. Wait for both and
 * return the pid of that child, which has the terminal from its fork on.
 */
static pid_t
fork_session_nop(int tty)
{
	pid_t	child, grandchild;
	int	pfd[2], status, master, slave;

	if (pipe(pfd) == -1)
		err(1, "pipe");
	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		close(pfd[0]);
		if (setsid() == -1)
			err(1, "setsid");
		if (tty) {
			if ((master = posix_openpt(O_RDWR | O_NOCTTY)) == -1)
				err(1, "posix_openpt");
			if (grantpt(master) == -1 || unlockpt(master) == -1)
				err(1, "grantpt");
			slave = open(ptsname(master), O_RDWR | O_NOCTTY);
			if (slave == -1)
				err(1, "open pts");
			if (ioctl(slave, TIOCSCTTY, 0) == -1)
				err(1, "TIOCSCTTY");
		}
		grandchild = fork_exec_nop();
		if (write(pfd[1], &grandchild, sizeof(grandchild)) !=
		    sizeof(grandchild))
			err(1, "write");
		_exit(0);
	}
	close(pfd[1]);
	if (read(pfd[0], &grandchild, sizeof(grandchild)) !=
	    sizeof(grandchild))
		errx(1, "no pid from the session leader");
	close(pfd[0]);
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "session leader didn't exit cleanly");

	return (grandchild);
}

/*
 * process.interactive on the events of a process forked after the queue
 * opened, in the session of a pseudo terminal or of none: each of its
 * events, one with the default aggregation, a fork, an exec and an exit
 * with QQ_MIN_AGG, has the terminal that it got at its fork. The ruleset
 * of the queue tags them by the field, so the backend takes it.
 */
int
t_rule_process_tty(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	struct quark_ruleset		 ruleset;
	const struct quark_event	*qev;
	const struct quark_process	*qp;
	char				 what[64];
	pid_t				 child;
	int				 agg, tty;

	ruleset_from_string(&ruleset,
	    "tag alert {\n"
	    "\ton process.interactive true\n"
	    "}\n"
	    "tag log {\n"
	    "\ton process.interactive false\n"
	    "}\n");
	qa->ruleset = &ruleset;
	for (agg = 0; agg < 2; agg++) {
		if (agg)
			qa->flags |= QQ_MIN_AGG;
		if (quark_queue_open(&qq, qa) != 0)
			err(1, "quark_queue_open");
		for (tty = 0; tty < 2; tty++) {
			child = fork_session_nop(tty);
			do {
				qev = drain_for_pid(&qq, child);
				qp = qev->process;
				snprintf(what, sizeof(what), "%s tty %u:%u",
				    tty ? "pty" : "no tty",
				    qp->proc_tty_major, qp->proc_tty_minor);
				if (quark_process_interactive(qp) != tty)
					errx(1, "%s, events 0x%llx: "
					    "interactive %d", what,
					    qev->events,
					    quark_process_interactive(qp));
				expect_rule(what, qev, tty,
				    "process.interactive true");
				expect_rule(what, qev, !tty,
				    "process.interactive false");
				if (qev->tags != (tty ? QUARK_TAG_ALERT :
				    QUARK_TAG_LOG))
					errx(1, "%s, events 0x%llx: "
					    "tags 0x%llx", what, qev->events,
					    qev->tags);
			} while (!(qev->events & QUARK_EV_EXIT));
			if (!agg && !(qev->events & QUARK_EV_FORK))
				errx(1, "%s: events 0x%llx", what, qev->events);
		}
		quark_queue_close(&qq);
	}
	qa->ruleset = NULL;
	quark_ruleset_clear(&ruleset);

	return (0);
}

/*
 * The file fields on a file event made up here. A file.operation or a
 * file.change value matches its bit, and an aggregated event each of its
 * bits. file.executable matches an execute bit of any inode type, file.type
 * a regular file, a directory or a symbolic link, file.old_path the old path
 * of a rename or a link. An event without a file, or a file without the data
 * of a field, matches no value of the field. file.exec_change, as
 * file.executable, needs a mode with a type.
 */
int
t_rule_file(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_file	 file;
	char			 what[32];
	size_t			 i;
	const struct {
		const char	*name;
		const char	*every;		/* every value */
	} fields[] = {
		{ "file.operation", "{ create modify delete rename link }" },
		{ "file.change", "{ open_write content perms owner }" },
		{ "file.executable", "{ true false }" },
		{ "file.type", "{ file dir symlink }" },
		{ "file.old_path", "*" },
		{ "file.target", "*" },
		{ "file.action",
		    "{ create delete modify exec_create exec_modify }" },
	};
#define OP(_o)	QUARK_FILE_OP_ ## _o
#define CH(_c)	QUARK_FILE_CH_ ## _c
	const struct {
		u32		 op_mask;
		u32		 change_mask;
		u32		 mode;
		const char	*fields;
		int		 want;
	} cases[] = {
		{ OP(CREATE), 0, 0,	"file.operation create", 1 },
		{ OP(CREATE), 0, 0,	"file.operation modify", 0 },
		{ OP(MODIFY), CH(CONTENT), 0, "file.operation modify", 1 },
		{ OP(REMOVE), 0, 0,	"file.operation delete", 1 },
		{ OP(MOVE), 0, 0,	"file.operation rename", 1 },
		{ OP(LINK), 0, 0,	"file.operation link", 1 },
		{ OP(LINK), 0, 0,
		    "file.operation { create modify delete rename }", 0 },
		{ OP(CREATE) | OP(MODIFY), CH(CONTENT), 0,
		    "file.operation create file.operation modify", 1 },
		{ OP(MODIFY), CH(OPEN_WRITE), 0, "file.change open_write", 1 },
		{ OP(MODIFY), CH(CONTENT), 0, "file.change content", 1 },
		{ OP(MODIFY), CH(PERMS), 0, "file.change perms", 1 },
		{ OP(MODIFY), CH(OWNER), 0, "file.change owner", 1 },
		{ OP(MODIFY), CH(XATTRS), 0,
		    "file.change { open_write content perms owner }", 0 },
		{ OP(MODIFY), CH(CONTENT) | CH(PERMS), 0,
		    "file.change content file.change perms", 1 },
		/* An execute bit of any inode type */
		{ OP(CREATE), 0, S_IFREG | 0755, "file.executable true", 1 },
		{ OP(CREATE), 0, S_IFREG | 0644, "file.executable true", 0 },
		{ OP(CREATE), 0, S_IFREG | 0644, "file.executable false", 1 },
		{ OP(CREATE), 0, S_IFREG | 0100, "file.executable false", 0 },
		{ OP(MOVE), 0, S_IFDIR | 0010, "file.executable true", 1 },
		{ OP(MODIFY), CH(PERMS), S_IFREG | 06666,
		    "file.executable true", 0 },
		/* A mode without a type is unknown */
		{ OP(REMOVE), 0, 0755, "file.executable { true false }", 0 },
		{ OP(CREATE), 0, 0755, "file.exec_change", 0 },
		{ OP(CREATE), 0, S_IFREG | 0755, "file.exec_change", 1 },
		/* The type bits of the mode, whole */
		{ OP(MOVE), 0, S_IFREG | 0644, "file.type file", 1 },
		{ OP(MOVE), 0, S_IFDIR | 0755, "file.type dir", 1 },
		{ OP(MOVE), 0, S_IFLNK | 0777, "file.type symlink", 1 },
		{ OP(MOVE), 0, S_IFLNK | 0777, "file.type { file dir }", 0 },
		{ OP(MOVE), 0, S_IFBLK | 0660, "file.type dir", 0 },
		/* A rename and a link have the old path /a/x, path is /b */
		{ OP(MOVE), 0, 0,	"file.old_path /a/*", 1 },
		{ OP(MOVE), 0, 0,	"file.old_path /b", 0 },
		{ OP(LINK), 0, 0,	"file.old_path { /c /a/x }", 1 },
		{ OP(LINK), 0, 0,	"file.path /b file.old_path *x", 1 },
		{ OP(CREATE), 0, 0,	"file.old_path *", 0 },
	};
#undef OP
#undef CH

	bzero(&qev, sizeof(qev));
	qev.events = QUARK_EV_FILE;
	qev.file = &file;
	for (i = 0; i < nitems(cases); i++) {
		bzero(&file, sizeof(file));
		file.path = "/b";
		file.op_mask = cases[i].op_mask;
		file.change_mask = cases[i].change_mask;
		file.mode = cases[i].mode;
		if (file.op_mask & (QUARK_FILE_OP_MOVE | QUARK_FILE_OP_LINK))
			file.old_path = "/a/x";
		snprintf(what, sizeof(what), "case %zu", i);
		expect_rule(what, &qev, cases[i].want, "%s", cases[i].fields);
	}

	/* No file */
	qev.file = NULL;
	for (i = 0; i < nitems(fields); i++)
		expect_rule("no file", &qev, 0, "%s %s", fields[i].name,
		    fields[i].every);

	return (0);
}

/*
 * file.target on a file event made up here matches the path or the old
 * path, so a rename or a link matches on either path alone.
 */
int
t_rule_file_target(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_event	 qev;
	struct quark_file	 file;
	char			 what[32];
	size_t			 i;
#define OP(_o)	QUARK_FILE_OP_ ## _o
	const struct {
		u32		 op_mask;
		const char	*path;
		const char	*old_path;
		const char	*fields;
		int		 want;
	} cases[] = {
		{ OP(CREATE), "/etc/a", NULL,	"file.target /etc/*", 1 },
		{ OP(CREATE), "/tmp/a", NULL,	"file.target /etc/*", 0 },
		{ OP(MOVE), "/etc/a", "/tmp/b",	"file.target /etc/a", 1 },
		{ OP(MOVE), "/tmp/b", "/etc/a",	"file.target /etc/a", 1 },
		{ OP(LINK), "/etc/a", "/tmp/b",	"file.target /etc/*", 1 },
		{ OP(LINK), "/tmp/b", "/etc/a",	"file.target /etc/*", 1 },
		{ OP(MOVE), "/tmp/b", "/tmp/c",	"file.target { /a /etc* }", 0 },
		/* An except line on file.target under /tmp skips each */
		{ OP(MOVE), "/tmp/b", "/etc/a",	"file.target /tmp/*", 1 },
		{ OP(LINK), "/tmp/b", "/etc/a",	"file.target /tmp/*", 1 },
		{ OP(MOVE), "/etc/a", "/tmp/b",	"file.target /tmp/*", 1 },
		/* mv /tmp/b /etc/a moves a file into /etc */
		{ OP(MOVE), "/etc/a", "/tmp/b",
		    "file.action delete file.target /etc/*", 1 },
	};
#undef OP

	bzero(&qev, sizeof(qev));
	qev.events = QUARK_EV_FILE;
	qev.file = &file;
	for (i = 0; i < nitems(cases); i++) {
		bzero(&file, sizeof(file));
		file.op_mask = cases[i].op_mask;
		file.path = cases[i].path;
		file.old_path = cases[i].old_path;
		snprintf(what, sizeof(what), "case %zu", i);
		expect_rule(what, &qev, cases[i].want, "%s", cases[i].fields);
	}

	return (0);
}

/*
 * Each value of file.action on file events made up here, and the rules of
 * its conditions, one pass rule each, which must give the same verdict.
 */
int
t_rule_file_action(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_ruleset	 ruleset;
	struct quark_event	 qev, copy;
	struct quark_file	 file;
	char			 what[32];
	size_t			 i, j;
	int			 got, want;
#define A(_a)	QUARK_FILE_ACTION_ ## _a
#define OP(_o)	QUARK_FILE_OP_ ## _o
#define CH(_c)	QUARK_FILE_CH_ ## _c
#define REG	S_IFREG
	const struct {
		const char	*value;
		u32		 action;
		char		*conds;
	} values[] = {
		{ "create", A(CREATE),
		    "pass on file.operation { create rename link }\n" },
		{ "delete", A(DELETE),
		    "pass on file.operation { delete rename }\n" },
		{ "modify", A(MODIFY),
		    "pass on file.change { open_write content perms }\n"
		    "pass on file.operation create\n"
		    "pass on file.operation link\n" },
		{ "exec_create", A(EXEC_CREATE),
		    "pass on file.exec_change\n"
		    "pass on file.operation rename file.executable true\n" },
		{ "exec_modify", A(EXEC_MODIFY),
		    "pass on file.change { open_write content } "
		    "file.executable true\n"
		    "pass on file.operation create file.executable true\n"
		    "pass on file.operation link file.executable true\n" },
	};
	const struct {
		u32	op_mask;
		u32	change_mask;
		u32	mode;
		u32	actions;	/* the values that match */
	} events[] = {
		{ OP(CREATE), 0, REG | 0644,	A(CREATE) | A(MODIFY) },
		{ OP(CREATE), 0, REG | 0755,
		    A(CREATE) | A(MODIFY) | A(EXEC_CREATE) | A(EXEC_MODIFY) },
		{ OP(MODIFY), CH(OPEN_WRITE), REG | 0644,	A(MODIFY) },
		{ OP(MODIFY), CH(OPEN_WRITE), REG | 0755,
		    A(MODIFY) | A(EXEC_MODIFY) },
		{ OP(MODIFY), CH(CONTENT), REG | 0644,	A(MODIFY) },
		{ OP(MODIFY), CH(CONTENT), REG | 0755,
		    A(MODIFY) | A(EXEC_MODIFY) },
		{ OP(MODIFY), CH(PERMS), REG | 0644,	A(MODIFY) },
		{ OP(MODIFY), CH(PERMS), REG | 0755,
		    A(MODIFY) | A(EXEC_CREATE) },
		{ OP(MODIFY), CH(OWNER), REG | 0755,	0 },
		{ OP(MODIFY), CH(XATTRS), REG | 0755,	0 },
		{ OP(REMOVE), 0, REG | 0755,		A(DELETE) },
		{ OP(MOVE), 0, REG | 0644,		A(CREATE) | A(DELETE) },
		{ OP(MOVE), 0, REG | 0755,
		    A(CREATE) | A(DELETE) | A(EXEC_CREATE) },
		{ OP(LINK), 0, REG | 0644,		A(CREATE) | A(MODIFY) },
		{ OP(LINK), 0, REG | 0755,
		    A(CREATE) | A(MODIFY) | A(EXEC_MODIFY) },
		/* An aggregated event */
		{ OP(CREATE) | OP(MODIFY), CH(CONTENT) | CH(OWNER), REG | 0755,
		    A(CREATE) | A(MODIFY) | A(EXEC_CREATE) | A(EXEC_MODIFY) },
	};
#undef A
#undef OP
#undef CH
#undef REG

	bzero(&qev, sizeof(qev));
	qev.events = QUARK_EV_FILE;
	qev.file = &file;
	for (i = 0; i < nitems(events); i++) {
		bzero(&file, sizeof(file));
		file.path = "/b";
		file.op_mask = events[i].op_mask;
		file.change_mask = events[i].change_mask;
		file.mode = events[i].mode;
		if (file.op_mask & (QUARK_FILE_OP_MOVE | QUARK_FILE_OP_LINK))
			file.old_path = "/a";
		snprintf(what, sizeof(what), "event %zu", i);
		for (j = 0; j < nitems(values); j++) {
			want = (events[i].actions & values[j].action) != 0;
			expect_rule(what, &qev, want, "file.action %s",
			    values[j].value);
			ruleset_from_string(&ruleset, values[j].conds);
			copy = qev;
			got = quark_ruleset_match(&ruleset, &copy) != NULL;
			if (got != want)
				errx(1, "%s: the conditions of %s give %d",
				    what, values[j].value, got);
			quark_ruleset_clear(&ruleset);
		}
		expect_rule(what, &qev, events[i].actions != 0, "file.action "
		    "{ create delete modify exec_create exec_modify }");
	}

	return (0);
}

/*
 * A file field opens when the queue collects a class of one of its values,
 * in any condition of any rule. Each value is tried with each class alone.
 * Without QQ_FILE, fe is 0, and a file field fails, but file.path and
 * file.exec_change pass.
 */
int
t_rule_file_events(const struct test *t, struct quark_queue_attr *unused)
{
#define EVERY	(QQ_FE_WRITE | QQ_FE_TRUNCATE | QQ_FE_CHMOD | QQ_FE_CHOWN | \
		    QQ_FE_OPEN_WRITE | QQ_FE_LINK)
	const int	 classes[] = {
		QQ_FE_WRITE, QQ_FE_TRUNCATE, QQ_FE_CHMOD, QQ_FE_CHOWN,
		QQ_FE_OPEN_WRITE, QQ_FE_LINK,
	};
	/* The classes that open a rule, "drop on" comes first */
	const struct {
		const char	*rules;
		int		 open;
	} cases[] = {
		{ "file.operation create",		EVERY },
		{ "file.operation modify",		EVERY & ~QQ_FE_LINK },
		{ "file.operation delete",		EVERY },
		{ "file.operation rename",		EVERY },
		{ "file.operation link",		QQ_FE_LINK },
		{ "file.change open_write",		QQ_FE_OPEN_WRITE },
		{ "file.change content",	QQ_FE_WRITE | QQ_FE_TRUNCATE },
		{ "file.change perms",			QQ_FE_CHMOD },
		{ "file.change owner",			QQ_FE_CHOWN },
		{ "file.executable { true false }",	EVERY },
		{ "file.type { file dir symlink }",	EVERY },
		{ "file.old_path /a",			EVERY },
		{ "file.target /a",			EVERY },
		{ "file.action create",		EVERY },
		{ "file.action delete",		EVERY },
		{ "file.action modify",		EVERY },
		{ "file.action exec_create",		EVERY },
		{ "file.action exec_modify",		EVERY },
		{ "file.change { open_write content }",
		    QQ_FE_OPEN_WRITE | QQ_FE_WRITE | QQ_FE_TRUNCATE },
		{ "file.operation { link modify }",	EVERY },
		{ "process.pid 1 file.operation link",	QQ_FE_LINK },
		{ "process.pid 1\ndrop on file.change perms", QQ_FE_CHMOD },
	};
	struct quark_ruleset	 ruleset;
	char			 rules[128];
	size_t			 i, j;
	int			 r, want;

	for (i = 0; i < nitems(cases); i++) {
		snprintf(rules, sizeof(rules), "drop on %s\n", cases[i].rules);
		ruleset_from_string(&ruleset, rules);
		for (j = 0; j < nitems(classes); j++) {
			errno = 0;
			r = rule_check_file_events(&ruleset, classes[j]);
			want = (cases[i].open & classes[j]) ? 0 : -1;
			if (r != want || (r == -1 && errno != EINVAL))
				errx(1, "class 0x%x: %d, want %d, rules:\n%s",
				    classes[j], r, want, rules);
		}
		errno = 0;
		if (rule_check_file_events(&ruleset, 0) != -1 ||
		    errno != EINVAL)
			errx(1, "no QQ_FILE passed, rules:\n%s", rules);
		quark_ruleset_clear(&ruleset);
	}
	ruleset_from_string(&ruleset,
	    "drop on file.path /a file.exec_change\n");
	if (rule_check_file_events(&ruleset, 0) != 0)
		errx(1, "no QQ_FILE: file.path or file.exec_change failed");
	quark_ruleset_clear(&ruleset);
#undef EVERY

	return (0);
}

/* The next file event of ours under dir, which must be of path */
static const struct quark_event *
drain_file_under(struct quark_queue *qq, const char *dir, const char *path)
{
	const struct quark_event	*qev;

	for (;;) {
		qev = drain_for_pid(qq, getpid());
		if (qev->file == NULL ||
		    strncmp(qev->file->path, dir, strlen(dir)) != 0)
			continue;
		if (strcmp(qev->file->path, path) != 0)
			errx(1, "file event of %s, want %s", qev->file->path,
			    path);
		return (qev);
	}
}

/*
 * The file fields on the events of real file operations, one event each
 * with QQ_MIN_AGG. An event of a real file has a mode with a type.
 */
int
t_rule_file_ops(const struct test *t, struct quark_queue_attr *qa)
{
	struct quark_queue		 qq;
	const struct quark_event	*qev;
	char				 dir[] = "/tmp/quark-test.XXXXXX";
	char				 exe[64], lnk[64];
	char				 sub[64], submoved[64];
	mode_t				 omask;
	int				 fd;

	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	snprintf(exe, sizeof(exe), "%s/exe", dir);
	snprintf(lnk, sizeof(lnk), "%s/link", dir);
	snprintf(sub, sizeof(sub), "%s/sub", dir);
	snprintf(submoved, sizeof(submoved), "%s/submoved", dir);
	/* Before the queue, so it gives no event */
	if (mkdir(sub, 0755) == -1)
		err(1, "mkdir");

	qa->flags |= QQ_FILE | QQ_MIN_AGG;
	qa->file_events = QQ_FE_LINK;
	if (quark_queue_open(&qq, qa) != 0)
		err(1, "quark_queue_open");

	omask = umask(022);
	if ((fd = open(exe, O_CREAT | O_EXCL | O_WRONLY, 0755)) == -1)
		err(1, "open %s", exe);
	umask(omask);
	close(fd);
	qev = drain_file_under(&qq, dir, exe);
	expect_rule("create", qev, 1,
	    "file.operation create file.executable true file.type file");
	expect_rule("create", qev, 0,
	    "file.operation { modify delete rename link }");
	expect_rule("create", qev, 0, "file.old_path *");

	if (rename(sub, submoved) == -1)
		err(1, "rename");
	qev = drain_file_under(&qq, dir, submoved);
	expect_rule("rename dir", qev, 1, "file.operation rename "
	    "file.executable true file.type dir file.old_path \"%s\"", sub);
	expect_rule("rename dir", qev, 0, "file.type file");

	if (link(exe, lnk) == -1)
		err(1, "link");
	qev = drain_file_under(&qq, dir, lnk);
	expect_rule("link", qev, 1, "file.operation link file.old_path \"%s\"",
	    exe);
	expect_rule("link", qev, 1, "file.action create file.target \"%s\"",
	    exe);
	quark_queue_close(&qq);

	if (unlink(lnk) == -1 || unlink(exe) == -1 || rmdir(submoved) == -1 ||
	    rmdir(dir) == -1)
		err(1, "clean up %s", dir);

	return (0);
}
