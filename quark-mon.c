// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2024-2026 Elastic NV */

#include <err.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <sys/wait.h>

#include "quark.h"

#define MAN_QUARK_MON
#include "manpages.h"

static int gotsigint;

static void
dump_stats(struct quark_queue *qq)
{
	struct quark_queue_stats	s;

	quark_queue_get_stats(qq, &s);
	fputc('\n', stderr);
	fprintf(stderr,
	    "%14s"
	    "%14s"
	    "%14s"
	    "%14s"
	    "%14s"
	    "%14s"
	    "%14s"
	    "%14s"
	    "%14s",
	    "insertions",
	    "removals",
	    "aggs",
	    "non-aggs",
	    "lost",
	    "gc-cols",
	    "retained",
	    "stale",
	    "stalls"
	);
	fputc('\n', stderr);
	fprintf(stderr,
	    "%14llu"
	    "%14llu"
	    "%14llu"
	    "%14llu"
	    "%14llu"
	    "%14llu"
	    "%14llu"
	    "%14llu"
	    "%14llu",
	    s.insertions, s.removals, s.aggregations,
	    s.non_aggregations, s.lost, s.garbage_collections,
	    s.retained_processes, s.stale_process_events, s.stalls);
	fputc('\n', stderr);
}

static const char *
fetch_backend(struct quark_queue *qq)
{
	struct quark_queue_stats	s;

	quark_queue_get_stats(qq, &s);

	return (s.backend == QQ_EBPF ? "ebpf" :
	    s.backend == QQ_KPROBE ? "kprobe" :
	    s.backend == QQ_NOVA ? "nova" :
	    "invalid");
}

static void
sigint_handler(int sig)
{
	gotsigint = 1;
}

static void
priv_drop(void)
{
#ifdef NO_PRIVDROP
	err(1, "built with NO_PRIVDROP");
#else
	struct passwd	*pw;

	/* getpwnam_r is too painful for a demo */
	if ((pw = getpwnam("nobody")) == NULL)
		err(1, "getpwnam");

	/* chroot */
	if (chroot("/var/empty") == -1)
		err(1, "chroot");
	if (chdir("/") == -1)
		err(1, "chdir");

	/* setproctitle would be here */

	/* become the weakling */
	if (setgroups(1, &pw->pw_gid) ||
	    setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid))
		err(1, "error dropping privileges");
#endif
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
	fprintf(stderr, "usage: %s -h\n", program_invocation_short_name);
	fprintf(stderr, "usage: %s [-BbDEeFGgHhkLMNnpRSsTtuv]\n",
	    program_invocation_short_name);
	fprintf(stderr, "%16c [-a name] [-C filename ] [-K kubeconfig] "
	    "[-l maxlength] [-m maxnodes]\n", ' ');
	fprintf(stderr, "%16c [-f classes] [-P ppid] "
	    "[-r rulefile ]\n", ' ');
	fprintf(stderr, "usage: %s -V\n", program_invocation_short_name);

	exit(1);
}

/*
 * Parse a comma separated list of file event classes, as in "write,chmod",
 * into a mask of QQ_FE_*.
 */
static int
parse_file_events(const char *arg)
{
	struct {
		const char	*name;
		int		 fe;
	} classes[] = {
		{ "default",	QQ_FE_DEFAULT },
		{ "drift",	QQ_FE_DRIFT },
		{ "write",	QQ_FE_WRITE },
		{ "truncate",	QQ_FE_TRUNCATE },
		{ "chmod",	QQ_FE_CHMOD },
		{ "chown",	QQ_FE_CHOWN },
		{ "open_write",	QQ_FE_OPEN_WRITE },
		{ "link",	QQ_FE_LINK },
	};
	char	*list, *name, *next;
	int	 fe, i;

	if ((list = strdup(arg)) == NULL)
		err(1, "strdup");
	fe = 0;
	/*
	 * strsep(3), unlike strtok(3), keeps empty classes, as in "write,,chmod"
	 * or "", so that they fail instead of being skipped.
	 */
	next = list;
	while ((name = strsep(&next, ",")) != NULL) {
		if (*name == 0)
			errx(1, "empty file event class in \"%s\"", arg);
		for (i = 0; i < (int)(sizeof(classes) / sizeof(classes[0])); i++) {
			if (!strcmp(name, classes[i].name))
				break;
		}
		if (i == (int)(sizeof(classes) / sizeof(classes[0])))
			errx(1, "invalid file event class: %s", name);
		fe |= classes[i].fe;
	}
	free(list);

	return (fe);
}

static void
print_dump(struct quark_queue *qq, const struct quark_event *qev)
{
	quark_event_dump(qev, stdout);
}

static void
print_ecs(struct quark_queue *qq, const struct quark_event *qev)
{
	char	*ecs_buf;
	size_t	 ecs_buf_len;

	if (quark_event_to_ecs(qq, qev, &ecs_buf, &ecs_buf_len) == -1)
		qwarnx("quark_event_to_ecs");
	else {
		printf("%s\n", ecs_buf);
		fflush(stdout);
		free(ecs_buf);
	}
}

int
main(int argc, char *argv[])
{
	int				 ch, maxnodes;
	int				 do_priv_drop, do_snap;
	int				 benchmark, lflag;
	int				 i, naccess;
	struct {
		const char	*name;
		size_t		 len;
		int		 role;
	} access_names[64];
	u32				 filter_ppid;
	struct quark_queue		*qq;
	struct quark_queue_attr		 qa;
	const struct quark_event	*qev;
	struct sigaction		 sigact;
	FILE				*graph_by_time, *graph_by_pidtime;
	FILE				*graph_cache;
	struct timespec			 bench_stamp, now;
	pid_t				 kube_talker_pid;
	const char			*kube_config;
	void 				(*print_event)(struct quark_queue *, const struct quark_event *);

	quark_queue_default_attr(&qa);
	qa.flags &= ~(QQ_EBPF | QQ_KPROBE | QQ_NOVA);
	maxnodes = -1;
	do_priv_drop = 0;
	filter_ppid = 0;
	do_snap = 1;
	graph_by_time = graph_by_pidtime = graph_cache = NULL;
	lflag = 0;
	benchmark = 0;
	kube_config = NULL;
	naccess = 0;
	print_event = print_dump;

	if (argc == 2 &&
	    (!strcmp(argv[1], "--help") ||
	    !strcmp(argv[1], "-help") ||
	    !strcmp(argv[1], "help")))
		display_man();

	while ((ch = getopt(argc, argv, "a:BbC:DEeFf:GgHhK:kLl:Mm:NnP:pRTtr:SsuvV")) != -1) {
		const char *errstr;

		switch (ch) {
		case 'a': {
			size_t	len;
			int	role = QUARK_FILE_ACCESS_NAME_LEAF;

			if (optarg == NULL)
				usage();
			if (naccess == (int)nitems(access_names))
				errx(1, "too many -a");
			len = strlen(optarg);
			if (len > 0 && optarg[len - 1] == '/') {
				len--;
				role = QUARK_FILE_ACCESS_NAME_PARENT;
			}
			if (len == 0 || memchr(optarg, '/', len) != NULL)
				errx(1, "-a %s: use one file or directory name", optarg);
			if (len >= QUARK_FILE_ACCESS_NAME_MAX)
				errx(1, "-a %s: name too long (maximum %d bytes)",
				    optarg, QUARK_FILE_ACCESS_NAME_MAX - 1);
			access_names[naccess].name = optarg;
			access_names[naccess].len = len;
			access_names[naccess].role = role;
			naccess++;
			qa.flags |= QQ_FILE_ACCESS;
			break;
		}
		case 'B':
			qa.flags |= QQ_BYPASS;
			break;
		case 'b':
			qa.flags |= QQ_EBPF;
			break;
		case 'C':
			if (graph_cache != NULL)
				usage();
			graph_cache = fopen(optarg, "w");
			if (graph_cache == NULL)
				err(1, "fopen %s", optarg);
			break;
		case 'D':
			do_priv_drop = 1;
			break;
		case 'e':
			qa.flags |= QQ_ENTRY_LEADER;
			break;
		case 'E':
			print_event = print_ecs;
			break;
		case 'F':
			qa.flags |= QQ_FILE;
			break;
		case 'f':
			qa.flags |= QQ_FILE;
			qa.file_events = parse_file_events(optarg);
			break;
		case 'G':
			qa.flags |= QQ_GETPID;
			break;
		case 'g':
			qa.flags |= QQ_MIN_AGG;
			break;
		case 'H':
			qa.flags |= QQ_SHM;
			break;
		case 'h':
			if (isatty(STDOUT_FILENO))
				display_man();
			else
				usage();
			break;	/* NOTREACHED */
		case 'K':
			kube_config = optarg;
			break;
		case 'k':
			qa.flags |= QQ_KPROBE;
			break;
		case 'L':
			qa.flags |= QQ_MODULE_LOAD;
			break;
		case 'l':
			if (optarg == NULL)
				usage();
			qa.max_length = strtonum(optarg, 1, INTMAX_MAX,
			    &errstr);
			if (errstr != NULL)
				errx(1, "invalid max length: %s", errstr);
			lflag = 1;
			break;
		case 'm':
			if (optarg == NULL || graph_by_time != NULL ||
			    graph_by_pidtime != NULL)
				usage();
			maxnodes = strtonum(optarg, 1, 2000000, &errstr);
			if (errstr != NULL)
				errx(1, "invalid maxnodes: %s", errstr);
			/* open graphviz files before priv_drop */
			graph_by_time = fopen("quark_by_time.dot", "w");
			if (graph_by_time == NULL)
				err(1, "fopen");
			graph_by_pidtime = fopen("quark_by_pidtime.dot", "w");
			if (graph_by_pidtime == NULL)
				err(1, "fopen");
			break;
		case 'M':
			benchmark = 1;
			break;
		case 'N':
			qa.flags |= QQ_DNS;
			break;
		case 'n':
			qa.flags |= QQ_NOVA;
			break;
		case 'P':
			if (optarg == NULL)
				usage();
			filter_ppid = strtonum(optarg, 1, UINT32_MAX, &errstr);
			if (errstr != NULL)
				errx(1, "invalid ppid: %s", errstr);
			break;
		case 'p':
			qa.flags |= QQ_RELATIONS;
			break;
		case 'R':
			qa.flags |= QQ_MNTNS_PATHS;
			break;
		case 's':
			do_snap = 0;
			break;
		case 'S':
			qa.flags |= QQ_SOCK_CONN;
			break;
		case 'r': {
			FILE	*rule_in;
			char	 parse_error[1024];

			if (qa.ruleset != NULL)
				errx(1, "no multiple rulesets");
			if (optarg == NULL)
				usage();
			if (!strcmp(optarg, "-"))
				rule_in = stdin;
			else if ((rule_in = fopen(optarg, "r")) == NULL)
				err(1, "fopen %s", optarg);
			if ((qa.ruleset = calloc(1, sizeof(*qa.ruleset))) == NULL)
				err(1, "calloc");
			if (quark_ruleset_parse(qa.ruleset, rule_in,
			    parse_error, sizeof(parse_error)) == -1)
				errx(1, "can't parse rule file: %s",
				    parse_error);
			if (rule_in != stdin)
				fclose(rule_in);
			break;
		}
		case 'T':
			qa.flags |= QQ_PTRACE;
			break;
		case 'u':
			qa.flags |= QQ_MPROTECT;
			break;
		case 't':
			qa.flags |= QQ_THREAD_EVENTS;
			break;
		case 'v':
			quark_verbose++;
			break;
		case 'V':
			display_version();
			break;
		default:
			usage();
		}
	}

	if (benchmark) {
		if (clock_gettime(CLOCK_MONOTONIC, &bench_stamp) == -1)
			err(1, "clock_gettime");
		do_snap = 0;
	}

	if (qa.flags & QQ_BYPASS) {
		if (qa.flags &
		    (QQ_KPROBE|QQ_ENTRY_LEADER|QQ_MIN_AGG|QQ_THREAD_EVENTS) ||
		    graph_cache != NULL ||
		    maxnodes != -1 ||
		    lflag ||
		    filter_ppid ||
		    !do_snap)
			errx(1, "bypass(B) cannot be used with options: CegklmPst");
		qa.flags |= QQ_EBPF;
	}

	if ((qa.flags & (QQ_EBPF | QQ_KPROBE | QQ_NOVA)) == 0)
		qa.flags |= QQ_EBPF;
	if (naccess > 0 && !(qa.flags & QQ_EBPF))
		errx(1, "file access(a) needs the ebpf backend");

	bzero(&sigact, sizeof(sigact));
	sigact.sa_flags = SA_RESTART | SA_RESETHAND;
	sigact.sa_handler = &sigint_handler;
	if (sigaction(SIGINT, &sigact, NULL) == -1)
		err(1, "sigaction");

	if (kube_config != NULL) {
		qa.kubefd = quark_start_kube_talker(kube_config,
		    &kube_talker_pid);
		if (qa.kubefd == -1)
			err(1, "can't start quark-kube-talker");
	}
	if ((qq = calloc(1, sizeof(*qq))) == NULL)
		err(1, "calloc");
	if (quark_queue_open(qq, &qa) != 0)
		err(1, "quark_queue_open");

	if (quark_verbose)
		fprintf(stderr, "using %s for backend\n", fetch_backend(qq));

	/* Names and roles were checked before the queue was opened. */
	for (i = 0; i < naccess; i++) {
		char	 name[QUARK_FILE_ACCESS_NAME_MAX];

		memcpy(name, access_names[i].name, access_names[i].len);
		name[access_names[i].len] = 0;
		if (quark_queue_file_access_name_add(qq, name,
		    access_names[i].role) == -1)
			err(1, "-a %s", access_names[i].name);
	}

	/* From now on we will be nobody */
	if (do_priv_drop)
		priv_drop();

	/*
	 * Debug mode, let the tree grow to >= maxnodes and bail, without
	 * popping nodes
	 */
	while (!gotsigint && maxnodes != -1 && qq->length < maxnodes) {
		quark_queue_populate(qq);
		quark_queue_block(qq);
	}

	/*
	 * Should we print all processes learned through scraping
	 */
	if (do_snap) {
		struct quark_process_iter	 qi;
		struct quark_event		 fake_ev;

		bzero(&fake_ev, sizeof(fake_ev));
		quark_process_iter_init(&qi, qq);

		while ((fake_ev.process = quark_process_iter_next(&qi)) != NULL)
			print_event(qq, &fake_ev);
	}

	/*
	 * Normal mode, collect, pop and dump elements until we get a sigint
	 */
	while (!gotsigint && maxnodes == -1) {
		qev = quark_queue_get_event(qq);

		/* No events, just block */
		if (qev == NULL) {
			if (quark_queue_block(qq) == -1 && errno != EINTR)
				err(1, "quark_queue_block");
			continue;
		}

		/*
		 * Benchmark mode, don't dump to stdout, just print stats every second
		 */
		if (benchmark) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) == -1)
				err(1, "clock_gettime");

			if ((now.tv_sec - bench_stamp.tv_sec) >= 1) {
				dump_stats(qq);
				bench_stamp = now;
			}
			continue;
		}

		/*
		 * Filter out processes by parent pid if set
		 */
		if (filter_ppid &&
		    qev->process != NULL &&
		    (qev->process->flags & QUARK_F_PROC) &&
		    filter_ppid != qev->process->proc_ppid)
			continue;

		/*
		 * Finally print it to stdout
		 */
		print_event(qq, qev);
	}

	if (graph_by_pidtime != NULL && graph_by_time != NULL) {
		if (quark_dump_raw_event_graph(qq, graph_by_time,
		    graph_by_pidtime) == -1)
			warn("quark_dump_raw_event_graph");
		fclose(graph_by_time);
		fclose(graph_by_pidtime);
		graph_by_time = graph_by_pidtime = NULL;
	}
	if (graph_cache != NULL) {
		if (quark_dump_process_cache_graph(qq, graph_cache) == -1)
			warn("quark_dump_event_cache_graph");
		fclose(graph_cache);
		graph_cache = NULL;
	}

	dump_stats(qq);
	quark_queue_close(qq);
	if (qa.kubefd != -1)
		close(qa.kubefd);
	if (qa.ruleset != NULL) {
		quark_ruleset_clear(qa.ruleset);
		free(qa.ruleset);
	}
	free(qq);

	return (0);
}
