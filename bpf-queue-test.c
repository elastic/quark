// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2026 Elastic NV */

/*
 * Exercise the backend without opening a queue or loading BPF programs, and
 * inspect the BPF state of a queue that quark-test.c opened.
 */
#include <sys/stat.h>
#include <sys/syscall.h>

#include <assert.h>
#include <err.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

/* Keep the included backend's exported names separate from libquark. */
#define queue_ops_bpf test_queue_ops_bpf
#define bpf_queue_open test_bpf_queue_open
#define quark_get_bpf_probes test_quark_get_bpf_probes
#define quark_queue_trusted_pid_reset test_quark_queue_trusted_pid_reset
#define quark_queue_trusted_pid_add test_quark_queue_trusted_pid_add
#define quark_queue_file_access_name_reset test_quark_queue_file_access_name_reset
#define quark_queue_file_access_name_add test_quark_queue_file_access_name_add
#include "quark.h"
#include "quark-test.h"
#include "bpf_telemetry_retprobe.h"

static int test_num_possible_cpus(void);
static int test_map_lookup(const struct bpf_map *, const void *, size_t,
    void *, size_t, __u64);
static int test_retprobe_missed(const struct bpf_telemetry_retprobe *, uint64_t *);
static void test_log(int, int, const char *, int, const char *, ...);

#define libbpf_num_possible_cpus test_num_possible_cpus
#define bpf_map__lookup_elem test_map_lookup
#define bpf_telemetry_retprobe_missed test_retprobe_missed
#define qlog_func test_log
#include "bpf_queue.c"
#undef qlog_func
#undef bpf_telemetry_retprobe_missed
#undef bpf_map__lookup_elem
#undef libbpf_num_possible_cpus
#undef quark_queue_file_access_name_add
#undef quark_queue_file_access_name_reset
#undef quark_queue_trusted_pid_add
#undef quark_queue_trusted_pid_reset
#undef quark_get_bpf_probes
#undef bpf_queue_open
#undef queue_ops_bpf

/*
 * Return the ebpf_events_state_op enumerator name of any entry held in the
 * BPF state map for the calling thread, or NULL if none exist. State.h is BPF
 * only, so check the key size against the map and look up every enumerator in
 * ebpf_events_state_op from the object's BTF directly. This avoids
 * bpf_map__get_next_key() churn on busy hosts and valgrind 3.22's broken
 * BPF_MAP_GET_NEXT_KEY syscall check while still covering every existing and
 * future op.
 */
const char *
bpf_queue_test_state_present(struct quark_queue *qq)
{
	struct bpf_queue	*bqq = qq->queue_be;
	struct bpf_map		*map;
	const struct btf	*btf;
	const struct btf_type	*t;
	const struct btf_enum	*e;
	struct {
		u64	pid_tgid;
		u32	op;
	} __attribute__((packed))	 key;
	void			*value;
	size_t			 value_size;
	s32			 id;
	u32			 i;
	int			 r;

	map = bqq->probes->maps.elastic_ebpf_events_state;
	assert(bpf_map__key_size(map) == sizeof(key));

	btf = bpf_object__btf(bqq->probes->obj);
	assert(btf != NULL);
	id = btf__find_by_name_kind(btf, "ebpf_events_state_op",
	    BTF_KIND_ENUM);
	assert(id > 0);
	t = btf__type_by_id(btf, id);
	assert(btf_vlen(t) > 0);

	value_size = bpf_map__value_size(map);
	if ((value = malloc(value_size)) == NULL)
		err(1, "malloc");

	key.pid_tgid = ((u64)getpid() << 32) | (u32)syscall(SYS_gettid);
	e = btf_enum(t);
	for (i = 0; i < btf_vlen(t); i++, e++) {
		key.op = e->val;
		r = bpf_map__lookup_elem(map, &key, sizeof(key), value,
		    value_size, 0);
		if (r == -ENOENT)
			continue;
		if (r != 0) {
			free(value);
			errno = -r;
			err(1, "bpf_map__lookup_elem");
		}
		free(value);
		return (btf__name_by_offset(btf, e->name_off));
	}

	free(value);
	return (NULL);
}

enum stats_failure { STATS_OK, STATS_CPUS, STATS_MAP, STATS_SECOND_PROBE };
static enum stats_failure stats_failure;
static unsigned int stats_epoch, map_calls, missed_calls, warnings;
static char fake_map, fake_probes[2];

static int
test_num_possible_cpus(void)
{
	return (stats_failure == STATS_CPUS ? -EINVAL : 3);
}

static int
test_map_lookup(const struct bpf_map *map, const void *key, size_t key_size,
    void *value, size_t value_size, __u64 flags)
{
	struct ebpf_event_stats *cpus = value;
	unsigned int i;
	static const struct ebpf_event_stats values[3] = {
		{ .lost = (1ULL << 32) + 3, .sent = 101,
		  .bpf_state_lost = (2ULL << 32) + 5,
		  .bpf_metadata_lost = (3ULL << 32) + 7 },
		{ .lost = (4ULL << 32) + 11, .sent = 103,
		  .bpf_state_lost = (5ULL << 32) + 13,
		  .bpf_metadata_lost = (6ULL << 32) + 17 },
		{ .lost = (7ULL << 32) + 19, .sent = 107,
		  .bpf_state_lost = (8ULL << 32) + 23,
		  .bpf_metadata_lost = (9ULL << 32) + 29 },
	};

	map_calls++;
	assert(map == (struct bpf_map *)&fake_map);
	assert(key_size == sizeof(u32) && *(const u32 *)key == 0);
	assert(value_size == sizeof(values) && flags == 0);
	if (stats_failure == STATS_MAP)
		return (errno = EIO, -EIO);
	memcpy(cpus, values, sizeof(values));
	for (i = 0; i < nitems(values); i++) {
		cpus[i].lost += stats_epoch;
		cpus[i].bpf_state_lost += stats_epoch;
		cpus[i].bpf_metadata_lost += stats_epoch;
	}
	return (0);
}

static int
test_retprobe_missed(const struct bpf_telemetry_retprobe *probe, uint64_t *missed)
{
	unsigned int index = missed_calls++;

	assert(index < nitems(fake_probes));
	assert(probe == (const struct bpf_telemetry_retprobe *)&fake_probes[index]);
	if (stats_failure == STATS_SECOND_PROBE && index == 1)
		return (errno = EIO, -1);
	*missed = (index == 0 ? (10ULL << 32) + 31 : (11ULL << 32) + 37) +
	    stats_epoch;
	return (0);
}

static void
test_log(int level, int error, const char *function, int line,
    const char *format, ...)
{
	warnings++;
}

static void
test_bpf_wire(void)
{
	static const u32 validity[] = {
		0, QUARK_BPF_VALID_ATTR, QUARK_BPF_VALID_OBJECT,
		QUARK_BPF_VALID_ATTR | QUARK_BPF_VALID_OBJECT
	};
	struct ebpf_process_bpf_event wire;
	struct quark_queue qq;
	struct quark_bpf expected;
	struct raw_event *raw;
	const struct quark_event *event;
	size_t i;

	for (i = 0; i < nitems(validity); i++) {
		quark_queue_init_bare(&qq);
		bzero(&wire, sizeof(wire));
		wire.hdr.type = EBPF_EVENT_PROCESS_BPF;
		wire.hdr.ts = (1ULL << 40) + 101;
		wire.pids.start_time_ns = (2ULL << 40) + 103;
		wire.pids.tgid = 107;
		wire.pids.tid = 109;
		wire.ret = -(3LL << 40) - 113;
		wire.cmd = BPF_PROG_LOAD;
		wire.kind = QUARK_BPF_PROG;
		wire.id = 127;
		wire.valid = validity[i];
		wire.type = 131;
		wire.attach_type = 137;
		wire.flags = 139;
		wire.insn_cnt = 149;
		memcpy(wire.name, "0123456789ABCDEF", sizeof(wire.name));

		bzero(&expected, sizeof(expected));
		expected.start_time_ns = (2ULL << 40) + 103;
		expected.tgid = 107;
		expected.tid = 109;
		expected.ret = -(3LL << 40) - 113;
		expected.cmd = BPF_PROG_LOAD;
		expected.kind = QUARK_BPF_PROG;
		expected.id = 127;
		expected.valid = validity[i];
		expected.type = 131;
		expected.attach_type = 137;
		expected.flags = 139;
		expected.insn_cnt = 149;
		/* All 16 input bytes are nonzero; the public name must terminate. */
		memcpy(expected.name, "0123456789ABCDE", sizeof(expected.name));

		assert(bpf_ringbuf_cb(&qq, &wire, sizeof(wire)) == 0);
		assert(qq.length == 1);
		raw = RB_ROOT(&qq.raw_event_by_time);
		assert(raw != NULL && raw->type == RAW_BPF);
		assert(raw->pid == 107 && raw->time == (1ULL << 40) + 101);
		assert(!memcmp(&raw->bpf.quark_bpf, &expected, sizeof(expected)));
		event = quark_queue_get_event(&qq);
		assert(event != NULL && event->events == QUARK_EV_BPF);
		assert(event->process == NULL && event->time == (1ULL << 40) + 101);
		assert(!memcmp(&event->bpf, &expected, sizeof(expected)));
		assert(quark_queue_get_event(&qq) == NULL);
		quark_queue_close(&qq);
	}
}

static void
test_file_access_wire(void)
{
	static const struct {
		const char *path, *target, *cgroup;
	} cases[] = {
		{ "/watched/file", NULL, NULL },
		{ "/watched/link", "../target", NULL },
		{ "/watched/file", "", NULL },
		{ NULL, "../target", NULL },
		{ "", NULL, NULL },
		/* The file events carry a cgroup path, it must not drop this one. */
		{ "/watched/file", NULL, "/a.slice" },
	};
	static const u32 types[] = {
		EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH,
		EBPF_VL_FIELD_SYMLINK_TARGET_PATH,
		EBPF_VL_FIELD_PATH,
	};
	struct ebpf_file_access_event *wire;
	struct ebpf_varlen_field *field;
	struct quark_queue qq;
	struct raw_event *raw;
	const struct quark_event *event;
	const struct quark_file_access *access;
	const char *strings[nitems(types)];
	char buf[sizeof(*wire) + nitems(types) * sizeof(*field) +
	    sizeof("/watched/file") + sizeof("../target") + sizeof("/a.slice")];
	size_t i, j, len;
	u32 mode;

	for (i = 0; i < nitems(cases); i++) {
		quark_queue_init_bare(&qq);
		bzero(buf, sizeof(buf));
		wire = (struct ebpf_file_access_event *)buf;
		wire->hdr.type = EBPF_EVENT_FILE_ACCESS;
		wire->hdr.ts = (1ULL << 40) + 101;
		wire->pids.tgid = 107;
		wire->pids.tid = 109;
		wire->finfo.inode = (2ULL << 40) + 113;
		wire->finfo.size = (3ULL << 40) + 127;
		mode = cases[i].target && *cases[i].target ?
		    S_IFLNK | 0777 : S_IFREG | 0640;
		wire->finfo.mode = mode;
		wire->finfo.uid = 131;
		wire->finfo.gid = 137;
		wire->open_flags = O_RDWR | O_CREAT | O_APPEND;
		wire->fmode = 0x80000013U;
		/* Put the optional fields first to check traversal by field size. */
		strings[0] = cases[i].cgroup;
		strings[1] = cases[i].target;
		strings[2] = cases[i].path;
		len = 0;
		for (j = 0; j < nitems(strings); j++) {
			if (strings[j] == NULL)
				continue;
			field = (struct ebpf_varlen_field *)(wire->vl_fields.data + len);
			field->type = types[j];
			field->size = strlen(strings[j]) + 1;
			memcpy(field->data, strings[j], field->size);
			len += sizeof(*field) + field->size;
			wire->vl_fields.nfields++;
		}
		wire->vl_fields.size = len;
		warnings = 0;
		assert(bpf_ringbuf_cb(&qq, buf, sizeof(*wire) + len) == 0);
		/* The queue must own its strings after the ring buffer is reused. */
		memset(buf, 0xa5, sizeof(buf));
		if (cases[i].path == NULL || *cases[i].path == '\0') {
			assert(qq.length == 0 && warnings == 1);
			assert(quark_queue_get_event(&qq) == NULL);
			quark_queue_close(&qq);
			continue;
		}
		assert(qq.length == 1 && warnings == 0);
		raw = RB_ROOT(&qq.raw_event_by_time);
		assert(raw != NULL && raw->type == RAW_FILE_ACCESS);
		event = quark_queue_get_event(&qq);
		assert(event != NULL && event->events == QUARK_EV_FILE_ACCESS);
		assert(event->process == NULL && event->time == (1ULL << 40) + 101);
		access = event->file_access;
		assert(access != NULL && access->pid == 107);
		assert(access->inode == (2ULL << 40) + 113);
		assert(access->size == (3ULL << 40) + 127 && access->mode == mode);
		assert(access->uid == 131 && access->gid == 137);
		assert(access->open_flags == (O_RDWR | O_CREAT | O_APPEND));
		assert(access->fmode == 0x80000013U);
		assert(!strcmp(access->path, cases[i].path));
		if (cases[i].target != NULL && *cases[i].target != '\0')
			assert(access->sym_target != NULL &&
			    !strcmp(access->sym_target, cases[i].target));
		else
			assert(access->sym_target == NULL);
		assert(quark_queue_get_event(&qq) == NULL);
		quark_queue_close(&qq);
	}
}

/*
 * End the allocation at the last field so Memcheck catches a string scan
 * past it. Only the path and symlink target are strings in this converter.
 */
static void
test_file_access_last_field(void)
{
	static const struct {
		enum ebpf_varlen_field_type type;
		u32 size;
		int accepted;
	} cases[] = {
		{ EBPF_VL_FIELD_PIDS_SS_CGROUP_PATH, 0, 1 },
		{ EBPF_VL_FIELD_TTY_OUT, 4, 0 },
		{ EBPF_VL_FIELD_SYMLINK_TARGET_PATH, 4, 0 },
	};
	static const char path[] = "/watched/file";
	struct ebpf_file_access_event *wire;
	struct ebpf_varlen_field *field;
	struct quark_queue qq;
	size_t i, len;

	for (i = 0; i < nitems(cases); i++) {
		quark_queue_init_bare(&qq);
		len = 2 * sizeof(*field) + sizeof(path) + cases[i].size;
		wire = calloc(1, sizeof(*wire) + len);
		assert(wire != NULL);
		wire->hdr.type = EBPF_EVENT_FILE_ACCESS;
		wire->pids.tgid = 107;
		wire->vl_fields.nfields = 2;
		wire->vl_fields.size = len;
		field = (struct ebpf_varlen_field *)wire->vl_fields.data;
		field->type = EBPF_VL_FIELD_PATH;
		field->size = sizeof(path);
		memcpy(field->data, path, sizeof(path));
		field = (struct ebpf_varlen_field *)(field->data + sizeof(path));
		field->type = cases[i].type;
		field->size = cases[i].size;
		memset(field->data, 'x', field->size);

		warnings = 0;
		assert(bpf_ringbuf_cb(&qq, wire, sizeof(*wire) + len) == 0);
		free(wire);
		assert(qq.length == cases[i].accepted);
		assert(warnings == !cases[i].accepted);
		quark_queue_close(&qq);
	}
}

static void
test_stats_totals(const struct quark_queue_stats *stats, unsigned int epoch)
{
	assert(stats->lost == (12ULL << 32) + 33 + 3 * epoch);
	assert(stats->bpf_state_lost == (15ULL << 32) + 41 + 3 * epoch);
	assert(stats->bpf_metadata_lost == (18ULL << 32) + 53 + 3 * epoch);
	/* Backend refreshes must not alter the queue's own counters. */
	assert(stats->insertions == 151 && stats->removals == 157);
}

static void
test_stats_refresh(struct quark_queue *qq, struct quark_queue_stats *stats,
    enum stats_failure failure)
{
	stats_failure = failure;
	map_calls = missed_calls = warnings = 0;
	quark_queue_get_stats(qq, stats);
	assert(map_calls == (failure == STATS_CPUS ? 0 : 1));
	assert(warnings == (failure == STATS_OK ? 0 : 1));
}

static void
test_bpf_stats(void)
{
	struct bpf_probes probes = {0};
	struct bpf_queue backend = {0};
	struct quark_queue qq;
	struct quark_queue_stats stats;
	u64 previous_missed;
	unsigned int failure, previous_epoch;

	bzero(&qq, sizeof(qq));
	probes.maps.ringbuf_stats = (struct bpf_map *)&fake_map;
	backend.probes = &probes;
	backend.bpf_boundary_count = 2;
	backend.bpf_return[0] = (struct bpf_telemetry_retprobe *)&fake_probes[0];
	backend.bpf_return[1] = (struct bpf_telemetry_retprobe *)&fake_probes[1];
	qq.queue_be = &backend;
	qq.queue_ops = &test_queue_ops_bpf;
	qq.stats.insertions = 151;
	qq.stats.removals = 157;
	stats_epoch = 0;
	for (failure = STATS_CPUS; failure <= STATS_SECOND_PROBE; failure++) {
		test_stats_refresh(&qq, &stats, STATS_OK);
		test_stats_totals(&stats, stats_epoch);
		assert(missed_calls == 2 && stats.bpf_retprobe_stats_valid);
		assert(stats.bpf_retprobe_missed == (21ULL << 32) + 68 + 2 * stats_epoch);
		previous_missed = stats.bpf_retprobe_missed;
		previous_epoch = stats_epoch++;

		test_stats_refresh(&qq, &stats, failure);
		assert(missed_calls == 2);
		if (failure == STATS_SECOND_PROBE) {
			assert(!stats.bpf_retprobe_stats_valid);
			assert(stats.bpf_retprobe_missed == previous_missed);
		} else {
			/* Map/CPU failures do not invalidate a fresh tracefs read. */
			assert(stats.bpf_retprobe_stats_valid);
			assert(stats.bpf_retprobe_missed ==
			    (21ULL << 32) + 68 + 2 * stats_epoch);
		}
		test_stats_totals(&stats,
		    failure == STATS_SECOND_PROBE ? stats_epoch : previous_epoch);

		stats_epoch++;
		test_stats_refresh(&qq, &stats, STATS_OK);
		test_stats_totals(&stats, stats_epoch);
		assert(missed_calls == 2 && stats.bpf_retprobe_stats_valid);
		assert(stats.bpf_retprobe_missed == (21ULL << 32) + 68 + 2 * stats_epoch);
	}
	backend.bpf_boundary_count = 0;
	test_stats_refresh(&qq, &stats, STATS_OK);
	test_stats_totals(&stats, stats_epoch);
	assert(missed_calls == 0 && !stats.bpf_retprobe_stats_valid);
	assert(stats.bpf_retprobe_missed == 0);
}

int
t_bpf_queue(const struct test *t, struct quark_queue_attr *qa)
{
	test_bpf_wire();
	test_file_access_wire();
	test_file_access_last_field();
	test_bpf_stats();
	return (0);
}
