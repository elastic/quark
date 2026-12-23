/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Elastic NV */

#ifndef QUARK_TEST_H
#define QUARK_TEST_H

#include <unistd.h>

#include "compat.h"

#define msleep(_x)	usleep((uint64_t)_x * 1000ULL)

struct test;
struct quark_event;
struct quark_process;
struct quark_queue;
struct quark_queue_attr;
struct quark_ruleset;

int t_bpf_call_stack(const struct test *, struct quark_queue_attr *);
int t_bpf_telemetry(const struct test *, struct quark_queue_attr *);
int t_bpf_telemetry_retprobe(const struct test *, struct quark_queue_attr *);
int t_bpf_queue(const struct test *, struct quark_queue_attr *);
const char *bpf_queue_test_state_present(struct quark_queue *);

/* quark-test.c */
pid_t fork_exec_nop1(int, uid_t);
pid_t fork_exec_nop(void);
const struct quark_event *drain_for_pid(struct quark_queue *, pid_t);
const struct quark_event *drain_any(struct quark_queue *);
int ruleset_from_string1(struct quark_ruleset *, char *, char *, size_t);
void ruleset_from_string(struct quark_ruleset *, char *);
struct quark_process *test_process_event(struct quark_queue *, u32,
    const char *);

/* ruleset-test.c */
int t_nova_ruleset_validation(const struct test *, struct quark_queue_attr *);
int t_nova_rule_sid(const struct test *, struct quark_queue_attr *);
int t_rule_fields(const struct test *, struct quark_queue_attr *);
int t_rule_path(const struct test *, struct quark_queue_attr *);
int t_rule_exec_change(const struct test *, struct quark_queue_attr *);
int t_rule_path2(const struct test *, struct quark_queue_attr *);
int t_rule_drop_batch(const struct test *, struct quark_queue_attr *);
int t_rule_drop_all(const struct test *, struct quark_queue_attr *);
int t_rule_poison(const struct test *, struct quark_queue_attr *);
int t_rule_poison_existing(const struct test *, struct quark_queue_attr *);
int t_rule_id(const struct test *, struct quark_queue_attr *);
int t_rule_parser(const struct test *, struct quark_queue_attr *);
int t_rule_values(const struct test *, struct quark_queue_attr *);
int t_rule_tag(const struct test *, struct quark_queue_attr *);
int t_rule_tag_delivery(const struct test *, struct quark_queue_attr *);
int t_rule_tag_api(const struct test *, struct quark_queue_attr *);
int t_rule_scope(const struct test *, struct quark_queue_attr *);
int t_rule_container_kprobe(const struct test *, struct quark_queue_attr *);
int t_rule_pod_name(const struct test *, struct quark_queue_attr *);
int t_rule_pod_namespace(const struct test *, struct quark_queue_attr *);
int t_rule_container_image(const struct test *, struct quark_queue_attr *);
int t_rule_container_image_parts(const struct test *,
    struct quark_queue_attr *);
int t_rule_process_operation(const struct test *, struct quark_queue_attr *);
int t_rule_process_events(const struct test *, struct quark_queue_attr *);
int t_rule_process_comm(const struct test *, struct quark_queue_attr *);
int t_rule_process_name(const struct test *, struct quark_queue_attr *);
int t_rule_process_name_deleted(const struct test *,
    struct quark_queue_attr *);
int t_rule_process_interactive(const struct test *,
    struct quark_queue_attr *);
int t_rule_process_tty(const struct test *, struct quark_queue_attr *);
int t_rule_file(const struct test *, struct quark_queue_attr *);
int t_rule_file_target(const struct test *, struct quark_queue_attr *);
int t_rule_file_action(const struct test *, struct quark_queue_attr *);
int t_rule_file_events(const struct test *, struct quark_queue_attr *);
int t_rule_file_ops(const struct test *, struct quark_queue_attr *);

#endif
