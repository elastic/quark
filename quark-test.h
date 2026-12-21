/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Elastic NV */

#ifndef QUARK_TEST_H
#define QUARK_TEST_H

struct test;
struct quark_queue;
struct quark_queue_attr;

int t_bpf_call_stack(const struct test *, struct quark_queue_attr *);
int t_bpf_telemetry(const struct test *, struct quark_queue_attr *);
int t_bpf_telemetry_retprobe(const struct test *, struct quark_queue_attr *);
int t_bpf_queue(const struct test *, struct quark_queue_attr *);
int t_bpf_trust_change(const struct test *, struct quark_queue_attr *);
const char *bpf_queue_test_state_present(struct quark_queue *);
int bpf_queue_test_uses_retprobes(struct quark_queue *);

#endif
