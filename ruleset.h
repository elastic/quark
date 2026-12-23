/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Elastic NV */

#ifndef _RULESET_H_
#define _RULESET_H_

/*
 * Rule engine, see ruleset.c and the grammar in parse.y. Included by
 * quark.h, after compat.h and nova.h, never directly.
 */

struct quark_event;

/*
 * Tags are set by tag blocks, one fixed bit of quark_event.tags per tag
 * name, the same in every ruleset. quark_tag_name() gives the name.
 */
#define QUARK_TAG_LOG		(1ULL << 0)
#define QUARK_TAG_ALERT		(1ULL << 1)

/* The values of file.action, see quark-ruleset(5) */
#define QUARK_FILE_ACTION_CREATE	(1 << 0)
#define QUARK_FILE_ACTION_DELETE	(1 << 1)
#define QUARK_FILE_ACTION_MODIFY	(1 << 2)
#define QUARK_FILE_ACTION_EXEC_CREATE	(1 << 3)
#define QUARK_FILE_ACTION_EXEC_MODIFY	(1 << 4)

/*
 * post points into pre
 */
struct quark_wild {
	char	*pre;		/* user input, like foo*bar */
	size_t	 pre_len;
	char	*post;
	size_t	 post_len;
};

/*
 * Rule Field. QUARK_RF_PROCESS_COMM and QUARK_RF_PROCESS_NAME take text in
 * wild.pre, where one * is a wildcard, copied when the rule takes it. A
 * QUARK_RF_PROCESS_COMM value with more than 15 bytes besides the * fails
 * with EINVAL, a task name is never longer. QUARK_RF_PROCESS_OPERATION
 * takes one of QUARK_EV_FORK, QUARK_EV_EXEC and QUARK_EV_EXIT in id,
 * QUARK_RF_PROCESS_INTERACTIVE 1 or 0.
 * QUARK_RF_FILE_OLD_PATH and QUARK_RF_FILE_TARGET also take text in
 * wild.pre, where one * is a wildcard.
 * QUARK_RF_FILE_OPERATION takes one QUARK_FILE_OP_* bit in id,
 * QUARK_RF_FILE_CHANGE one QUARK_FILE_CH_* bit other than
 * QUARK_FILE_CH_XATTRS, QUARK_RF_FILE_EXECUTABLE 1 or 0, QUARK_RF_FILE_TYPE
 * S_IFREG, S_IFDIR or S_IFLNK, QUARK_RF_FILE_ACTION one
 * QUARK_FILE_ACTION_* value.
 */
struct quark_rule_field {
	u64		 code;
	union {
		u32			 pid;
		u64			 poison_tag;
		struct quark_wild	 wild;
		u32			 id;
		char			 comm[16];
	};
};

/*
 * Rule Condition, one field with one or more values. It matches when one
 * of the values matches. Each value has the same code.
 */
struct quark_rule_cond {
	u64			 code;		/* QUARK_RF_* */
	struct quark_rule_field	*values;	/* ORed */
	size_t			 n_values;	/* at least one */
};

struct quark_rule {
	struct quark_rule_cond	*conds;		/* conditions that must match */
	size_t			 n_conds;	/* number of conditions */
	int			 action;	/* QUARK_RA_* */
	u64			 poison_tag;	/* tag used for SETTING poison */
	u64			 evals;		/* counter */
	u64			 hits;		/* counter */
	u64			 tags;		/* TAG, EXCEPT: the bit of the block */
	u_int			 number;	/* starting from 0 */
	u_int			 skip_to;	/* TAG, EXCEPT: first rule after the block */
};

struct quark_ruleset {
	struct quark_rule	*rules;
	size_t			 n_rules;
	/* The tag block being built, see quark_ruleset_tag_begin() */
	int			 block_open;
	int			 block_has_on;
	size_t			 block_start;
	u64			 block_tag;
};

struct quark_parser_ctx {
	struct quark_ruleset	 *ruleset;		/* parser output */
	struct quark_rule	 *cur_rule;		/* current rule we're processing */
	FILE			 *in;			/* input file */
	char			**allocs;		/* arena for parser allocations */
	size_t			  n_allocs;		/* size of the arena */
	const char		**strs;			/* values of the current field */
	size_t			  n_strs;		/* number of values */
	int			  field_text;		/* field takes text */
	int			  sentnl;		/* if we sent nl uppon EOF */
	int			  nlpending;		/* a sent nl ended the line */
	u_long			  lineno;		/* line number */
	u_long			  colno;		/* column number */
	int			  error;		/* if the parser errored out */
	char			  errorbuf[1024];	/* the parser error */
};

/* ruleset.c */
void			 quark_ruleset_init(struct quark_ruleset *);
void			 quark_ruleset_clear(struct quark_ruleset *);
int			 quark_ruleset_parse(struct quark_ruleset *, FILE *,
			     char *, size_t);
struct quark_rule	*quark_ruleset_append_rule(struct quark_ruleset *,
			     int, u64);
int			 quark_rule_match_field(struct quark_rule *,
			     struct quark_rule_field);
int			 quark_rule_match_field_list(struct quark_rule *,
			     const struct quark_rule_field *, size_t);
struct quark_rule	*quark_ruleset_match(struct quark_ruleset *,
			     struct quark_event *);
int			 quark_ruleset_tag_begin(struct quark_ruleset *,
			     const char *);
int			 quark_ruleset_tag_end(struct quark_ruleset *);
const char		*quark_tag_name(u64);

#endif /* _RULESET_H_ */
