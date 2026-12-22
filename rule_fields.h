/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Elastic NV */

#ifndef _RULE_FIELDS_H_
#define _RULE_FIELDS_H_

/*
 * The fields of a rule, one entry per QUARK_RF_* code, see rule_field_defs[]
 * in ruleset.c. Included after quark.h.
 */

/*
 * What a field takes, and the member of struct quark_rule_field that holds
 * it, so that the code shared by the fields never has to guess
 */
enum rule_field_kind {
	RFK_NONE,	/* no value, the field is the whole condition */
	RFK_PID,	/* a number in pid, 0 is no process */
	RFK_ID,		/* a number in id */
	RFK_WORD,	/* one of the words of the field, its value in id */
	RFK_WILD,	/* text in wild, one * is a wildcard, see wild_init() */
	RFK_TEXT,	/* text in text, matched whole, see text_init() */
	RFK_POISON,	/* a poison tag in poison_tag, never 0 */
	RFK_COMM,	/* text in comm, matched whole */
};

/*
 * A word that an RFK_WORD field takes, its value, and the file event
 * classes of which the queue must collect one for the word to match, see
 * rule_check_file_events()
 */
struct rule_field_word {
	const char	*word;
	u32		 value;
	int		 fe;		/* QQ_FE_*, 0 if it needs none */
};

struct rule_field_def {
	u64				 code;	/* QUARK_RF_* */
	const char			*name;	/* in the rule language */
	enum rule_field_kind		 kind;
	u_int				 flags;	/* RFF_* */
	const struct rule_field_word	*words;	/* RFK_WORD, up to NULL */
};

#define RFF_KPROBE	0x01	/* the kprobe backend takes it at queue open */
#define RFF_NOVA	0x02	/* the nova backend takes it at queue open */
#define RFF_API		0x04	/* only the C API has it, name is its code */
#define RFF_COMM	0x08	/* RFK_WILD, a task name, see RULE_COMM_MAX */
/*
 * file.path and file.exec_change are older than RFF_FILE and have no flag:
 * a rule with file.path or file.exec_change still loads without QQ_FILE,
 * and never matches.
 */
#define RFF_FILE	0x10	/* the EBPF backend needs QQ_FILE for it */

/* The bytes of a task name, without the NUL, as in quark_process{} */
#define RULE_COMM_MAX	(sizeof(((struct quark_process *)NULL)->comm) - 1)

/* ruleset.c, the table ends with code 0 */
extern const struct rule_field_def	 rule_field_defs[];
const struct rule_field_def		*rule_field_def_by_code(u64);
const struct rule_field_def		*rule_field_def_by_name(const char *);
int					 rule_field_text_fits(
					     const struct rule_field_def *,
					     const char *);
int					 rule_check_file_events(
					     const struct quark_ruleset *, int);

#endif /* _RULE_FIELDS_H_ */
