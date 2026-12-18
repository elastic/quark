// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2026 Elastic NV */

%{

#include <sys/types.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "quark.h"
#include "rule_fields.h"

/*
 * The value of a token or of a rule. The lexer sets fd only for FIELD and
 * FLAG, any other token keeps the fd of the last of those, NULL before the
 * first, so fd means something only in FIELD, FLAG and the rules of a
 * field: valuefield, field, match and matchlist.
 */
typedef struct {
	union {
		struct {
			int code;
			u64 poison_tag;
		} action;
		u64	num_u64;
		struct {
			const char			*str;
			const struct rule_field_def	*fd;
		};
	};
} quark_yystype;
#define QUARK_STYPE quark_yystype

void	quark_error(struct quark_parser_ctx *, const struct rule_field_def **,
	    const char *);
int	quark_lex(YYSTYPE *, struct quark_parser_ctx *,
	    const struct rule_field_def **);
static void	parse_error(struct quark_parser_ctx *, const char *, ...)
		    __attribute__((format(printf, 2, 3)));
static int	push_value(struct quark_parser_ctx *, const char *);
static int	add_values(struct quark_parser_ctx *,
		    const struct rule_field_def *);
static int	is_text_field(const struct rule_field_def *);
static int	is_wild_field(const struct rule_field_def *);

#define ABORT(_fmt, ...) do {				\
	parse_error(ctx, _fmt, ##__VA_ARGS__);		\
	YYABORT;					\
} while (0)

%}

%expect 0
%define api.pure
%define api.prefix {quark_}
%define parse.error verbose
/* lookahead is the field of the last token read, see quark_error() */
%parse-param {struct quark_parser_ctx *ctx}
%parse-param {const struct rule_field_def **lookahead}
%lex-param {struct quark_parser_ctx *ctx}
%lex-param {const struct rule_field_def **lookahead}
%initial-action {
	bzero(&$$, sizeof($$));
}

%token PASS DROP POISON ON ANY STRING TAG EXCEPT
/*
 * The name of a field in rule_field_defs[]: FLAG if it takes no value,
 * FIELD else, fd is the field. poison is also an action, so it is POISON.
 */
%token FIELD FLAG

%%
grammar:	/* empty  */
		| grammar '\n'
		| grammar rule '\n'
		| grammar block '\n'
		| error { YYABORT; }
		;

rule:		action {
			ctx->cur_rule = quark_ruleset_append_rule(ctx->ruleset,
			    $1.action.code, $1.action.poison_tag);
			if (ctx->cur_rule == NULL)
				ABORT("can't add rule: %s", strerror(errno));
		} ON matchbody {
			ctx->cur_rule = NULL;
		} ;

/*
 * tag <name> {
 *	except on <fields>
 *	on <fields>|any
 * }
 * One line each, the except lines first, see quark_ruleset_match().
 */
block:		TAG STRING '{' {
			if (quark_ruleset_tag_begin(ctx->ruleset, $2.str) == -1)
				ABORT("bad tag name: %s, only log and "
				    "alert are supported", $2.str);
		} blocklines '}' {
			if (quark_ruleset_tag_end(ctx->ruleset) == -1)
				ABORT("tag block without an on line");
		} ;

blocklines:	/* empty */
		| blocklines '\n'
		| blocklines blockline '\n'
		;

blockline:	EXCEPT ON {
			ctx->cur_rule = quark_ruleset_append_rule(ctx->ruleset,
			    QUARK_RA_EXCEPT, 0);
			if (ctx->cur_rule == NULL) {
				if (errno == EINVAL)
					ABORT("except on must come before on");
				ABORT("can't add rule: %s", strerror(errno));
			}
		} matchlist {
			ctx->cur_rule = NULL;
		} | ON {
			ctx->cur_rule = quark_ruleset_append_rule(ctx->ruleset,
			    QUARK_RA_TAG, 0);
			if (ctx->cur_rule == NULL)
				ABORT("can't add rule: %s", strerror(errno));
		} matchbody {
			ctx->cur_rule = NULL;
		} ;

action:		PASS {
			$$.action.code = QUARK_RA_PASS;
			$$.action.poison_tag = 0;
		} | DROP {
			$$.action.code = QUARK_RA_DROP;
			$$.action.poison_tag = 0;
		} | POISON num_u64 {
			$$.action.code = QUARK_RA_POISON;
			$$.action.poison_tag = $2.num_u64;
		} ;


matchbody:	matchlist
		| ANY
		;

/*
 * A word after a whole match is a second value of its field, or a value
 * after a field that takes none, as file.exec_change. It is caught here and
 * not in match, so the reduction of a match needs no lookahead and the
 * values are checked at their own line and column. fd is the last field.
 */
matchlist:	match
		| matchlist match {
			$$.fd = $2.fd;
		} | matchlist stray {
			if ($1.fd->kind == RFK_NONE)
				ABORT("unexpected value %s, %s takes no value",
				    $2.str, $1.fd->name);
			ABORT("unexpected value %s, a field takes one value "
			    "or a { } list", $2.str);
		} ;

match:		FLAG {
			struct quark_rule_field rf;

			if (ctx->cur_rule == NULL)
				ABORT("parser bug, cur_rule is NULL");
			bzero(&rf, sizeof(rf));
			rf.code = $1.fd->code;
			if (quark_rule_match_field(ctx->cur_rule, rf) != 0)
				ABORT("can't add match field");
			$$.fd = $1.fd;
		} | field values {
			if (ctx->cur_rule == NULL)
				ABORT("parser bug, cur_rule is NULL");
			if (add_values(ctx, $1.fd) == -1)
				YYABORT;
			$$.fd = $1.fd;
		} | field '\n' {
			/*
			 * Too many tokens can start a value for bison to list
			 * them, so say what is wrong in the common mistakes.
			 * Quoting only helps a field that takes text.
			 */
			ABORT("missing value");
		} | field '}' {
			ABORT("missing value");
		} | field fieldname {
			if (is_text_field($1.fd))
				ABORT("missing value before %s, quote it to "
				    "use it as a value", $2.str);
			ABORT("missing value before %s", $2.str);
		} | field ANY {
			/*
			 * The user means "any value of this field", and how
			 * to say that depends on the field. A field with a
			 * wildcard takes "*"; any other field is left out of
			 * the rule, and a text field can quote any to match
			 * the word. Only poison has no such form: a rule
			 * without it also matches untagged processes.
			 */
			if (is_wild_field($1.fd))
				ABORT("any matches every event only after on, "
				    "use * to match every value, or quote it");
			if ($1.fd->kind == RFK_POISON)
				ABORT("any matches every event only after on, "
				    "poison takes a tag number or a { } list "
				    "of them");
			/*
			 * "except on" takes no any and needs a condition.
			 * Removing the line is no repair: an "except" line
			 * that matches every event suppresses the tag of
			 * the block, without it every event gets the tag.
			 */
			if (ctx->cur_rule != NULL &&
			    ctx->cur_rule->action == QUARK_RA_EXCEPT) {
				if (is_text_field($1.fd))
					ABORT("any matches every event only "
					    "after on, except on needs a "
					    "condition, leave the field out "
					    "only if another one remains, or "
					    "quote it to match the word any");
				ABORT("any matches every event only after on, "
				    "except on needs a condition, leave the "
				    "field out only if another one remains");
			}
			if (is_text_field($1.fd))
				ABORT("any matches every event only after on, "
				    "leave the field out to match every value, "
				    "write on any if it is the only field, or "
				    "quote it to match the word any");
			ABORT("any matches every event only after on, leave "
			    "the field out to match every value, or write "
			    "on any if it is the only field");
		} ;

/* The field whose values follow, for the errors in a list */
field:		valuefield {
			ctx->field_code = $1.fd->code;
			$$ = $1;
		} ;

valuefield:	FIELD
		| POISON {
			/* The table has poison, t_rule_fields() checks it */
			$$.fd = rule_field_def_by_code(QUARK_RF_POISON);
		} ;

/* One value, or a list of values that may span lines */
values:		value
		| '{' optnl valuelist optnl '}'
		| '{' optnl '}' {
			ABORT("empty list");
		} ;

valuelist:	listvalue
		| valuelist optnl listvalue
		;

/*
 * A field name or any in a list is a value that needs quotes, or the
 * list lacks its }. A field name is then the next field of this rule, as
 * in "{ 1 process.uid 0 }", and the } goes before it, or a field of the
 * next rule, and the } goes before that rule: "drop on } process.exe"
 * would put drop and on into the list and merge the two rules. The
 * parser can't tell, so the error names both, each with its condition.
 * any only starts a rule, as in "on any": in a list it is a value that
 * needs quotes, or the list lacks its } and any belongs to the next
 * rule. The list may also be closed already, as in "{ 1 any }", so the
 * missing } is only a condition. Quoting only helps a field that takes
 * text.
 */
listvalue:	value
		| fieldname {
			if (is_text_field(rule_field_def_by_code(
			    ctx->field_code)))
				ABORT("%s is a field name, end the list with "
				    "} before it if it belongs to this rule, "
				    "else before the next rule, or quote it to "
				    "use it as a value", $1.str);
			ABORT("%s is a field name, end the list with } before "
			    "it if it belongs to this rule, else before the "
			    "next rule", $1.str);
		} | ANY {
			if (is_text_field(rule_field_def_by_code(
			    ctx->field_code)))
				ABORT("any is not a value in a list, quote "
				    "it to match the word any, or if the list "
				    "lacks its }, end it before the next rule");
			ABORT("any is not a value in a list, if the list lacks "
			    "its }, end it before the next rule");
		} ;

value:		word {
			if (push_value(ctx, $1.str) == -1)
				ABORT("%s", strerror(errno));
		} ;

/*
 * A value is one word, a field takes exactly one value or a braced list,
 * so a word of the language in a value position is just a value. The
 * lexer sets str for keywords too. A field name, poison included, is not
 * a value unless quoted, else a forgotten value reads the next field name
 * as the value, as in "pod.name file.exec_change". any is not a value
 * unless quoted either, since "process.exe any" reads as every program but
 * would match only the one named any.
 */
word:		STRING
		| PASS
		| DROP
		| ON
		| TAG
		| EXCEPT
		;

/* None of these starts a field, so after a match it is a stray value */
stray:		word
		| ANY
		;

fieldname:	POISON
		| FIELD
		| FLAG
		;

optnl:		/* empty */
		| optnl '\n'
		;

num_u64:	STRING {
			if (strtou64(&$$.num_u64, $1.str, 10) == -1)
				ABORT("bad number: %s", $1.str);
		} ;

%%
#undef ABORT

/*
 * Keep the first error, with the line and column that the lexer is at. The
 * parser stops at it, see ABORT.
 */
static void
parse_error(struct quark_parser_ctx *ctx, const char *fmt, ...)
{
	va_list va;
	char	fmtbuf[1024];

	if (ctx->error)
		return;

	ctx->error = 1;

	va_start(va, fmt);
	snprintf(fmtbuf, sizeof(fmtbuf),
	    "quark_parse: %s at line %lu column %lu", fmt,
	    ctx->lineno + 1, ctx->colno + 1);
	vsnprintf(ctx->errorbuf, sizeof(ctx->errorbuf), fmtbuf, va);
	va_end(va);
}

/* If a token name in a message of bison is one that a field name reads as */
static int
is_field_token(const char *name, size_t len)
{
	return ((len == strlen("FIELD") && !strncmp(name, "FIELD", len)) ||
	    (len == strlen("FLAG") && !strncmp(name, "FLAG", len)));
}

/* If a list of token names of bison, as in "ON or FIELD", has a field */
static int
lists_field(const char *list)
{
	const char	*next;
	size_t		 len;

	for (;;) {
		if ((next = strstr(list, " or ")) != NULL)
			len = next - list;
		else
			len = strlen(list);
		if (is_field_token(list, len))
			return (1);
		if (next == NULL)
			return (0);
		list = next + strlen(" or ");
	}
}

/*
 * The syntax errors of bison, which name tokens, as in "syntax error,
 * unexpected FIELD, expecting ON". Every field name reads as FIELD or FLAG,
 * so name the field read instead, in capitals with _ for each dot, as in
 * PROCESS_PID for process.pid. Leave out a list of expected tokens that
 * has a field: a field there stands for any of them, too many to list.
 */
void
quark_error(struct quark_parser_ctx *ctx,
    const struct rule_field_def **lookahead, const char *msg)
{
	static const char	 unexpected[] = "syntax error, unexpected ";
	static const char	 expecting[] = ", expecting ";
	const char		*token, *list, *p;
	char			 buf[sizeof(ctx->errorbuf)];
	size_t			 len, token_len;

	if (strncmp(msg, unexpected, strlen(unexpected)) != 0) {
		parse_error(ctx, "%s", msg);
		return;
	}
	token = msg + strlen(unexpected);
	if ((list = strstr(token, expecting)) != NULL)
		token_len = list - token;
	else
		token_len = strlen(token);

	len = strlcpy(buf, unexpected, sizeof(buf));
	if (is_field_token(token, token_len) && *lookahead != NULL) {
		for (p = (*lookahead)->name; *p != 0 &&
		    len < sizeof(buf) - 1; p++)
			buf[len++] = *p == '.' ? '_' :
			    toupper((unsigned char)*p);
		buf[len] = 0;
	} else
		snprintf(buf + len, sizeof(buf) - len, "%.*s", (int)token_len,
		    token);
	if (list != NULL && !lists_field(list + strlen(expecting)))
		strlcat(buf, list, sizeof(buf));

	parse_error(ctx, "%s", buf);
}

/*
 * Collect one value of the current field, the string is in the arena or
 * is a static keyword string
 */
static int
push_value(struct quark_parser_ctx *ctx, const char *str)
{
	const char **new_strs;

	new_strs = reallocarray(ctx->strs, ctx->n_strs + 1,
	    sizeof(*ctx->strs));
	if (new_strs == NULL)
		return (-1);
	ctx->strs = new_strs;
	ctx->strs[ctx->n_strs++] = str;

	return (0);
}

/* A number for RFK_PID and RFK_ID */
static int
u32_from_string(struct quark_parser_ctx *ctx, const char *str, u32 *n)
{
	const char	*errstr;

	*n = strtonum(str, 0, UINT32_MAX, &errstr);
	if (errstr != NULL) {
		parse_error(ctx, "bad number: %s: %s", str, errstr);
		return (-1);
	}

	return (0);
}

/* Convert one string to a value of the field */
static int
value_from_string(struct quark_parser_ctx *ctx,
    const struct rule_field_def *fd, const char *str,
    struct quark_rule_field *rf)
{
	const struct rule_field_word	*w;
	char				 what[64], *p;

	bzero(rf, sizeof(*rf));
	rf->code = fd->code;
	/* The field with a space for each dot, as in event scope */
	strlcpy(what, fd->name, sizeof(what));
	for (p = what; *p != 0; p++) {
		if (*p == '.')
			*p = ' ';
	}

	switch (fd->kind) {
	case RFK_PID:
		return (u32_from_string(ctx, str, &rf->pid));
	case RFK_ID:
		return (u32_from_string(ctx, str, &rf->id));
	case RFK_WORD:
		for (w = fd->words; w->word != NULL; w++) {
			if (!strcmp(str, w->word)) {
				rf->id = w->value;
				return (0);
			}
		}
		parse_error(ctx, "bad %s: %s", what, str);
		return (-1);
	case RFK_WILD:
		if (!rule_field_text_fits(fd, str)) {
			parse_error(ctx, "bad %s: %s: a task name has at most "
			    "%zu bytes", what, str, RULE_COMM_MAX);
			return (-1);
		}
		/* Copied by quark_rule_match_field_list() */
		rf->wild.pre = (char *)str;
		return (0);
	case RFK_TEXT:
		/* Copied by quark_rule_match_field_list() */
		rf->text = (char *)str;
		return (0);
	case RFK_POISON:
		if (strtou64(&rf->poison_tag, str, 10) == -1) {
			parse_error(ctx, "bad number: %s", str);
			return (-1);
		}
		return (0);
	case RFK_NONE:		/* FALLTHROUGH */
	case RFK_COMM:
		break;
	}

	/* The grammar gives no values to the others */
	parse_error(ctx, "parser bug, bad field code %llu", fd->code);

	return (-1);
}

/*
 * Add the collected values to the current rule as one field, the values
 * are ORed. Always empties the collected values.
 */
static int
add_values(struct quark_parser_ctx *ctx, const struct rule_field_def *fd)
{
	struct quark_rule_field	*rfs;
	size_t			 i;
	int			 r;

	r = -1;
	if ((rfs = calloc(ctx->n_strs, sizeof(*rfs))) == NULL) {
		parse_error(ctx, "%s", strerror(errno));
		goto done;
	}
	for (i = 0; i < ctx->n_strs; i++) {
		if (value_from_string(ctx, fd, ctx->strs[i], &rfs[i]) == -1)
			goto done;
	}
	if (quark_rule_match_field_list(ctx->cur_rule, rfs, ctx->n_strs) == -1) {
		parse_error(ctx, "can't add match field");
		goto done;
	}
	r = 0;
done:
	free(rfs);
	ctx->n_strs = 0;

	return (r);
}

/* If the field takes text, where quoting makes a keyword a value */
static int
is_text_field(const struct rule_field_def *fd)
{
	if (fd == NULL)
		return (0);
	switch (fd->kind) {
	case RFK_WILD:		/* FALLTHROUGH */
	case RFK_TEXT:
		return (1);
	case RFK_NONE:		/* FALLTHROUGH */
	case RFK_PID:		/* FALLTHROUGH */
	case RFK_ID:		/* FALLTHROUGH */
	case RFK_WORD:		/* FALLTHROUGH */
	case RFK_POISON:	/* FALLTHROUGH */
	case RFK_COMM:
		break;
	}

	return (0);
}

/* If the field takes text where one * is a wildcard, see wild_init() */
static int
is_wild_field(const struct rule_field_def *fd)
{
	if (fd == NULL)
		return (0);
	switch (fd->kind) {
	case RFK_WILD:
		return (1);
	case RFK_NONE:		/* FALLTHROUGH */
	case RFK_PID:		/* FALLTHROUGH */
	case RFK_ID:		/* FALLTHROUGH */
	case RFK_WORD:		/* FALLTHROUGH */
	case RFK_TEXT:		/* FALLTHROUGH */
	case RFK_POISON:	/* FALLTHROUGH */
	case RFK_COMM:
		break;
	}

	return (0);
}

/* Arena allocator so we can free intermediate allocations */
static char *
ctx_strdup(struct quark_parser_ctx *ctx, char *s)
{
	char **new_allocs;

	new_allocs = reallocarray(ctx->allocs, ctx->n_allocs + 1,
	    sizeof(char *));
	if (new_allocs == NULL)
		return (NULL);
	ctx->n_allocs++;
	ctx->allocs = new_allocs;
	ctx->allocs[ctx->n_allocs - 1] = strdup(s);

	return (ctx->allocs[ctx->n_allocs - 1]);
}

/*
 * Each keyword is a %token in exactly one group of the grammar: word, a
 * plain value in a value position; fieldname, which starts a field and is
 * a value only when quoted; or ANY, which is a value only when quoted too.
 * A keyword in no group is reserved again in value positions, and a field
 * name in word brings back the silent forgotten value. The other field
 * names come from rule_field_defs[], they are FIELD or FLAG in fieldname.
 * poison is an action too, so it is a keyword, found first. The keyword
 * cases of t_rule_parser() cover every keyword, add new ones there too.
 */
static struct keyword {
	const char	*word;
	int		 token;
} keywords[] = {
	{ "pass",		PASS },
	{ "drop",		DROP },
	{ "poison",		POISON },
	{ "on",			ON },
	{ "any",		ANY },
	{ "tag",		TAG },
	{ "except",		EXCEPT },
};

/*
 * quark_lex() borrows heavily from doas's yylex()
 *
 * Copyright (c) 2015 Ted Unangst <tedu@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#define ABORT(_fmt, ...) do {				\
	parse_error(ctx, _fmt, ##__VA_ARGS__);		\
	goto eof;					\
} while (0)

int
quark_lex(YYSTYPE *lvalp, struct quark_parser_ctx *ctx,
    const struct rule_field_def **lookahead)
{
	const struct rule_field_def *fd;
	char buf[4096], *ebuf, *p;
	int c, quoted = 0, quotes = 0, escape = 0, nonkw = 0, split = 0;
	unsigned long qpos = 0;
	size_t i;

	*lookahead = NULL;
	if (ctx->sentnl)
		goto eof;

	/*
	 * A '\n' ends its line only now, so an error raised on it is at the
	 * end of the line it ends, not at the start of the next one.
	 */
	if (ctx->nlpending) {
		ctx->nlpending = 0;
		ctx->colno = 0;
		ctx->lineno++;
	}

	p = buf;
	ebuf = buf + sizeof(buf);

repeat:
	/* skip whitespace first */
	for (c = getc(ctx->in); c == ' ' || c == '\t'; c = getc(ctx->in))
		ctx->colno++;

	/* check for special one-character constructions */
	switch (c) {
		case '\n':
			ctx->nlpending = 1;
			return c;
		case '{':			/* FALLTHROUGH */
		case '}':
			ctx->colno++;
			return c;
		case '#':
			/* skip comments; NUL is allowed; no continuation */
			while ((c = getc(ctx->in)) != '\n')
				if (c == EOF)
					goto eof;
			ctx->nlpending = 1;
			return c;
		case EOF:
			goto eof;
	}

	/* parsing next word */
	for (;; c = getc(ctx->in), ctx->colno++) {
		switch (c) {
		case '\0':
			ABORT("unallowed character NUL in column %lu",
			    ctx->colno + 1);
			escape = 0;
			continue;
		case '\\':
			escape = !escape;
			if (escape)
				continue;
			break;
		case '\n':
			if (quotes)
				ABORT("unterminated quotes in column %lu",
				    qpos + 1);
			if (escape) {
				/*
				 * A word split by a continuation, with text
				 * before and after it, is not a keyword. A
				 * word that ends at the continuation, or
				 * that follows a lone \, can still be a keyword.
				 */
				split = p != buf;
				escape = 0;
				ctx->colno = ULONG_MAX;
				ctx->lineno++;
				continue;
			}
			goto eow;
		case EOF:
			if (escape)
				ABORT("unterminated escape in column %lu",
				    ctx->colno);
			if (quotes)
				ABORT("unterminated quotes in column %lu",
				    qpos + 1);
			goto eow;
		case '#':
		case ' ':
		case '\t':
		case '{':
		case '}':
			if (!escape && !quotes)
				goto eow;
			break;
		case '"':
			if (!escape) {
				quoted = 1;
				quotes = !quotes;
				if (quotes) {
					nonkw = 1;
					qpos = ctx->colno;
				}
				continue;
			}
			break;
		}
		*p++ = c;
		if (p == ebuf)
			ABORT("too long line");
		/* An escaped character, like quotes, makes a word a value */
		if (split || escape)
			nonkw = 1;
		escape = 0;
	}

eow:
	*p = 0;
	if (c != EOF)
		ungetc(c, ctx->in);
	if (p == buf) {
		/*
		 * There could be a number of reasons for empty buffer,
		 * and we handle all of them here, to avoid cluttering
		 * the main loop.
		 */
		if (c == EOF)
			goto eof;
		else if (!quoted)    /* accept empty args "" */
			goto repeat;
	}
	if (!nonkw) {
		for (i = 0; i < (int)nitems(keywords); i++) {
			if (strcmp(buf, keywords[i].word) == 0) {
				/* Read as a value in a value position */
				lvalp->str = keywords[i].word;
				return keywords[i].token;
			}
		}
		if ((fd = rule_field_def_by_name(buf)) != NULL) {
			lvalp->str = fd->name;
			lvalp->fd = fd;
			*lookahead = fd;
			return (fd->kind == RFK_NONE ? FLAG : FIELD);
		}
	}

	if ((lvalp->str = ctx_strdup(ctx, buf)) == NULL)
		ABORT("%s", strerror(errno));
	return STRING;

eof:
	if (ferror(ctx->in))
		ABORT("input error reading config");

	if (!ctx->sentnl) {
		ctx->sentnl = 1;
		return '\n';
	}

	return 0;

}
#undef ABORT
