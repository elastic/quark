/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Elastic NV */

#ifndef _FILE_ACCESS_H_
#define _FILE_ACCESS_H_

#include <fcntl.h>

#include "compat.h"

/* Text dump letters and ECS keywords, in output order. */
static const struct {
	u32		 flag;
	char		 letter;
	const char	*name;
} file_access_flags[] = {
	{ O_RDONLY,	'R',	"read" },
	{ O_WRONLY,	'W',	"write" },
	{ O_CREAT,	'C',	"create" },
	{ O_TRUNC,	'T',	"truncate" },
	{ O_APPEND,	'A',	"append" },
	{ 0x20,		'X',	"exec" },	/* __FMODE_EXEC, linux/fs.h */
	{ O_PATH,	'P',	"path" },
};

static inline int
file_access_has_flag(u32 flags, u32 flag)
{
	u32	mode;

	/* O_RDONLY is zero. O_RDWR gives both modes, O_PATH neither. */
	if (flag == O_RDONLY || flag == O_WRONLY) {
		mode = flags & O_ACCMODE;
		return (!(flags & O_PATH) && (mode == flag || mode == O_RDWR));
	}
	return ((flags & flag) != 0);
}

#endif /* _FILE_ACCESS_H_ */
