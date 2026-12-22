# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Elastic NV
#
# Binaries meant for another machine want LDFLAGS=-static.

QUARK?=		../..
LIBQUARK?=	$(QUARK)/libquark_big.a

CFLAGS?=	-g -O2
# Not in CPPFLAGS, as that reaches the make of the library through the
# environment and its includes would come before the ones of the library.
BENCHCPP=	-D_GNU_SOURCE -I$(QUARK) -I$(QUARK)/include
CDIAGFLAGS=	-Wall -Wextra -Werror -Wmissing-prototypes -Wshadow
CDIAGFLAGS+=	-Wstrict-prototypes -Wno-unused-parameter

# The top level Makefile hands us the libraries quark needs in LDLIBS. If the
# build starts here this doesn't take place, and on musl quark needs one extra
# library.
ifeq ($(shell ldd --version 2>&1|head -n1|grep -q ^musl && echo yes), yes)
MUSL?= 1
endif
ifdef MUSL
LDLIBS?= -lfts
endif

# As in ../Makefile
ifeq ($(V),1)
Q=
msg=
QMAKE=
else
Q= @
msg= @printf '  %-8s %s%s\n' "$(1)" "$(2)" "$(if $(3), $(3))";
QMAKE= -s
endif

all: cache-bench

# Always linked, for the flags may differ from the last build, as LDFLAGS=-static
cache-bench: cache-bench.c $(LIBQUARK) FORCE
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(BENCHCPP) $(CDIAGFLAGS) $(LDFLAGS) -o $@ \
		cache-bench.c $(LIBQUARK) $(LDLIBS)

# Always check if the library is out of date via the top level Makefile,
# as a stale library would have us measure old code.
$(LIBQUARK): FORCE
	$(Q)$(MAKE) $(QMAKE) -C $(QUARK) $(notdir $(LIBQUARK))

FORCE:

clean:
	$(call msg,CLEAN,$(notdir $(CURDIR)))
	$(Q)rm -f cache-bench

.PHONY: all clean FORCE
