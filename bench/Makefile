# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Elastic NV
#
# Builds each benchmark. Binaries meant for another machine want
# LDFLAGS=-static.

SUBDIR=		cache

ifeq ($(V),1)
Q=
msg=
QMAKE=
else
Q= @
msg= @printf '  %-8s %s%s\n' "$(1)" "$(2)" "$(if $(3), $(3))";
QMAKE= -s
endif

all: $(SUBDIR)

$(SUBDIR):
	$(call msg,MAKE,$@)
	$(Q)$(MAKE) $(QMAKE) -C $@

clean:
	$(call msg,CLEAN,$(notdir $(CURDIR)))
	$(Q)for d in $(SUBDIR); do $(MAKE) $(QMAKE) -C $$d clean; done

.PHONY: all clean $(SUBDIR)
