SHELL= /bin/bash
PWD= $(shell pwd)
HTML2MARKDOWN?= html2markdown
SUDO?= sudo
GO?= go
CLANG?= clang
BPFTOOL?= bpftool
MKE2FS?= $(shell PATH="$$PATH:/usr/sbin:/sbin" command -v mke2fs || echo mke2fs)
BPF_ARCH?= bpf # Zig cc calls this bpfel
DOCKER?= docker
CLANG_MINVER:= 17 # 16 will produce broken probes
BIN_FILES=  quark-btf
BIN_FILES+= quark-mon
BIN_FILES+= quark-test
BIN_FILES+= hanson-bench
ifndef SYSLIB
BIN_FILES+= quark-btf-static
BIN_FILES+= quark-mon-static
BIN_FILES+= quark-test-static
endif
TARBALL_FILES=$(BIN_FILES) quark-mon.8 quark-test.8 quark-btf.8 quark-ruleset.5

# Normalize ARCH
ifeq ($(shell uname -m), x86_64)
	ARCH?= amd64
else ifeq ($(shell uname -m), aarch64)
	ARCH?= arm64
endif
ifeq ($(ARCH), amd64)
	ARCH_ALT?= x86_64
	ARCH_BPF_TARGET?= x86
else ifeq ($(ARCH), arm64)
	ARCH_ALT?= aarch64
	ARCH_BPF_TARGET?= arm64
else
$(error unsupported architecture $(ARCH))
endif

# Check if we are in a musl system
ifeq ($(shell ldd --version 2>&1|head -n1|grep -q ^musl && echo yes), yes)
	MUSL?=1
endif

# Musl doesn't have fts, but distributions provide a libfts
ifdef MUSL
EXTRA_LDFLAGS+= -lfts
endif

ifeq ($(V),1)
	Q=
	msg=
	QDOCKER=
	EXTRA_OPTIONS+= V=1
else
	Q= @
	msg= @printf '  %-8s %s%s\n' "$(1)" "$(2)" "$(if $(3), $(3))";
	QREDIR= > /dev/null
	QDOCKER= -q
endif

define assert_no_syslib
  $(if $(SYSLIB), $(error cant build target $@ with SYSLIB))
endef

#
# This is written as a function since we must check it inside the
# target, not as a dependency, otherwise our fragile container targets
# will break. centos7 has no clang, we build the probes on a different
# container, so we can't check_clang before actually deciding to build
# it.
#
define check_clang
	@CLANG_MAJOR=$$(echo '__clang_major__' | $(CLANG) -E -P -x c - 2>/dev/null); \
	if test -z "$$CLANG_MAJOR"; then \
		echo "cannot run $(CLANG), is it installed?"; exit 1; \
	fi; \
	if test $$(expr $$CLANG_MAJOR \< $(CLANG_MINVER)) = 1; then \
		echo "need $(CLANG) >= $(CLANG_MINVER), got $$CLANG_MAJOR"; exit 1; \
	fi
endef

ifdef SYSLIB
ifndef NO_GO
$(error defining SYSLIB implies defining NO_GO, define both!)
endif
endif

CFLAGS?= -g -O2 -fno-strict-aliasing -fPIC
ifdef CENTOS7
CFLAGS+= -std=gnu99
endif

CPPFLAGS+= -D_GNU_SOURCE
ifndef MUSL
CPPFLAGS+= -DHAVE_GETPWENT_R
CPPFLAGS+= -DHAVE_GETGRENT_R
endif
ifdef CENTOS7
CPPFLAGS+= -DNO_MEMFD -DNO_SHM_OPEN
else
CPPFLAGS+= -DHAVE_EXPLICIT_BZERO
CPPFLAGS+= -DHAVE_REALLOCARRAY
CPPFLAGS+= -DHAVE_STATIC_ASSERT
endif
ifdef WITH_BTFHUB
CPPFLAGS+= -DWITH_BTFHUB
EXTRA_OPTIONS+= WITH_BTFHUB=$(WITH_BTFHUB)
endif
ifdef SYSLIB
CPPFLAGS+= -DSYSLIB
EXTRA_OPTIONS+= SYSLIB=$(SYSLIB)
else
CPPFLAGS+= -Iinclude
endif

CDIAGFLAGS+= -Wall
CDIAGFLAGS+= -Wextra
CDIAGFLAGS+= -Werror
CDIAGFLAGS+= -Wchar-subscripts
CDIAGFLAGS+= -Wcomment
CDIAGFLAGS+= -Wformat
CDIAGFLAGS+= -Wformat-security
CDIAGFLAGS+= -Wimplicit
ifndef CENTOS7
CDIAGFLAGS+= -Wimplicit-fallthrough
endif
CDIAGFLAGS+= -Winline
CDIAGFLAGS+= -Wmissing-declarations
CDIAGFLAGS+= -Wmissing-prototypes
CDIAGFLAGS+= -Wparentheses
CDIAGFLAGS+= -Wpointer-arith
CDIAGFLAGS+= -Wreturn-type
CDIAGFLAGS+= -Wshadow
CDIAGFLAGS+= -Wsign-compare
CDIAGFLAGS+= -Wstrict-prototypes
CDIAGFLAGS+= -Wswitch
CDIAGFLAGS+= -Wtrigraphs
CDIAGFLAGS+= -Wuninitialized
CDIAGFLAGS+= -Wunused
CDIAGFLAGS+= -Wno-unused-parameter
ifdef CENTOS7
CDIAGFLAGS+= -Wno-inline
endif

# All EEBPF files we track for dependency
EEBPF_FILES:= $(shell find elastic-ebpf)
EEBPF_INCLUDES:= -Ielastic-ebpf/GPL/Events -Ielastic-ebpf/contrib/vmlinux/$(ARCH_ALT)

# LIBQUARK
LIBQUARK_DEPS:= $(wildcard *.h)
LIBQUARK_DEPS:= $(filter-out quark-test.h, $(LIBQUARK_DEPS))
LIBQUARK_DEPS:= $(filter-out nova_skel.h, $(LIBQUARK_DEPS))
LIBQUARK_DEPS:= $(filter-out bpf_probes_skel.h, $(LIBQUARK_DEPS))
LIBQUARK_DEPS:= $(filter-out manpages.h, $(LIBQUARK_DEPS))
ifndef SYSLIB
LIBQUARK_DEPS+= $(EEBPF_FILES) include
endif
LIBQUARK_SRCS:=			\
	base64.c		\
	bpf_queue.c		\
	bpf_telemetry.c		\
	bpf_telemetry_retprobe.c	\
	btfhub.c		\
	compat.c		\
	ecs.c			\
	hanson.c		\
	kprobe_queue.c		\
	parse.tab.c		\
	nova_queue.c		\
	qbtf.c			\
	quark.c			\
	qutil.c			\
	ruleset.c
# CJSON
# We build the source directly as it's just one file
ifndef SYSLIB
LIBQUARK_SRCS+= cJSON.c
endif
LIBQUARK_OBJS:= $(patsubst %.c,%.o,$(LIBQUARK_SRCS))
LIBQUARK_STATIC:= libquark.a
LIBQUARK_STATIC_BIG:= libquark_big.a
# If we are _not_ using system libraries, we link everything with
# _big, so that's our target.
ifndef SYSLIB
LIBQUARK_TARGET=$(LIBQUARK_STATIC_BIG)
else
LIBQUARK_TARGET=$(LIBQUARK_STATIC)
EXTRA_LDFLAGS+= -lbpf -lcjson
endif

# ZLIB
ZLIB_SRC:= zlib
ZLIB_FILES:= $(shell find $(ZLIB_SRC) \(\
	-name '*.[ch]' -o \
	-name Makefile -o \
	-name configure \
\))
ZLIB_STATIC:= $(ZLIB_SRC)/libz.a

# BSD elftoolchain
ELFTOOLCHAIN_SRC:= elftoolchain
ELFTOOLCHAIN_FILES:= $(shell find elftoolchain/{common,libelf} -name '*.[ch]')
ELFTOOLCHAIN_FILES:= $(filter-out elftoolchain/libelftc/elftc_version.c, $(ELFTOOLCHAIN_FILES))
ELFTOOLCHAIN_STATIC:= $(ELFTOOLCHAIN_SRC)/libelf/libelf_pic.a

# Embedded LIBBPF
LIBBPF_SRC:= libbpf/src
LIBBPF_STATIC:= $(LIBBPF_SRC)/libbpf.a
LIBBPF_DEPS:=	$(wildcard libbpf/src/*.[ch])		\
		$(wildcard libbpf/include/*.[ch])
ifndef SYSLIB
LIBBPF_DEPS+=	$(ELFTOOLCHAIN_FILES)			\
		$(ELFTOOLCHAIN_STATIC)			\
		$(ZLIB_STATIC)
endif
LIBBPF_EXTRA_CFLAGS:= -DQUARK
LIBBPF_EXTRA_CFLAGS+= -fPIC
LIBBPF_EXTRA_CFLAGS+= -Wno-discarded-qualifiers
LIBBPF_EXTRA_CFLAGS+= -I../../elftoolchain/libelf
LIBBPF_EXTRA_CFLAGS+= -I../../elftoolchain/common
LIBBPF_EXTRA_CFLAGS+= -I../../zlib
ifdef CENTOS7
LIBBPF_EXTRA_CFLAGS+= -Wno-address
endif

# BPFPROBES (kernel side)
BPFPROBES_DEPS:= bpf_probes.c $(EEBPF_FILES)
ifndef SYSLIB
BPFPROBES_DEPS+= $(LIBBPF_DEPS) include
endif

# NOVA
NOVA_DEPS:= nova.bpf.c nova.h
ifndef SYSLIB
NOVA_DEPS+= $(LIBBPF_DEPS) include
endif
# Go files
GO_FILES:= $(shell find go/)
QUARK_GO_DEPS:= $(LIBQUARK_DEPS) $(LIBQUARK_STATIC_BIG) $(GO_FILES)

# SVGS
SVGS:= $(patsubst %.dot,%.svg,$(wildcard *.dot))

# DOCS_HTML, matches docs/%.html
DOCS:= $(wildcard *.[3578])
DOCS_HTML:= $(patsubst %.3,docs/%.3.html,$(wildcard *.3))
DOCS_HTML+= $(patsubst %.5,docs/%.5.html,$(wildcard *.5))
DOCS_HTML+= $(patsubst %.7,docs/%.7.html,$(wildcard *.7))
DOCS_HTML+= $(patsubst %.8,docs/%.8.html,$(wildcard *.8))

ALL_TARGETS+=$(LIBQUARK_TARGET)
ALL_TARGETS+=$(BIN_FILES)
ifdef NO_GO
EXTRA_OPTIONS+= NO_GO=$(NO_GO)
else
ALL_TARGETS+=quark-kube-talker
ALL_TARGETS+=quark-go-test
endif

all: $(ALL_TARGETS)

$(ZLIB_STATIC): $(ZLIB_FILES)
	$(call assert_no_syslib)
	@cd zlib && CFLAGS="-O3 -fPIC" ./configure --static $(QREDIR)
	@make -C zlib libz.a

$(ELFTOOLCHAIN_STATIC): $(ELFTOOLCHAIN_FILES)
	$(call assert_no_syslib)
	$(Q)make -C elftoolchain/libelf

$(LIBBPF_STATIC): $(LIBBPF_DEPS)
	$(Q)make -C $(LIBBPF_SRC)		\
			BUILD_STATIC_ONLY=y	\
			NO_PKG_CONFIG=y		\
			EXTRA_CFLAGS="$(LIBBPF_EXTRA_CFLAGS)"

$(LIBQUARK_STATIC): $(LIBQUARK_OBJS)
	$(call msg,AR,$@)
	$(Q)$(AR) rcs $@ $^

$(LIBQUARK_STATIC_BIG): $(LIBQUARK_STATIC) $(LIBBPF_STATIC) $(ELFTOOLCHAIN_STATIC) $(ZLIB_STATIC)
	$(call msg,AR,$@)
	$(call assert_no_syslib)
	$(Q)printf "\
	create libquark_big.a\n\
	addlib libquark.a\n\
	addlib libbpf/src/libbpf.a\n\
	addlib elftoolchain/libelf/libelf_pic.a\n\
	addlib zlib/libz.a\n\
	save\n\
	end\n" | ar -M

$(LIBQUARK_OBJS): %.o: %.c $(LIBQUARK_DEPS)
	$(call msg,CC,$@)
	$(Q)$(CC) -c $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) $<

# Explicit dependency so we only rebuild bpf_queue.o when the skel changes
bpf_queue.o: bpf_probes_skel.h

# careful! stupid bpftool writes to stdout even if it fails!
bpf_probes_skel.h: bpf_probes.o
	$(call msg,BPFTOOL,$@)
	$(Q)$(BPFTOOL) gen skeleton $^ > $@

bpf_probes.o: $(BPFPROBES_DEPS)
	$(call check_clang)
	$(call msg,CLANG,$@)
	$(Q)$(CLANG)								\
		-g -O2								\
		-target $(BPF_ARCH)						\
		-D__KERNEL__							\
		-D__TARGET_ARCH_$(ARCH_BPF_TARGET)				\
		$(CPPFLAGS)							\
		$(EEBPF_INCLUDES)						\
		-c bpf_probes.c							\
		-o $@

# Explicit dependency so we only rebuild nova_queue.o when the skel changes
nova_queue.o: nova_skel.h

# careful! stupid bpftool writes to stdout even if it fails!
nova_skel.h: nova.bpf.o
	$(call msg,BPFTOOL,$@)
	$(Q)$(BPFTOOL) gen skeleton $^ name nova > $@

nova.bpf.o: $(NOVA_DEPS)
	$(call check_clang)
	$(call msg,CLANG,$@)
	$(Q)$(CLANG)								\
		-g -O2								\
		-target $(BPF_ARCH)						\
		-Ielastic-ebpf/contrib/vmlinux/$(ARCH_ALT)			\
		$(CPPFLAGS)							\
		$(CDIAGFLAGS)	-Wno-strict-prototypes				\
		-c nova.bpf.c							\
		-o $@

parse.tab.c: parse.y quark.h ruleset.h
	$(call msg,BISON,$@)
	$(Q)bison parse.y

DOCKER_RUN_ARGS=$(QDOCKER)				\
		-v $(PWD):$(PWD)			\
		-w $(PWD)				\
		-u $(shell id -u):$(shell id -g)	\
		quark-builder

docker: docker-image clean-all
	$(call msg,DOCKER-RUN,Dockerfile)
	$(Q)$(DOCKER) run $(DOCKER_RUN_ARGS)		\
		$(SHELL) -c "make $(EXTRA_OPTIONS) -C $(PWD) $(ALL_TARGETS) initramfs.gz"

docker-cross-arm64: clean-all docker-image manpages.h
	$(call msg,DOCKER-RUN,Dockerfile)
	$(Q)$(DOCKER) run				\
		-e ARCH=arm64				\
		-e CC=aarch64-linux-gnu-gcc		\
		-e LD=aarch64-linux-gnu-ld		\
		-e AR=aarch64-linux-gnu-ar		\
		-e GOARCH=arm64				\
		$(DOCKER_RUN_ARGS)			\
		$(SHELL) -c "make -C $(PWD) $(ALL_TARGETS) initramfs.gz"

docker-image: clean-all
	$(call msg,DOCKER-IMAGE,Dockerfile)
	$(Q)$(DOCKER) build				\
		$(QDOCKER)				\
		-f Dockerfile				\
		-t quark-builder			\
		.

docker-shell:
	$(DOCKER) run -it $(DOCKER_RUN_ARGS) $(SHELL)


CENTOS7_RUN_ARGS=$(QDOCKER)				\
		-v $(PWD):$(PWD)			\
		-w $(PWD)				\
		-u $(shell id -u):$(shell id -g)	\
		-e CENTOS7=y				\
		centos7-quark-builder

# These are targets that we can't build on centos7 since it's too old
# We build them in the ubuntu24 docker container first, and then
# continue with the rest of the build on centos7.
CENTOS7_BORROW_TARGETS+=bpf_probes.o bpf_probes_skel.h
CENTOS7_BORROW_TARGETS+=nova.bpf.o nova_skel.h

centos7: clean-all docker-image centos7-image
	# We first make only bpf_probes.o, bpf_probes_skel.h and quark-kube-talker
	# in the modern Ubuntu image, we can't make those on centos7.
	$(DOCKER) run					\
		$(DOCKER_RUN_ARGS)			\
		$(SHELL) -c "make -C $(PWD) $(CENTOS7_BORROW_TARGETS)"
	# Now we build the rest of the suite as it won't try to rebuild
	# bpf_probes.o, bpf_probes_skel.h and quark-kube-talker
	$(DOCKER) run					\
		$(CENTOS7_RUN_ARGS)			\
		$(SHELL) -c "make -j1 $(EXTRA_OPTIONS) -C $(PWD) $(ALL_TARGETS)"

centos7-image: clean-all
	$(call msg,DOCKER-IMAGE,Dockerfile.centos7)
	$(DOCKER) build					\
		$(QDOCKER)				\
		-f Dockerfile.centos7			\
		-t centos7-quark-builder		\
		.

centos7-shell:
	$(DOCKER) run -it $(CENTOS7_RUN_ARGS) $(SHELL)

ALPINE_RUN_ARGS=$(QDOCKER)				\
		-v $(PWD):$(PWD)			\
		-w $(PWD)				\
		-u $(shell id -u):$(shell id -g)	\
		alpine-quark-builder

alpine: alpine-image clean-all
	$(call msg,ALPINE-DOCKER-RUN,Dockerfile)
	$(Q)$(DOCKER) run 				\
		$(ALPINE_RUN_ARGS) $(SHELL)		\
		-c "make $(EXTRA_OPTIONS) -C $(PWD) $(ALL_TARGETS)"

alpine-image: clean-all
	$(call msg,ALPINE-IMAGE,Dockerfile.alpine)
	$(Q)$(DOCKER) build				\
		$(QDOCKER)				\
		-f Dockerfile.alpine			\
		-t alpine-quark-builder			\
		.

include: $(LIBBPF_DEPS) cJSON.h
	$(call msg,make,include)
	$(Q)make -C $(LIBBPF_SRC)					\
		NO_PKG_CONFIG=y						\
		install_headers INCLUDEDIR=../../include $(QREDIR)
	$(Q)make -C $(LIBBPF_SRC)					\
		NO_PKG_CONFIG=y						\
		install_uapi_headers UAPIDIR=../../include $(QREDIR)
	$(Q)install -D -m 444 cJSON.h include/cjson/cJSON.h
	$(Q)touch include

%.svg: %.dot
	$(call msg,DOT,$@)
	$(Q)dot -Tsvg $< -o $@

svg: $(SVGS)

scan:
	@echo "NOTE! Expect a bunch of false positives."
	@echo "clang doesn't understand TAILQ_REMOVE and friends."
	scan-build -o /tmp/quark-scan make

test: quark-test
	@if command -v $(firstword $(MKE2FS)) >/dev/null 2>&1 || \
	    test "$${QUARK_TEST_FS_REQUIRED+x}" = x; then \
		$(MAKE) quark-test.ext4; \
	fi
	$(SUDO) ./quark-test

test-go: quark-go-test
	$(SUDO) ./quark-go-test -test.v

test-kernel: initramfs.gz
	./ktest-all.sh

#
# We force QUARK_BTF_PATH when testing under valgrind. This forces
# libbpf to *not* attempt to load additional BTF from kernel modules.
# Libbpf does BPF commands that valgrind doesn't understand when
# loading these BTF modules, making valgrind spit thousands of false
# positives.
#
# Disable the debugger so Valgrind-private FDs do not change after fork.
test-valgrind: quark-test quark-test.ext4
	$(SUDO) VALGRIND=1 QUARK_BTF_PATH=/sys/kernel/btf/vmlinux	\
		QUARK_TEST_FS_REQUIRED=1				\
		QUARK_TEST_OVERLAY_REQUIRED=1				\
		valgrind						\
		--vgdb=no						\
		--suppressions=.buildkite/valgrind-file-access.supp	\
		--trace-children=no					\
		--child-silent-after-fork=yes				\
		--leak-check=full					\
		--error-exitcode=1					\
		./quark-test -1						\
		2>&1
# | grep -v "^--.*WARNING: unhandled eBPF command"

# These tests decode events in forked queue holders. Keep their diagnostics.
test-valgrind-file-access: quark-test quark-test.ext4
	$(SUDO) VALGRIND=1 QUARK_BTF_PATH=/sys/kernel/btf/vmlinux \
		QUARK_TEST_FS_REQUIRED=1 \
		valgrind --vgdb=no --trace-children=no --child-silent-after-fork=no \
		--suppressions=.buildkite/valgrind-file-access.supp \
		--leak-check=full --error-exitcode=1 ./quark-test -1 -b \
		$$(./quark-test -l | sed -n '/^t_file_access/p' | sort -u)

initramfs:
	mkdir -p initramfs/bin
	mkdir -p initramfs/etc
	echo "NAME=\"quark kernel testing\"" > initramfs/etc/os-release
	echo "VERSION=\"1.23.4 iota\"" >> initramfs/etc/os-release
	echo "RELEASE_TYPE=\"testing\"" >> initramfs/etc/os-release
	echo "ID=\"quark\"" >> initramfs/etc/os-release
	echo "VERSION_ID=\"1.23.4\"" >> initramfs/etc/os-release
	echo "VERSION_CODENAME=\"iota\"" >> initramfs/etc/os-release
	echo "PRETTY_NAME=\"Quark kernel testing initramfs\"" >> initramfs/etc/os-release

# Use only features available on the oldest kernel guests. No host mount.
# Guests keep the image in RAM for the whole run, so keep it small.
# Without a journal ext4 delays inode number reuse. mke2fs only adds one
# to filesystems of at least 2048 blocks, hence the 1 KiB blocks.
quark-test.ext4: Makefile
	truncate -s 4M $@
	$(MKE2FS) -q -F -t ext4 -b 1024 -m 0 \
	    -O none,has_journal,extent,filetype,sparse_super,large_file,uninit_bg,dir_index,extra_isize \
	    -E lazy_itable_init=0,lazy_journal_init=0 $@ || { rm -f $@; exit 1; }

initramfs.gz: init quark-mon-static quark-btf-static quark-test-static true initramfs quark-test.ext4
	$(call assert_no_syslib)
	cp init initramfs/
	cp quark-mon-static initramfs/quark-mon
	cp quark-btf-static initramfs/quark-btf
	cp quark-test-static initramfs/quark-test
	cp quark-test-static initramfs/quark-test
	cp true initramfs/bin
	cp quark-test.ext4 initramfs/
	cd initramfs && find . -print0 | cpio -0 -ov --format=newc | gzip -9 > ../$@

init: init.c
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) -static -o $@ $^

true: true.c
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) -static -o $@ $^

hanson-bench: hanson-bench.c hanson.o compat.o quark.h
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) \
		-o $@ $< hanson.o compat.o $(EXTRA_LDFLAGS)

quark-mon: quark-mon.c manpages.h $(LIBQUARK_TARGET)
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) \
		-o $@ $< $(LIBQUARK_TARGET) $(EXTRA_LDFLAGS)

quark-btf: quark-btf.c manpages.h $(LIBQUARK_TARGET)
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) \
		-o $@ $< $(LIBQUARK_TARGET) $(EXTRA_LDFLAGS)

QUARK_TEST_SRCS= quark-test.c bpf-call-stack-test.c
QUARK_TEST_SRCS+= bpf-telemetry-test.c bpf-telemetry-retprobe-test.c
QUARK_TEST_SRCS+= bpf-queue-test.c
QUARK_TEST_DEPS= quark-test.h elastic-ebpf/GPL/Events/BpfCallStack.h
QUARK_TEST_DEPS+= bpf_queue.c bpf_probes_skel.h

quark-test: $(QUARK_TEST_SRCS) $(QUARK_TEST_DEPS) manpages.h $(LIBQUARK_TARGET)
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) \
		-o $@ $(QUARK_TEST_SRCS) $(LIBQUARK_TARGET) $(EXTRA_LDFLAGS)

quark-mon-static: quark-mon.c manpages.h $(LIBQUARK_STATIC_BIG)
	$(call msg,CC,$@)
	$(call assert_no_syslib)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) -DSTATIC -DNO_PRIVDROP $(CDIAGFLAGS) \
		-static -o $@ $< $(LIBQUARK_STATIC_BIG) $(EXTRA_LDFLAGS)

quark-btf-static: quark-btf.c manpages.h $(LIBQUARK_STATIC_BIG)
	$(call msg,CC,$@)
	$(call assert_no_syslib)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) -DSTATIC $(CDIAGFLAGS) \
		-static -o $@ $< $(LIBQUARK_STATIC_BIG) $(EXTRA_LDFLAGS)

quark-test-static: $(QUARK_TEST_SRCS) $(QUARK_TEST_DEPS) manpages.h $(LIBQUARK_STATIC_BIG)
	$(call msg,CC,$@)
	$(call assert_no_syslib)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) -DSTATIC $(CDIAGFLAGS) \
		-static -o $@ $(QUARK_TEST_SRCS) $(LIBQUARK_STATIC_BIG) $(EXTRA_LDFLAGS)

quark-bin.tar.gz: $(TARBALL_FILES)
	$(call msg,RM,quark-bin)
	$(Q)rm -rf quark-bin
	$(call msg,MKDIR,quark-bin)
	$(Q)mkdir quark-bin
	$(Q)cp $(TARBALL_FILES) quark-bin/
	$(call msg,TAR,$@)
	$(Q)tar -czvf $@ quark-bin

quark-bin-glibc2.17.tar.gz: centos7
	$(call msg,RM,quark-bin-glibc2.17)
	$(Q)rm -rf quark-bin-glibc2.17
	$(call msg,MKDIR,quark-bin-glibc2.17)
	$(Q)mkdir quark-bin-glibc2.17
	$(Q)cp $(TARBALL_FILES) quark-bin-glibc2.17/
	$(call msg,TAR,$@)
	$(Q)tar -czvf $@ quark-bin-glibc2.17
	$(call msg,RM,quark-bin-glibc2.17)
	$(Q)rm -rf quark-bin-glibc2.17

# kube-talker does not use quark-go
quark-kube-talker: $(GO_FILES)
	$(call msg,GO,$@)
	$(Q)$(GO) build -C go/$@ -o $(PWD)/$@ $(QREDIR)

quark-go-test: $(QUARK_GO_DEPS)
	$(call msg,GO,$@)
	$(Q)cd go/quark && go test -c -o ../../quark-go-test

man-embedder: man-embedder.c
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(CPPFLAGS) $(CDIAGFLAGS) -o $@ $^

manpages.h: man-embedder display_man.c quark-btf.8 quark-mon.8 quark-test.8
	$(Q)echo '// SPDX-License-Identifier: Apache-2.0' > $@
	$(Q)echo '/* Copyright (c) 2024-2026 Elastic NV */' >> $@
	$(Q)echo '' >> $@
	$(call msg,MAN-EMB,quark-btf.8)
	$(Q)./man-embedder quark-btf.8 MAN_QUARK_BTF >> $@
	$(call msg,MAN-EMB,quark-mon.8)
	$(Q)./man-embedder quark-mon.8 MAN_QUARK_MON >> $@
	$(call msg,MAN-EMB,quark-test.8)
	$(Q)./man-embedder quark-test.8 MAN_QUARK_TEST >> $@
	$(call msg,MAN-EMB,display_man.c)
	$(Q)cat display_man.c >> $@

docs/index.html: docs/quark.7.html
	$(call msg,CP,index.html)
	$(Q)cp $< $@

docs/%.html: %
	$(call msg,MANDOC,$<)
	$(Q)mandoc -Tlint $< || exit 1
	$(Q)mandoc -Thtml -I os=$(shell uname -s) 		\
		-Otoc,style=mandoc.css,man=%N.%S.html $< > $@
	$(Q)sed -i 's/fork\.2\.html/https:\/\/linux.die.net\/man\/2\/fork/g' $@
	$(Q)sed -i 's/exec\.3\.html/https:\/\/linux.die.net\/man\/3\/exec/g' $@
	$(Q)sed -i 's/execve\.2\.html/https:\/\/linux.die.net\/man\/2\/execve/g' $@
	$(Q)sed -i 's/exit\.3\.html/https:\/\/linux.die.net\/man\/3\/exit/g' $@
	$(Q)sed -i 's/chroot\.2\.html/https:\/\/linux.die.net\/man\/2\/chroot/g' $@

README.md: docs/quark.7.html
	$(if $(shell which $(HTML2MARKDOWN) 2>/dev/null),,		\
		$(error cant find $(HTML2MARKDOWN), available at	\
		https://github.com/JohannesKaufmann/html-to-markdown/releases))
	$(call msg,MARKDOWN,$<)
	$(Q)$(HTML2MARKDOWN) < $< > $@
	$(call msg,MASSAGE,$@)
	$(Q)$(foreach m,$(DOCS),					\
		sed -i 's/$(m).html/https:\/\/elastic.github.io\/quark\/$(m).html/g' $@;)
	$(Q)sed -i '1,4d' $@
	$(Q)sed -i '1s/^/# /' $@
	$(Q)sed -i '/^# TABLE OF CONTENTS/{N;d}' $@
	$(Q)sed -i 's/`quark`/quark/g' $@
	$(Q)sed -i '$$ d' $@
	$(Q)sed -i '$$ d' $@


docs: $(DOCS_HTML) docs/index.html README.md

btfhub:
	$(Q)test $(BTFHUB_ARCHIVE_PATH) || \
		(echo "usage: make btfhub.c BTFHUB_ARCHIVE_PATH=/btfhub-archive-path"; exit 1)
	$(call msg,SHELL,./genbtf.sh $(BTFHUB_ARCHIVE_PATH))
	$(Q)./genbtf.sh $(BTFHUB_ARCHIVE_PATH) > btfhub.new
	$(call msg,MV,btfhub.c)
	$(Q)mv btfhub.new btfhub.c

eebpf-sync:
	$(Q)test $(EEBPF_PATH) || \
		(echo "usage: make eebpf-sync EEBPF_PATH=/elastic-ebpf-path"; exit 1)
	$(call msg,SHELL,./elastic-ebpf/sync.sh $(EEBPF_PATH))
	$(Q)./elastic-ebpf/sync.sh $(EEBPF_PATH)

clean:
	$(call msg,CLEAN)
	$(Q)rm -f			\
		*.o			\
		*.a			\
		parse.tab.c		\
		hanson-bench		\
		man-embedder		\
		manpages.h		\
		quark-mon		\
		quark-mon-static	\
		quark-btf		\
		quark-btf-static	\
		quark-test		\
		quark-test-static	\
		quark-bin.tar.gz	\
		quark-bin-glibc2.17.tar.gz \
		quark-kube-talker	\
		quark-go-test		\
		true			\
		bpf_probes_skel.h	\
		nova_skel.h		\
		init
	$(Q)rm -rf initramfs quark-bin quark-bin-glibc2.17

clean-all: clean
	$(call msg,CLEAN-ALL)
	$(Q)rm -f $(SVGS)
	$(Q)rm -rf include
	$(Q)rm -f initramfs.gz quark-test.ext4
	$(Q)make -C $(LIBBPF_SRC) clean NO_PKG_CONFIG=y
	$(Q)make -C $(ELFTOOLCHAIN_SRC)/libelf clean
	$(Q)test -f $(ZLIB_SRC)/Makefile && make -C $(ZLIB_SRC) clean || true
	$(Q)rm -f $(ZLIB_SRC)/{Makefile,zconf.h,configure.log}

clean-docs:
	$(call msg,CLEAN,docs)
	$(Q)rm -f docs/*.html

.PHONY:				\
	all			\
	btfhub			\
	centos7			\
	centos7-image		\
	centos7-shell		\
	clean			\
	clean-all		\
	clean-docs		\
	docs			\
	docker			\
	docker-cross-arm64	\
	docker-image		\
	docker-shell		\
	eebpf-sync		\
	scan			\
	test			\
	test-go			\
	test-kernel		\
	test-valgrind		\
	test-valgrind-file-access

.NOTPARALLEL:			\
	clean			\
	clean-all		\
	centos7			\
	centos7-image		\
	centos7-shell		\
	docker			\
	docker-cross-arm64	\
	docker-image		\
	docker-shell		\
	initramfs.gz		\
	scan			\
	test			\
	test-go			\
	test-kernel		\
	test-valgrind		\
	test-valgrind-file-access

.SUFFIXES:
