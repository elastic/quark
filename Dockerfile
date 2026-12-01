FROM ubuntu:26.04
ENV HOME=/tmp/quark-builder
RUN apt-get -o Acquire::Retries=5 update && apt-get -o Acquire::Retries=5 install -y	\
	bison						\
	bpftool                                         \
	clang						\
	cpio						\
	e2fsprogs					\
	gcc						\
	golang						\
	gcc-aarch64-linux-gnu				\
	make						\
	m4
