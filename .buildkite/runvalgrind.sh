#!/bin/bash

set -euo pipefail

function download {
	buildkite-agent artifact download "$1" "$2"
}

if [ -z "${BUILDKITE}" ]; then
	echo "This script doesn't appear to be running in buildkite" 1>&2
	echo "refusing to continue" 1>&2
	exit 1
fi

sudo apt-get -o Acquire::Retries=5 update
sudo apt-get -o Acquire::Retries=5 install -y 				\
	bison						\
	clang						\
	cpio						\
	e2fsprogs					\
	gcc						\
	linux-tools-7.0.0-14-generic			\
	make						\
	m4						\
	valgrind

make test-valgrind test-valgrind-file-access BPFTOOL="/usr/lib/linux-tools/7.0.0-14-generic/bpftool"
exit $?
