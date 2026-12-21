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

download quark-test .
chmod +x quark-test

# The agent kernel loads the overlay module on demand, the kernel test
# guests have no modules and skip the overlayfs tests. So the eBPF
# kprobe fallback steps skip them too: run them here with it.
sudo env QUARK_TEST_OVERLAY_REQUIRED=1 ./quark-test
sudo env QUARK_TEST_OVERLAY_REQUIRED=1 ./quark-test -b -K \
	t_file_link_overlay t_file_truncate_overlay t_file_chmod_overlay \
	t_file_mknod_overlay
exit $?
