#!/bin/bash

set -euo pipefail

DISTRO="$1"
DISTROVER="$2"
shift 2

function download {
	buildkite-agent artifact download "$1" "$2"
}

if [ -z "${BUILDKITE}" ]; then
	echo "This script doesn't appear to be running in buildkite" 1>&2
	echo "refusing to continue" 1>&2
	exit 1
fi

download initramfs.gz .

echo updating packages...
sudo apt-get -o Acquire::Retries=5 -qq update -y
echo installing packages...
sudo apt-get -o Acquire::Retries=5 -qq install -y --no-install-recommends	\
     cpio						\
     cpu-checker					\
     qemu-system-x86					\
     qemu-kvm						\
     rpm2cpio						\
     xz-utils					\
     zstd						\
     > /dev/null

# Make sure we can run things on KVM
sudo kvm-ok

# Extra kernel parameters and guest memory for krun.sh, set by the
# pipeline step, as in ipv6.disable=1 or 1G. sudo resets the
# environment, so pass them explicitly.
KRUN=(sudo env "KRUN_APPEND=${KRUN_APPEND:-}" "KRUN_MEM=${KRUN_MEM:-}")

case "$DISTRO" in
cos)		"${KRUN[@]}" ./krun-cos.sh initramfs.gz "$DISTROVER" quark-test "$@";;
fedora)		"${KRUN[@]}" ./krun-fedora.sh initramfs.gz "$DISTROVER" quark-test $@;;
rhel)		"${KRUN[@]}" ./krun-rhel.sh initramfs.gz "$DISTROVER" quark-test $@;;
# Only Ubuntu kernels build in loop, which the ext4 fixture needs. The guest
# kernel passes unknown NAME=value parameters to init as environment.
ubuntu)		"${KRUN[@]}" ./krun-ubuntu.sh initramfs.gz "$DISTROVER" quark-test QUARK_TEST_FS_REQUIRED=1 $@;;
archlinux)	"${KRUN[@]}" ./krun-archlinux.sh initramfs.gz quark-test $@;;
*)		echo bad distribution "$DISTROVER" 1>&2;;
esac
