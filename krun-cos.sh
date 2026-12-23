#!/bin/bash

set -euo pipefail

if [ $# -lt 3 ] || [ "$2" != 19216.760.8 ]; then
	echo "usage: ${0##*/} initramfs.gz 19216.760.8 command..." >&2
	exit 1
fi

initramfs=$1
url="https://storage.googleapis.com/cos-tools/$2/cos_full_payload_stable.bin"
shift 2

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# COS 125 ships a ChromeOS update payload. Fetch just the kernel partition.
# Offsets and compression come from the eight kernel install operations in
# this build's CrAU manifest. Verify the range before decompressing it.
echo "COS kernel from $url"
curl --fail --silent --show-error --location --connect-timeout 30 \
    --speed-limit 1024 --speed-time 60 --retry 3 --retry-all-errors \
    --range 386910386-401266469 -o "$tmp/payload" "$url"
sha256=708f9602417306ef242e9bb1a8910c7fe0236cfe5c2635653783b439f2828da6
echo "$sha256  $tmp/payload" | sha256sum -c -

# The first 2 MiB block is XZ, the next two are raw, the last five are XZ.
{
	head -c 2030292 "$tmp/payload" | xz -dc
	dd if="$tmp/payload" skip=2030292B bs=1M count=4 status=none
	tail -c +6224597 "$tmp/payload" | xz -dc
} > "$tmp/kernel"

# Restore bzImage order for QEMU. The vboot partition stores the x86
# setup sectors after the protected-mode kernel and boot parameters.
{
	dd if="$tmp/kernel" bs=4096 skip=3609 count=5 status=none
	dd if="$tmp/kernel" bs=4096 skip=16 count=3591 status=none
} > "$tmp/vmlinuz"

./krun.sh "$initramfs" "$tmp/vmlinuz" "$@"
