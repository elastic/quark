#!/bin/bash

set -euo pipefail

SCRIPT=${0##*/}
VERBOSE=0

log() { (( VERBOSE )) && printf '%s\n' "INFO: $*" >&2 || true; }
log_error() { printf '%s\n' "ERROR: $*" >&2; }
die() { log_error "$*"; exit 1; }

function usage
{
	echo "usage: $SCRIPT [-v] initramfs.gz command..." 1>&2
	echo
	echo "  -v              Verbose output"
	echo "  initramfs.gz    Path to initramfs image"
	echo "  command...      Command to run in guest"
	echo
	echo "Examples:"
	echo "  $SCRIPT -v initramfs.gz quark-test -vvv"
	exit 1
}

while getopts "vh" opt; do
	case $opt in
		v) VERBOSE=1 ;;
		h) usage ;;
		*) usage ;;
	esac
done
shift $((OPTIND - 1))

if [ $# -lt 2 ]; then
	usage
fi

INITRAMFS="$1"
shift

[[ -f $INITRAMFS ]] || die "Initramfs not found: $INITRAMFS"
[[ -f ./krun.sh ]] || die "Required launcher ./krun.sh is missing"

# Tried in order; a mirror can list a package yet refuse to serve it.
MIRRORS=(
	"https://geo.mirror.pkgbuild.com/core/os/x86_64"
	"https://mirror.rackspace.com/archlinux/core/os/x86_64"
)

log "Searching for Arch Linux kernel..."

TMPDIR=$(mktemp -d "/tmp/$SCRIPT.XXXXXXXXXX")
readonly TMPDIR
cleanup()	{ [[ -d "$TMPDIR" ]] && rm -rf "$TMPDIR"; }
trap cleanup EXIT

# Give up on a stalled mirror: no connection in 30s, or under 1KiB/s for 60s.
# Retry failures a few times before failing the run, connection resets
# included: plain --retry gives up on those. Downloads go to a file with
# -o, which curl truncates before a retry; a pipe would see duplicated data.
CURL_OPTS=(--fail --silent --show-error --location --connect-timeout 30
    --speed-limit 1024 --speed-time 60 --retry 3 --retry-all-errors)

# Download and extract the linux package from mirror $1 into directory $2,
# which must exist, and set VMLINUZ to the kernel image found there.
fetch_kernel()
{
	local url="$1" dir="$2" pkgurl pkg vmlinuz

	log "Fetching package list from $url"
	pkg=$(curl "${CURL_OPTS[@]}" --max-time 60 "$url/" |
	    grep -o 'href="linux-[0-9][^"]*\.pkg\.tar[^"]*"' |
	    grep -v '\.sig"' | tail -1) || {
		log_error "Can't fetch package list from $url"
		return 1
	}
	pkg=${pkg#href=\"}
	pkg=${pkg%\"}
	pkgurl="$url/$pkg"

	log "PKGURL: $pkgurl"
	log "Downloading kernel package: $pkg"

	curl "${CURL_OPTS[@]}" "$pkgurl" -o "$dir/$pkg" || {
		log_error "Can't download $pkgurl"
		return 1
	}
	zstd -dc "$dir/$pkg" | tar -x -C "$dir" || {
		log_error "Can't extract $pkg"
		return 1
	}

	vmlinuz=$(find "$dir" -name "vmlinuz" | head -1)
	[[ -f "$vmlinuz" ]] || {
		log_error "vmlinuz not found in $pkg"
		return 1
	}
	VMLINUZ="$vmlinuz"
}

# Each attempt extracts into its own directory, removed if the attempt
# fails, so it can't leave behind a kernel that a later attempt would
# pick up, nor a partial download that fills /tmp.
VMLINUZ=
for i in "${!MIRRORS[@]}"; do
	mkdir "$TMPDIR/$i"
	fetch_kernel "${MIRRORS[$i]}" "$TMPDIR/$i" && break
	rm -rf "${TMPDIR:?}/$i"
done
[[ -n "$VMLINUZ" ]] || die "Can't fetch kernel package from any mirror"

log "Target vmlinuz: $VMLINUZ"

log "Kernel ready: $VMLINUZ"
log "Handing off to ./krun.sh"

./krun.sh "$INITRAMFS" "$VMLINUZ" "$@"
