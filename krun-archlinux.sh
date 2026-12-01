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

# Download and extract the linux package from mirror $1 into $TMPDIR.
fetch_kernel()
{
	local url="$1" pkgurl pkg

	log "Fetching package list from $url"
	pkgurl=$(lynx -dump -listonly "$url" | grep "/linux-[0-9].*\.pkg\.tar" | grep -v "\.sig") || {
		log_error "Can't fetch package list from $url"
		return 1
	}
	pkgurl=${pkgurl##* }
	pkg=$(basename "$pkgurl")

	log "PKGURL: $pkgurl"
	log "Downloading kernel package: $pkg"

	curl -fsSL "$pkgurl" -o "$TMPDIR/$pkg" || {
		log_error "Can't download $pkgurl"
		return 1
	}
	zstd -dc "$TMPDIR/$pkg" | tar -x -C "$TMPDIR" || {
		log_error "Can't extract $pkg"
		return 1
	}
}

FOUND=0
for URL in "${MIRRORS[@]}"; do
	if fetch_kernel "$URL"; then
		FOUND=1
		break
	fi
done
(( FOUND )) || die "Can't fetch kernel package from any mirror"

VMLINUZ=$(find "$TMPDIR" -name "vmlinuz" | head -1)
[[ -f "$VMLINUZ" ]] || die "vmlinuz not found in package"

log "Target vmlinuz: $VMLINUZ"

log "Kernel ready: $VMLINUZ"
log "Handing off to ./krun.sh"

./krun.sh "$INITRAMFS" "$VMLINUZ" "$@"
