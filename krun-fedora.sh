#!/bin/bash

set -euo pipefail

SCRIPT=${0##*/}
VERBOSE=0

log() { (( VERBOSE )) && printf '%s\n' "INFO: $*" >&2 || true; }
log_error() { printf '%s\n' "ERROR: $*" >&2; }
die() { log_error "$*"; exit 1; }

function usage
{
	echo "usage: $SCRIPT [-v] initramfs.gz FEDORAVERSION command..." 1>&2
	echo
	echo "  -v              Verbose output"
	echo "  initramfs.gz    Path to initramfs image"
	echo "  FEDORAVERSION   Fedora version (e.g. 39, 40, rawhide)"
	echo "  command...      Command to run in guest"
	echo
	echo "Examples:"
	echo "  $SCRIPT -v initramfs.gz rawhide quark-test -vvv"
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

if [ $# -lt 3 ]; then
	usage
fi

INITRAMFS="$1"
FEDORAVER="$2"
shift 2

[[ -f $INITRAMFS ]] || die "Initramfs not found: $INITRAMFS"
[[ -f ./krun.sh ]] || die "Required launcher ./krun.sh is missing"

case $FEDORAVER in
2?|3?|40|41|42)	URL="https://archives.fedoraproject.org/pub/archive/fedora/linux/updates/$FEDORAVER/Everything/x86_64/Packages/k";;
rawhide)	URL="https://ftp.fau.de/fedora/linux/development/$FEDORAVER/Everything/x86_64/os/Packages/k";;
4?)		URL="https://ftp.fau.de/fedora/linux/updates/$FEDORAVER/Everything/x86_64/Packages/k";;
*)		die "Unsupported Fedora version: $FEDORAVER";;
esac

log "Searching for Fedora $FEDORAVER kernel..."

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

log "Fetching package list from $URL"
RPM=$(curl "${CURL_OPTS[@]}" --max-time 60 "$URL/" |
    grep -o 'href="kernel-core-[^"]*\.rpm"' | tail -1) ||
    die "Can't fetch package list"
RPM=${RPM#href=\"}
RPM=${RPM%\"}
RPMURL="$URL/$RPM"
VMLINUZ=${RPM##kernel-core-}
VMLINUZ=${VMLINUZ%%.rpm}
VMLINUZ=$TMPDIR/lib/modules/$VMLINUZ/vmlinuz

log "URL: $URL"
log "RPMURL: $RPMURL"
log "Downloading kernel RPM: $RPM"
log "Target vmlinuz: $VMLINUZ"

cd "$TMPDIR"
curl "${CURL_OPTS[@]}" "$RPMURL" -o "$TMPDIR/$RPM" ||
    die "Can't download $RPMURL"
rpm2cpio "$TMPDIR/$RPM" | cpio -idm
cd -

[[ -f "$VMLINUZ" ]] || die "vmlinuz not found: $VMLINUZ"

log "Kernel ready: $VMLINUZ"
log "Handing off to ./krun.sh"

./krun.sh "$INITRAMFS" "$VMLINUZ" "$@"
