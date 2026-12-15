#!/bin/bash

set -euo pipefail

SCRIPT=${0##*/}
VERBOSE=0

log() { (( VERBOSE )) && printf '%s\n' "INFO: $*" >&2 || true; }
log_error() { printf '%s\n' "ERROR: $*" >&2; }
die() { log_error "$*"; exit 1; }

function usage
{
	echo "usage: $SCRIPT [-v] initramfs.gz RHELVER command..." 1>&2
	echo
	echo "  -v           Verbose output"
	echo "  initramfs.gz Path to initramfs image"
	echo "  RHELVER      RHEL version (e.g. 7.9, 8, 9, 8.4, 9.1)"
	echo "  command...   Command to run in guest"
	echo
	echo "Examples:"
	echo "  $SCRIPT -v initramfs.gz 8.4 quark-test -vvv"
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
RHELVER="$2"
shift 2

[[ -f $INITRAMFS ]] || die "Initramfs not found: $INITRAMFS"
[[ -f ./krun.sh ]] || die "Required launcher ./krun.sh is missing"

# RHEL7 predates Rocky so we fetch from the CentOS vault instead.
# The directories are keyed by point release date. Versions 7.0-7.3
# lack perf clockid and are only useful to check that the KPROBE
# backend fails cleanly, see t_kprobe_clockid in quark-test.
declare -A EL7VAULT=(
	[7.0]=7.0.1406 [7.1]=7.1.1503 [7.2]=7.2.1511 [7.3]=7.3.1611
	[7.4]=7.4.1708 [7.5]=7.5.1804 [7.6]=7.6.1810 [7.7]=7.7.1908
	[7.8]=7.8.2003 [7.9]=7.9.2009
)

KPKG="kernel-core"
case $RHELVER in
7|7.[0-9])
	# Rocky has "major" (8,9,10) directories that point to the latest
	# version, but CentOS doesn't.
	if [ "$RHELVER" = "7" ]; then RHELVER=7.9; fi
	KPKG="kernel-3\.10\.0"
	URL="https://vault.centos.org/${EL7VAULT[$RHELVER]}/os/x86_64/Packages";;
8|9)		URL="https://ftp.fau.de/rockylinux/$RHELVER/BaseOS/x86_64/os/Packages/k";;
8.[34])		URL="https://dl.rockylinux.org/vault/rocky/$RHELVER/BaseOS/x86_64/os/Packages";;
8.?|9.?|10.0)	URL="https://dl.rockylinux.org/vault/rocky/$RHELVER/BaseOS/x86_64/os/Packages/k";;
10|10.?)	URL="https://ftp.fau.de/rockylinux/$RHELVER/BaseOS/x86_64/os/Packages/k";;
*)		die "Unsupported RHEL version: $RHELVER";;
esac

log "Searching for RHEL $RHELVER kernel..."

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
    grep -o "href=\"$KPKG[^\"]*\.rpm\"" | tail -1) ||
    die "Can't fetch package list"
RPM=${RPM#href=\"}
RPM=${RPM%\"}
RPMURL="$URL/$RPM"
if [[ $RHELVER == 7.* ]]; then
	# el7 ships vmlinuz in /boot of the kernel package
	VMLINUZ=${RPM##kernel-}
	VMLINUZ=${VMLINUZ%%.rpm}
	VMLINUZ=$TMPDIR/boot/vmlinuz-$VMLINUZ
else
	VMLINUZ=${RPM##kernel-core-}
	VMLINUZ=${VMLINUZ%%.rpm}
	VMLINUZ=$TMPDIR/lib/modules/$VMLINUZ/vmlinuz
fi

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
