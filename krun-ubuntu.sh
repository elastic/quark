#!/usr/bin/env bash
#
# krun-ubuntu.sh
# -----------------------------------------
# Download the newest *generic* Linux kernel for an Ubuntu release
# (amd64 | arm64), unpack vmlinuz, and hand it off to ./krun.sh.
#
# Usage:
#	./krun-ubuntu.sh [-a arch] [-v] <ubuntu_version> <initramfs> [command...]
#
# ---------------------------------------------------------------------

set -Eeuo pipefail

SCRIPT=${0##*/}
VERBOSE=0

# ---------- helpers --------------------------------------------------

log()		{ (( $VERBOSE )) && printf '%s\n' "INFO: $*" >&2 || true; }
log_error()	{ printf '%s\n' "ERROR:	$*" >&2; }
die()		{ log_error "$*"; exit 1; }

usage() {
	echo "usage: $SCRIPT [-v] initramfs.gz UBUNTUVERSION command..." 1>&2
	echo
	echo "  -v              Verbose output"
	echo "  initramfs.gz    Path to initramfs image"
	echo "  UBUNTUVERSION   Ubuntu version (e.g. 18.04, noble)"
	echo "  command...      Command to run in guest"
	echo
	echo "Examples:"
	echo "  $SCRIPT -v initramfs.gz 24.04 quark-test -vvv"
	exit 1
}

need_bins()	{ for b; do command -v "$b" >/dev/null || die "Missing $b"; done; }

# ---------- parse args -----------------------------------------------

ARCH=amd64			# Only amd64 for now
VERBOSE=0

while getopts "vh" opt; do
	case $opt in
		v) VERBOSE=1 ;;
		h) usage ;;
		*) usage ;;
	esac
done
shift $((OPTIND - 1))

[[ $# -lt 3 ]] && usage
[[ $ARCH =~ ^(amd64|arm64)$ ]] || die "Invalid architecture: $ARCH"

INITRAMFS="$1"; shift
UBUNTU_VERSION="$1"; shift

[[ -f $INITRAMFS ]] || die "Initramfs not found: $INITRAMFS"
[[ -f ./krun.sh ]] || die "Required launcher ./krun.sh is missing"

readonly UBUNTU_VERSION ARCH INITRAMFS

# ---------- prerequisites --------------------------------------------

need_bins curl awk ar tar gunzip sha256sum
command -v zstd >/dev/null && HAVE_ZSTD=1 || HAVE_ZSTD=0

# Give up on a stalled mirror: no connection in 30s, or under 1KiB/s for 60s.
# Retry failures a few times before failing the run, connection resets
# included: plain --retry gives up on those. Every fetch writes to a file
# with -o, which curl truncates before a retry.
CURL_OPTS=(--fail --silent --show-error --location --proto '=https' --tlsv1.2
    --connect-timeout 30 --speed-limit 1024 --speed-time 60 --retry 3
    --retry-all-errors)

# ---------- version → codename ---------------------------------------

case "$UBUNTU_VERSION" in
	18.04) CODENAME=bionic ;;
	20.04) CODENAME=focal ;;
	22.04) CODENAME=jammy ;;
	24.04) CODENAME=noble ;;
	25.04) CODENAME=plucky ;;
	26.04) CODENAME=resolute ;;
	*) die "Unsupported Ubuntu version: $UBUNTU_VERSION" ;;
esac

if [[ $ARCH == amd64 ]]; then
	BASE_URL="https://archive.ubuntu.com/ubuntu"
else
	BASE_URL="https://ports.ubuntu.com/ubuntu-ports"
fi

# ---------- main -----------------------------------------------------

REPOS=("${CODENAME}-updates" "${CODENAME}-security" "${CODENAME}")

TMPDIR=$(mktemp -d "/tmp/$SCRIPT.XXXXXXXXXX")
readonly TMPDIR
cleanup()	{ [[ -d "$TMPDIR" ]] && rm -rf "$TMPDIR"; }
trap cleanup EXIT

log "Searching latest *generic* kernel for Ubuntu $UBUNTU_VERSION ($ARCH)…"

LATEST_PATH=""

for repo in "${REPOS[@]}"; do
	# Full path for the download …
	PKG_PATH="dists/$repo/main/binary-$ARCH/Packages.gz"
	# … and relative path as it appears inside the Release file
	PKG_PATH_REL="main/binary-$ARCH/Packages.gz"
	REL_URL="$BASE_URL/dists/$repo/Release"
	log "Checking $REL_URL"

	# Every pocket we search exists, so a failed fetch is a broken
	# or stalled mirror: fail rather than skip the digest check, or
	# move on to an older pocket and test the wrong kernel.
	curl "${CURL_OPTS[@]}" "$REL_URL" -o "$TMPDIR/Release" ||
		die "Can't fetch $REL_URL"
	EXPECTED_HASH=$(awk -v pk="$PKG_PATH_REL" '
		$1=="SHA256:" {tbl=1;next}
		tbl && $NF==pk {print $1;exit}' "$TMPDIR/Release") || true

	# Prefer the content-addressed by-hash path: the archive is a
	# pool of mirrors and dists/ files change several times a day,
	# so fetching Packages.gz by name can return a file that does
	# not match the Release we just read (the two requests may hit
	# different backends). The by-hash object for our Release is
	# immutable and retained across a few generations, so it can't
	# tear. Fall back to the named path if by-hash is unavailable.
	PKG_FETCHED=0
	if [[ -n $EXPECTED_HASH ]] &&
	    grep -q '^Acquire-By-Hash: yes' "$TMPDIR/Release"; then
		BYHASH_URL="$BASE_URL/dists/$repo/main/binary-$ARCH/by-hash/SHA256/$EXPECTED_HASH"
		log "Fetching Packages.gz by hash"
		curl "${CURL_OPTS[@]}" "$BYHASH_URL" -o "$TMPDIR/Packages.gz" &&
			PKG_FETCHED=1 ||
			log "by-hash fetch failed; falling back to named path"
	fi

	if [[ $PKG_FETCHED -eq 0 ]]; then
		curl "${CURL_OPTS[@]}" "$BASE_URL/$PKG_PATH" -o "$TMPDIR/Packages.gz" ||
			die "Can't fetch Packages.gz for $repo"
	fi

	if [[ -n $EXPECTED_HASH ]]; then
		[[ $(sha256sum "$TMPDIR/Packages.gz" | awk '{print $1}') == "$EXPECTED_HASH" ]] ||
			die "Checksum mismatch for Packages.gz (possible MITM)"
	else
		log "Release digest unavailable; skipping checksum validation (less secure)"
	fi

	if ! gunzip -c "$TMPDIR/Packages.gz" >"$TMPDIR/Packages" 2>/dev/null; then
		die "gunzip failed – archive not gzip? (unexpected for Ubuntu mirrors)"
	fi

	awk -v RS='' '
	    /(^|\n)Package: linux-image-[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic($|\n)/ {
	      ver=""; file=""
	      for (i=1;i<=NF;i++){
		if ($i=="Version:")  ver=$(i+1)
		if ($i=="Filename:") file=$(i+1)
	      }
	      if (ver && file) print ver, file
	    }' "$TMPDIR/Packages" > "$TMPDIR/candidates"

	if [[ -s $TMPDIR/candidates ]]; then
		LATEST_PATH=$(sort -V -k1,1 "$TMPDIR/candidates" | tail -1 | awk '{print $2}')
		log "Found candidate in $repo: ${LATEST_PATH##*/}"
		break
	fi
done

[[ -n $LATEST_PATH ]] || die "No linux-image-generic package found for $UBUNTU_VERSION/$ARCH"

DEB_URL="$BASE_URL/$LATEST_PATH"
DEB_FILE="$TMPDIR/${DEB_URL##*/}"

log "Downloading: $DEB_URL"
curl "${CURL_OPTS[@]}" "$DEB_URL" -o "$DEB_FILE"

log "Extracting .deb"
(
	cd "$TMPDIR"
	ar x "${DEB_FILE##*/}"
	if [[ -f data.tar.xz ]]; then tar -xf data.tar.xz
	elif [[ -f data.tar.zst ]]; then
		[[ $HAVE_ZSTD -eq 1 ]] || die "zstd archive but zstd binary missing"
		tar --use-compress-program=zstd -xf data.tar.zst
	elif [[ -f data.tar.gz ]]; then tar -xf data.tar.gz
	else die "Unknown data archive inside .deb"
	fi
)

KERNEL_VER=$(sed -nE 's/linux-image-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic)_.*/\1/p' \
		<<< "${DEB_FILE##*/}")
VMLINUZ="$TMPDIR/boot/vmlinuz-$KERNEL_VER"
[[ -f $VMLINUZ ]] || die "vmlinuz not found: $VMLINUZ"

if file -b "$VMLINUZ" | grep -qi '^gzip compressed'; then
	log "Kernel is gzip-compressed; decompressing…"
	DECOMPRESSED="$TMPDIR/Image-$KERNEL_VER"
	gunzip -c "$VMLINUZ" > "$DECOMPRESSED" \
		|| die "Failed to gunzip kernel"
	VMLINUZ="$DECOMPRESSED"
fi

log "Kernel ready: $VMLINUZ"
log "Handing off to ./krun.sh"

./krun.sh "$INITRAMFS" "$VMLINUZ" "$@"
