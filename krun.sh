#!/bin/bash

Script=${0##*/}

function usage
{
	echo "usage: $Script initramfs_path kernel_path cmd_line" 1>&2
	echo "KRUN_APPEND in the environment adds kernel parameters," 1>&2
	echo "as in KRUN_APPEND=ipv6.disable=1" 1>&2
	echo "KRUN_MEM sets the guest memory, 512M by default" 1>&2
	exit 1
}

if [ $# -lt 3 ]; then
   usage
fi

initramfs="$1"
kernel="$2"
shift 2
bin="$1"
cmdline="$*"

function qemu {
	# The initramfs stays in RAM, and t_ringbuf_max needs 64 MiB beside it.
	mem=${KRUN_MEM:-512M}
	# Kexec handover (7.x kernels) reserves scratch memory at boot that
	# only movable pages may use: about 290 MiB of a 512 MiB guest. That
	# leaves t_ringbuf_max too little for a 64 MiB ringbuf, intermittently.
	# Older kernels pass kho=off to init as an environment variable.
	append="kho=off ${KRUN_APPEND:-}"
	case "$(file -b "$kernel" | awk '{print $3}')" in
	x86)
		kvm=""
		if grep -qwE 'vmx|svm' /proc/cpuinfo && [ -e /dev/kvm ]; then
			kvm="-enable-kvm"
		fi
		qemu-system-x86_64						\
			-m "$mem"						\
			-initrd "$initramfs"					\
			-kernel "$kernel"					\
			-nographic						\
			--append "console=ttyS0 quiet TERM=dumb $append $cmdline"	\
			$kvm
		;;
	ARM64)
		qemu-system-aarch64						\
			-m "$mem"						\
			-machine virt						\
			-cpu cortex-a57						\
			-initrd "$initramfs"					\
			-kernel "$kernel"					\
			-nographic						\
			--append "console=ttyAMA0 quiet TERM=dumb $append $cmdline"
		;;
	*)
		echo unknown kernel image arch 1>&2; exit 1;;
	esac
}

exitcode=1
while read -r line
do
	line="$(tr -d '\r' <<< "$line")"
	echo "$line"
	if grep -q "^$bin exited with " <<< "$line"; then
		exitcode="$(awk '{print $4}' <<< "$line")"
	fi
done < <(qemu)

echo exited with "$exitcode"

exit $((exitcode))
