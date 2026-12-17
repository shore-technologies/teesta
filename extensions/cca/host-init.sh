#!/bin/busybox sh
# PID 1 of the CCA host (DEVELOPMENT ONLY): the normal-world Linux whose KVM
# talks to TF-RMM (RMI) and launches the realm with kvmtool. The realm is
# reachable from this host at 10.10.0.2 over tap0; nothing relays its ports
# to the outside, the console is the interface.
#
# The kernel command line may set cca.realm_mem=<MiB> and cca.realm_cpus=<n>.
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t tmpfs tmpfs /tmp
ip link set lo up
mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200

mem=512
cpus=1
# shellcheck disable=SC2013 # one argument per word
for arg in $(cat /proc/cmdline); do
	case $arg in
	cca.realm_mem=*) mem=${arg#*=} ;;
	cca.realm_cpus=*) cpus=${arg#*=} ;;
	esac
done

echo "cca-host: $(uname -r)"
dmesg | grep -E 'RMI|RMM|kvm' | sed 's/^/cca-host: /'

# kvmtool creates tap0 but leaves its link down; writes to a down tap fail
# with EIO, which stalls the realm's TX queue for good. Bring it up as soon
# as it exists (long before the realm's kernel brings up eth0).
(
	until ip link set tap0 up 2>/dev/null; do sleep 0.2; done
	# kvmtool's host_ip is not applied on this stack: assign it here.
	ip addr show tap0 | grep -q 10.10.0.1 || ip addr add 10.10.0.1/24 dev tap0
	echo "cca-host: tap0 up"
) &

# A request disk that the launcher attached to this host goes on to the
# realm read-only; the guest tool of the realm answers it on the console.
request=
for disk in /dev/vd?; do
	[ -b "$disk" ] || continue
	if [ "$(head -c 16 "$disk" 2>/dev/null)" = "TEESTA-REQUEST-1" ]; then
		request=$disk
		break
	fi
done

echo "cca-host: launching the realm (${mem} MiB, ${cpus} vCPU${request:+, request disk ${request}})"
date +%s >/tmp/realm-start
# shellcheck disable=SC2086 # the disk option is absent without a request disk
lkvm run --realm -c "$cpus" -m "$mem" \
	-k /realm/Image -i /realm/initrd.cpio.gz \
	--console virtio --virtio-transport pci --irqchip=gicv3-its \
	-n mode=tap,tapif=tap0,host_ip=10.10.0.1,guest_mac=7e:fe:c6:75:5e:56 \
	${request:+--disk "${request},ro"} \
	-p "$(cat /realm/cmdline)"
echo "cca-host: realm exited with $? after $(($(date +%s) - $(cat /tmp/realm-start))) s"
sync
poweroff -f
