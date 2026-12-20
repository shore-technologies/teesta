# Local AWS Nitro Enclaves emulator: QEMU's nitro-enclave machine plus the
# rust-vmm vhost-device-vsock backend it needs. DEVELOPMENT ONLY: the EIF and
# its PCRs are real, the attestation documents of the emulated NSM are not
# signed by AWS.
#
#   docker build -t tee-nitro-qemu -f emulator.Dockerfile .
#
# -M nitro-enclave (QEMU >= 9.2: EIF boot, virtio-nsm, vhost-user-vsock) is
# only compiled in when QEMU is built with libcbor and gnutls, which distro
# packages usually are not. So stage 1 builds qemu-system-x86_64 from the
# upstream release tarball (pinned by sha256); stage 2 takes
# vhost-device-vsock and socat from Debian. The entrypoint is the run-qemu.sh
# of the output directory, which is mounted on /output: the image holds no
# value of a build and boots the output of any. The script needs /dev/kvm and
# the host's vsock loopback (vsock_loopback module, hence --network host).
ARG DEBIAN_IMAGE=debian:sid

# ---------------------------------------------------------------------------
FROM ${DEBIAN_IMAGE} AS qemu

ARG QEMU_VERSION=11.1.2
ARG QEMU_SHA256=731b5681e4bb18be313231579b8efd0296c5b015fa36dc533874b639ba838016

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl xz-utils build-essential pkg-config ninja-build meson \
      python3 python3-venv python3-setuptools bzip2 flex bison \
      libglib2.0-dev libpixman-1-dev libfdt-dev zlib1g-dev \
      libcbor-dev libgnutls28-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN curl -fsSLo qemu.tar.xz "https://download.qemu.org/qemu-${QEMU_VERSION}.tar.xz" \
 && echo "${QEMU_SHA256}  qemu.tar.xz" | sha256sum -c - \
 && tar -xJf qemu.tar.xz && rm qemu.tar.xz

WORKDIR /src/qemu-${QEMU_VERSION}
RUN ./configure --prefix=/opt/qemu --target-list=x86_64-softmmu \
      --enable-kvm --enable-libcbor --enable-gnutls --enable-fdt=system --enable-vhost-user \
      --disable-docs --disable-werror --disable-sdl --disable-gtk --disable-vnc --disable-opengl \
      --disable-spice --disable-curses --disable-libusb --disable-usb-redir --disable-xen \
 && make -j"$(nproc)" install \
 && /opt/qemu/bin/qemu-system-x86_64 -machine help | grep -q '^nitro-enclave '

# ---------------------------------------------------------------------------
FROM ${DEBIAN_IMAGE}

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      vhost-device-vsock socat ca-certificates procps \
      libglib2.0-0t64 libpixman-1-0 libfdt1 zlib1g libcbor0.10 libgnutls30t64 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=qemu /opt/qemu /opt/qemu
ENV PATH=/opt/qemu/bin:$PATH
RUN qemu-system-x86_64 --version \
 && qemu-system-x86_64 -machine help | grep -q '^nitro-enclave ' \
 && qemu-system-x86_64 -device help | grep -q virtio-nsm \
 && vhost-device-vsock --version

WORKDIR /output
ENTRYPOINT ["bash", "/output/run-qemu.sh"]
