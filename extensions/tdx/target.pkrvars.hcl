target           = "tdx"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# The qemu profile adds the script that boots the same image under QEMU
# outside a TEE.
profiles          = "qemu"
profile_selection = "any"
artifacts         = ["guest.efi", "vmlinuz", "initrd.cpio.gz", "cmdline.txt", "firmware.fd", "launch.json", "run-qemu.sh"]
measurements      = ["MRTD", "RTMR0", "RTMR1", "RTMR2"]
settings = {
  image_format       = "uki"
  kernel_cmdline     = "console=ttyS0 rdinit=/init"
  payload_entrypoint = "/payload/run"
  firmware           = "/usr/share/ovmf/OVMF.fd"
  tdx_vcpus          = "1"
  tdx_min_memory_mib = "2817"
  guest_modules      = "tsm,tdx-guest"
}
