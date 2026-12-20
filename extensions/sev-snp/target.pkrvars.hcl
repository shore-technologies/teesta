target           = "sev-snp"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# The qemu profile adds the script that boots the same image under QEMU
# outside a TEE.
profiles          = "qemu"
profile_selection = "any"
artifacts         = ["vmlinuz", "initrd.cpio.gz", "cmdline.txt", "firmware.fd", "launch.json", "run-qemu.sh"]
measurements      = ["LAUNCH_DIGEST"]
settings = {
  image_format       = "direct"
  kernel_cmdline     = "console=ttyS0 rdinit=/init"
  payload_entrypoint = "/payload/run"
  firmware           = "/usr/share/ovmf/OVMF.amdsev.fd"
  sev_vcpus          = "1"
  sev_vcpu_type      = "EPYC-v4"
  guest_modules      = "tsm,sev-guest"
}
