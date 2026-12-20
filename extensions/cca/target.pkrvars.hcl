target           = "cca"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# The qemu profile is the only one: the stack and its runner boot under
# QEMU's emulation of Arm CCA.
profiles     = "qemu"
artifacts    = ["flash.bin", "Image", "host-initrd.cpio.gz", "realm-initrd.cpio.gz", "realm-cmdline.txt", "run-qemu.sh"]
measurements = ["RIM"]
cache_volume = "tee-cca-cache"
settings = {
  payload_entrypoint = "/payload/run"
  realm_cmdline      = "console=hvc0 quiet loglevel=4"
}
