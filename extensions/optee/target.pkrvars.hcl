target           = "optee"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# The qemu profile is the only one: the stack and its runner boot under
# QEMU's emulation of Arm TrustZone.
profiles = "qemu"
# One <uuid>.ta for each trusted application of the project is written next
# to the artifacts; SHA256SUMS and the measurements cover them.
artifacts    = ["flash.bin", "Image", "initrd.cpio.gz", "cmdline.txt", "run-qemu.sh"]
measurements = ["flash_sha256", "kernel_sha256", "initrd_sha256"]
cache_volume = "tee-optee-cache"
settings = {
  optee_config   = "teesta-optee.toml"
  kernel_cmdline = "console=ttyAMA0 loglevel=4 rdinit=/init"
}
