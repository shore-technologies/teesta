target         = "cca-emu"
family         = "cca"
payload_kind   = "dir"
payload_source = ""
guest_tool     = "teesta-linux-arm64"
artifacts      = ["flash.bin", "Image", "host-initrd.cpio.gz", "realm-initrd.cpio.gz", "realm-cmdline.txt", "run-emu.sh"]
measurements   = ["RIM"]
cache_volume   = "tee-cca-cache"
settings = {
  payload_entrypoint = "/payload/run"
  realm_cmdline      = "console=hvc0 quiet loglevel=4"
}
