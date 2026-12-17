target         = "sev-snp"
family         = "sev"
payload_kind   = "dir"
payload_source = ""
guest_tool     = "teesta-linux-amd64"
artifacts      = ["vmlinuz", "initrd.cpio.gz", "cmdline.txt", "firmware.fd", "launch.json"]
measurements   = ["LAUNCH_DIGEST"]
settings = {
  image_format       = "direct"
  kernel_cmdline     = "console=ttyS0 rdinit=/init"
  payload_entrypoint = "/payload/run"
  firmware           = "/usr/share/ovmf/OVMF.amdsev.fd"
  sev_vcpus          = "1"
  sev_vcpu_type      = "EPYC-v4"
  guest_modules      = "tsm,sev-guest"
}
