target           = "cvm"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# Each profile is a cloud service, except qemu, which adds the script that
# boots the disk under QEMU outside a TEE. Every profile is built unless a
# build selects some.
profiles  = "aws-ec2,aws-snp,gcp-tdx,gcp-snp,azure-snp,azure-tdx,qemu"
artifacts = ["disk.raw", "disk.vhd", "disk.raw.tar.gz", "guest.efi", "vmlinuz", "initrd.cpio.gz", "cmdline.txt", "firmware.fd", "launch.json", "services.json", "run-qemu.sh"]
measurements = [
  "aws-ec2.PCR4", "aws-ec2.PCR12",
  "aws-snp.MEASUREMENT",
  "gcp-tdx.MRTD", "gcp-tdx.RTMR1", "gcp-tdx.RTMR2",
  "gcp-snp.MEASUREMENT",
  "azure-snp.PCR11", "azure-snp.PARAVISOR",
  "azure-tdx.PCR11", "azure-tdx.PARAVISOR",
]
settings = {
  kernel_cmdline     = "console=ttyS0 rdinit=/init"
  payload_entrypoint = "/payload/run"
  firmware           = "/usr/share/ovmf/OVMF.fd"
  disk_size_mib      = "1024"
  guest_modules      = "tsm,sev-guest,tdx-guest,nvme,hv_storvsc"
}
