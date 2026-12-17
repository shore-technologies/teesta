target         = "trusty-qemu"
family         = "trusty"
payload_kind   = "dir"
payload_source = ""
artifacts      = ["lk.bin", "lk.elf"]
measurements   = ["sha256:lk.bin", "sha256:lk.elf"]
cache_volume   = "tee-trusty-source"
settings = {
  trusty_project      = "qemu-generic-arm64-test-debug"
  app_mode            = "builtin"
  registration_file   = "trusty/device/arm/generic-arm64/project/generic-arm-inc.mk"
  registration_anchor = "TRUSTY_BUILTIN_USER_TASKS := \\\n"
}
