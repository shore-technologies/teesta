target           = "trusty"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# A build makes one profile: imx95 is the app as a signed loadable app for
# i.MX 95, qemu is Trusty firmware with the app built in and the runner that
# boots it under QEMU.
profiles          = "imx95,qemu"
profile_selection = "one"
artifacts         = ["lk.bin", "lk.elf", "run-qemu.sh", "{app}.app", "{app}.elf"]
measurements      = ["sha256:lk.bin", "sha256:lk.elf", "sha256:{app}.app", "sha256:{app}.elf"]
cache_volume      = "tee-trusty-source"
settings = {
  # The description of the app, teesta-trusty.toml in the applet, says how
  # the imx95 profile signs. NXP's published development key, which is
  # public, is pinned here for a description that names it.
  nxp_release_tag        = "android-16.0.0_2.0.0"
  nxp_key_url            = "https://raw.githubusercontent.com/nxp-imx-android/aosp_trusty_device_nxp_imx8m/android-16.0.0_2.0.0/project/keys"
  nxp_private_key_sha256 = "a9dc43c5c8cfe6819bbaeee300a225e5751862feccb797e9c6130d2f6226bf6f"
  nxp_public_key_sha256  = "9e7fee4ee2e635d4fa7a434080e4753cdf53f5cc00de089bd016ed3794805fa3"
}
