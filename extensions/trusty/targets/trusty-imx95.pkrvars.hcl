target         = "trusty-imx95"
family         = "trusty"
payload_kind   = "dir"
payload_source = ""
artifacts      = ["{app}.app", "{app}.elf"]
measurements   = ["sha256:{app}.app", "sha256:{app}.elf"]
cache_volume   = "tee-trusty-source"
settings = {
  trusty_project         = "generic-arm64"
  app_mode               = "loadable"
  registration_file      = "trusty/device/arm/generic-arm64/project/generic-arm64.mk"
  registration_anchor    = ""
  nxp_release_tag        = "android-16.0.0_2.0.0"
  nxp_key_url            = "https://raw.githubusercontent.com/nxp-imx-android/aosp_trusty_device_nxp_imx8m/android-16.0.0_2.0.0/project/keys"
  nxp_private_key_sha256 = "a9dc43c5c8cfe6819bbaeee300a225e5751862feccb797e9c6130d2f6226bf6f"
  nxp_public_key_sha256  = "9e7fee4ee2e635d4fa7a434080e4753cdf53f5cc00de089bd016ed3794805fa3"
}
