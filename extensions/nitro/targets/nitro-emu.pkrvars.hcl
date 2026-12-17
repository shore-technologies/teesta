target         = "nitro-emu"
family         = "nitro"
payload_kind   = "dir"
payload_source = ""
guest_tool     = "teesta-linux-amd64"
artifacts      = ["enclave.eif", "build.json", "pcrs.json", "run-emu.sh", "emulator.Dockerfile"]
measurements   = ["PCR0", "PCR1", "PCR2"]
docker_socket  = true
settings = {
  eif_name          = "enclave.eif"
  nitro_emu         = "true"
  attest_vsock_port = "9100"
  request_wait      = "60s"
}
