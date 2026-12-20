target           = "nitro"
payload_kind     = "dir"
payload_source   = ""
payload_required = true
# The qemu profile adds the files that boot the same enclave image under
# QEMU's nitro-enclave machine.
profiles          = "qemu"
profile_selection = "any"
artifacts         = ["enclave.eif", "build.json", "pcrs.json", "run-qemu.sh", "emulator.Dockerfile"]
measurements      = ["PCR0", "PCR1", "PCR2"]
docker_socket     = true
settings = {
  eif_name = "enclave.eif"
}
