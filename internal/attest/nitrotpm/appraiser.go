// Package nitrotpm collects and appraises the attestation documents of
// Amazon EC2 instance attestation: documents that the Nitro hypervisor
// issues for the PCRs of the NitroTPM of an instance.
package nitrotpm

import (
	"context"
	"fmt"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/nitro"
)

const TEE = "nitrotpm"

// registers is the number of PCRs of a TPM 2.0.
const registers = 24

// profile is the attestation document of a NitroTPM: the document of a Nitro
// Enclave, signed under the same root, with the PCRs of the TPM in the field
// nitrotpm_pcrs. AWS defines one bank for them, SHA-384, which is the bank
// that nitro-tpm-pcr-compute computes. AWS documents no debug mode of an
// instance: the "Debug" that it lists for PCR16 is the use of that register,
// not a state of the instance. No emulator issues these documents.
var profile = nitro.Profile{
	TEE:      TEE,
	Service:  "NitroTPM",
	KeyType:  "AWS NitroTPM",
	PCRField: "nitrotpm_pcrs",
}

type Appraiser struct{}

func NewAppraiser() *Appraiser {
	return &Appraiser{}
}

func (appraiser *Appraiser) TEE() string {
	return TEE
}

// Registers: the PCRs of the SHA-384 bank of the TPM, PCR0 to PCR23.
func (appraiser *Appraiser) Registers() []string {
	names := make([]string, 0, registers)
	for index := 0; index < registers; index++ {
		names = append(names, fmt.Sprintf("PCR%d", index))
	}
	return names
}

// Appraise verifies an attestation document of a NitroTPM the way the
// document of a Nitro Enclave is verified: against the AWS root pinned in the
// binary, or against options.EmulationRoot alone when that is set. A
// document that states another digest than SHA384 is rejected, so every
// register that is reported is a SHA-384 value.
func (appraiser *Appraiser) Appraise(ctx context.Context, evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	return nitro.Appraise(ctx, profile, evidence, options)
}
