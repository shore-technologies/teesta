package nitrotpm

import "io"

// The command transport of this package, for collectors of other evidence
// that a TPM 2.0 issues. Nothing here is specific to the NitroTPM.

// Structure tags of a command without and with an authorization area.
const (
	TagNoSessions = tagNoSessions
	TagSessions   = tagSessions
)

// Capabilities of TPM2_GetCapability and a property that collectors read.
const (
	CapabilityHandles   = capabilityHandles
	PropertyNVBufferMax = propertyNVBufferMax
	HandleOwner         = handleOwner
)

// Transport sends commands to an open TPM device of Linux.
type Transport struct {
	tpm tpm
}

// NewTransport returns the transport of a device on which one write is one
// command and the read that follows returns its response.
func NewTransport(device io.ReadWriter) *Transport {
	return &Transport{tpm: tpm{device: device}}
}

// Execute sends a command, again while the TPM answers that it is busy, and
// returns what follows the header of the response. The name is that of the
// command in error messages.
func (transport *Transport) Execute(name string, command []byte) ([]byte, error) {
	return transport.tpm.execute(name, command)
}

// Capability asks for count entries of a capability from a property on. It
// returns the 32-bit values of the answer and whether the TPM has more;
// width is the number of values of one entry.
func (transport *Transport) Capability(capability, property, count uint32, width int) ([]uint32, bool, error) {
	return transport.tpm.capability(capability, property, count, width)
}

// Property returns a property of the TPM, and whether the TPM has it.
func (transport *Transport) Property(property uint32) (uint32, bool, error) {
	return transport.tpm.property(property)
}

// Command encodes a command from its tag, its code and what follows the
// header.
func Command(tag uint16, code uint32, parts ...[]byte) []byte {
	return encode(tag, code, parts...)
}

// Password is the authorization area of a command with one password
// session.
func Password(auth []byte) []byte {
	return password(auth)
}

// Sized is a TPM2B: a 16-bit size and that many bytes.
func Sized(value []byte) []byte {
	return sized(value)
}

// Parameters returns the parameter area of a response to a command with a
// session.
func Parameters(name string, body []byte) ([]byte, error) {
	return parameters(name, body)
}

// ResponseCode is the response code of a command that the TPM refused, or
// zero for another error.
func ResponseCode(err error) uint32 {
	return responseCode(err)
}

// OpenDevice opens a TPM device of Linux for blocking reads and writes. The
// error of a device that does not exist is fs.ErrNotExist.
func OpenDevice(path string) (io.ReadWriteCloser, error) {
	return openDevice(path)
}
