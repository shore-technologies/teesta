package nitrotpm

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/shore-technologies/teesta/internal/attest/nitro"
)

// The request path is that of nitro-tpm-attest of aws/NitroTPM-Tools
// (nitro-tpm-attest/src): the request of the NSM API is written into an NV
// index of the TPM, a vendor command makes the hypervisor replace it with
// the response, and the response is read back from the index. The tool sends
// the standard commands through the TSS and the vendor command as raw bytes;
// here every command is encoded by hand, as Part 3 of the TPM 2.0 library
// specification defines it.

// Structure tags, command codes, handles, capabilities and properties of
// the TPM 2.0 library specification (Part 2).
const (
	tagNoSessions uint16 = 0x8001
	tagSessions   uint16 = 0x8002

	commandNVUndefineSpace uint32 = 0x00000122
	commandNVDefineSpace   uint32 = 0x0000012a
	commandNVWrite         uint32 = 0x00000137
	commandNVRead          uint32 = 0x0000014e
	commandGetCapability   uint32 = 0x0000017a
	commandFirst           uint32 = 0x0000011f

	handleOwner    uint32 = 0x40000001
	handlePassword uint32 = 0x40000009
	nvIndexFirst   uint32 = 0x01000000
	nvIndexLast    uint32 = 0x01ffffff

	capabilityHandles    uint32 = 0x00000001
	capabilityCommands   uint32 = 0x00000002
	capabilityProperties uint32 = 0x00000006

	propertyNVIndexMax  uint32 = 0x00000117
	propertyNVBufferMax uint32 = 0x0000012c

	algorithmSHA512 uint16 = 0x000d
	// TPMA_NV_AUTHWRITE and TPMA_NV_AUTHREAD: the authorization value of
	// the index authorizes writing and reading it.
	nvAttributes uint32 = 0x00040004

	responseNVDefined uint32 = 0x0000014c
	responseYielded   uint32 = 0x00000908
	responseTesting   uint32 = 0x0000090a
	responseRetry     uint32 = 0x00000922
)

const (
	// commandNSMRequest is TPM2_VENDOR_AWS_NSM_REQUEST of nitro-tpm-attest:
	// it takes an NV index twice, as the object that authorizes and as the
	// buffer, and has the hypervisor answer the request in the buffer.
	commandNSMRequest uint32 = 0x20000001
	// commandMask selects the command index and the vendor bit of a
	// TPMA_CC, which together are the command code.
	commandMask uint32 = 0x2000ffff
	// responseUnsupported is TPM_RC_COMMAND_CODE of the resource manager
	// of the kernel: before Linux 6.3, /dev/tpmrm0 passes no vendor command
	// to the TPM.
	responseUnsupported uint32 = 0x000b0143

	// bufferBaseSize is the size that nitro-tpm-attest gives the buffer for
	// a document without parameters; the parameters, which the document
	// echoes, are added to it.
	bufferBaseSize = 5 * 1024
	// bufferSize is the buffer of a request with a public_key and a nonce
	// of 32 bytes each.
	bufferSize = bufferBaseSize + 64
	// chunkMaxSize is the largest TPM2B_MAX_NV_BUFFER.
	chunkMaxSize = 2048
	// authSize is the largest authorization value of an index whose name
	// algorithm is SHA-512.
	authSize = 64
	// maxSubmissions is how often a command is sent while the TPM answers
	// that it is busy, as the TSS and nitro-tpm-attest do.
	maxSubmissions = 5
	// responseMaxSize is the largest message of the TPM devices of Linux.
	responseMaxSize = 4096
	// maxReservations bounds the search for a free NV index.
	maxReservations = 64
	// capabilityPage is the number of entries asked for at a time.
	capabilityPage = 254
)

var responseNames = map[uint32]string{
	0x00000143:          "TPM_RC_COMMAND_CODE: the TPM does not know the command",
	0x0000014b:          "TPM_RC_NV_SPACE: the TPM has no room for another NV index",
	responseNVDefined:   "TPM_RC_NV_DEFINED: the NV index exists",
	responseYielded:     "TPM_RC_YIELDED: the TPM is busy",
	responseTesting:     "TPM_RC_TESTING: the TPM is busy",
	responseRetry:       "TPM_RC_RETRY: the TPM is busy",
	0x0000098e:          "TPM_RC_AUTH_FAIL: the authorization was refused",
	0x000009a2:          "TPM_RC_BAD_AUTH: the authorization was refused; an owner hierarchy with a password is not supported",
	responseUnsupported: "the kernel does not pass the command to the TPM",
}

// responseError is the response code of a command that failed.
type responseError struct {
	command string
	code    uint32
}

func (failure *responseError) Error() string {
	if name, known := responseNames[failure.code]; known {
		return fmt.Sprintf("%s failed with response code %#x (%s)", failure.command, failure.code, name)
	}
	return fmt.Sprintf("%s failed with response code %#x", failure.command, failure.code)
}

func responseCode(err error) uint32 {
	var failure *responseError
	if errors.As(err, &failure) {
		return failure.code
	}
	return 0
}

// tpm sends commands to a TPM device of Linux: a command is one write and
// its response is one read.
type tpm struct {
	device io.ReadWriter
}

func encode(tag uint16, code uint32, parts ...[]byte) []byte {
	command := make([]byte, 10)
	binary.BigEndian.PutUint16(command, tag)
	binary.BigEndian.PutUint32(command[6:], code)
	for _, part := range parts {
		command = append(command, part...)
	}
	binary.BigEndian.PutUint32(command[2:], uint32(len(command)))
	return command
}

func u16(value uint16) []byte {
	return binary.BigEndian.AppendUint16(nil, value)
}

func u32(values ...uint32) []byte {
	var encoded []byte
	for _, value := range values {
		encoded = binary.BigEndian.AppendUint32(encoded, value)
	}
	return encoded
}

// sized is a TPM2B: a 16-bit size and that many bytes.
func sized(value []byte) []byte {
	return append(u16(uint16(len(value))), value...)
}

// password is the authorization area of a command with one password
// session (Part 1, "Password Authorizations"): the handle TPM_RS_PW, an
// empty nonce, no session attributes and the authorization value.
func password(auth []byte) []byte {
	area := u32(handlePassword)
	area = append(area, 0, 0, 0)
	area = append(area, sized(auth)...)
	return append(u32(uint32(len(area))), area...)
}

// transmit sends a command once and returns the tag, the response code and
// what follows the header of the response.
func (tpm *tpm) transmit(name string, command []byte) (uint16, uint32, []byte, error) {
	if written, err := tpm.device.Write(command); err != nil {
		return 0, 0, nil, fmt.Errorf("send %s: %w", name, err)
	} else if written != len(command) {
		return 0, 0, nil, fmt.Errorf("send %s: the device took %d of %d bytes", name, written, len(command))
	}
	response := make([]byte, responseMaxSize)
	length, err := tpm.device.Read(response)
	if err != nil && !(errors.Is(err, io.EOF) && length != 0) {
		if errors.Is(err, io.EOF) {
			return 0, 0, nil, fmt.Errorf("%s: the device returned no response", name)
		}
		return 0, 0, nil, fmt.Errorf("read the response to %s: %w", name, err)
	}
	response = response[:length]
	if length < 10 {
		return 0, 0, nil, fmt.Errorf("%s: a response of %d bytes is shorter than the header of a TPM response", name, length)
	}
	tag := binary.BigEndian.Uint16(response)
	if tag != tagNoSessions && tag != tagSessions {
		return 0, 0, nil, fmt.Errorf("%s: the device did not answer as a TPM 2.0 (response tag %#04x)", name, tag)
	}
	if size := binary.BigEndian.Uint32(response[2:]); size != uint32(length) {
		return 0, 0, nil, fmt.Errorf("%s: the response states %d bytes and has %d", name, size, length)
	}
	return tag, binary.BigEndian.Uint32(response[6:]), response[10:], nil
}

// execute sends a command, again while the TPM answers that it is busy, and
// returns what follows the header of the response.
func (tpm *tpm) execute(name string, command []byte) ([]byte, error) {
	for submission := 1; ; submission++ {
		tag, code, body, err := tpm.transmit(name, command)
		if err != nil {
			return nil, err
		}
		if code == 0 {
			if tag != binary.BigEndian.Uint16(command) {
				return nil, fmt.Errorf("%s: the response has tag %#04x, the command has %#04x", name, tag, binary.BigEndian.Uint16(command))
			}
			return body, nil
		}
		busy := code == responseRetry || code == responseTesting || code == responseYielded
		if !busy || submission == maxSubmissions {
			return nil, &responseError{command: name, code: code}
		}
	}
}

// parameters returns the parameter area of a response to a command with a
// session, which a 32-bit size precedes and the authorization area follows.
func parameters(name string, body []byte) ([]byte, error) {
	if len(body) < 4 {
		return nil, fmt.Errorf("%s: the response has no parameter size", name)
	}
	size := binary.BigEndian.Uint32(body)
	if uint64(size) > uint64(len(body)-4) {
		return nil, fmt.Errorf("%s: the response states %d bytes of parameters and has %d", name, size, len(body)-4)
	}
	return body[4 : 4+size], nil
}

// capability asks for values of one capability from a property on. It
// returns the 32-bit values of the answer and whether the TPM has more.
// width is the number of values of one entry.
func (tpm *tpm) capability(capability, property uint32, count uint32, width int) ([]uint32, bool, error) {
	const name = "TPM2_GetCapability"
	body, err := tpm.execute(name, encode(tagNoSessions, commandGetCapability, u32(capability, property, count)))
	if err != nil {
		return nil, false, err
	}
	if len(body) < 9 {
		return nil, false, fmt.Errorf("%s: the response of %d bytes has no capability data", name, len(body))
	}
	if answered := binary.BigEndian.Uint32(body[1:]); answered != capability {
		return nil, false, fmt.Errorf("%s: the response is for capability %#x, not %#x", name, answered, capability)
	}
	entries := binary.BigEndian.Uint32(body[5:])
	data := body[9:]
	if uint64(entries)*uint64(width)*4 != uint64(len(data)) {
		return nil, false, fmt.Errorf("%s: the response states %d entries in %d bytes", name, entries, len(data))
	}
	values := make([]uint32, 0, len(data)/4)
	for offset := 0; offset < len(data); offset += 4 {
		values = append(values, binary.BigEndian.Uint32(data[offset:]))
	}
	return values, body[0] != 0, nil
}

// property returns a property of the TPM, and whether the TPM has it.
func (tpm *tpm) property(property uint32) (uint32, bool, error) {
	values, _, err := tpm.capability(capabilityProperties, property, 1, 2)
	if err != nil {
		return 0, false, err
	}
	// The TPM answers with the next property that it has.
	if len(values) < 2 || values[0] != property {
		return 0, false, nil
	}
	return values[1], true, nil
}

// supports reports whether the TPM lists a command among those that it
// implements.
func (tpm *tpm) supports(command uint32) (bool, error) {
	next := commandFirst
	for page := 0; page < 1024; page++ {
		attributes, more, err := tpm.capability(capabilityCommands, next, capabilityPage, 1)
		if err != nil {
			return false, err
		}
		for _, attribute := range attributes {
			if attribute&commandMask == command {
				return true, nil
			}
		}
		if !more || len(attributes) == 0 {
			return false, nil
		}
		next = attributes[len(attributes)-1]&commandMask + 1
	}
	return false, errors.New("TPM2_GetCapability: the list of commands of the TPM does not end")
}

// freeIndex returns the first NV index from start on that is not defined.
func (tpm *tpm) freeIndex(start uint32) (uint32, error) {
	defined := map[uint32]bool{}
	next := start
	for page := 0; ; page++ {
		if page == 1024 {
			return 0, errors.New("TPM2_GetCapability: the list of NV indexes of the TPM does not end")
		}
		handles, more, err := tpm.capability(capabilityHandles, next, capabilityPage, 1)
		if err != nil {
			return 0, err
		}
		for _, handle := range handles {
			defined[handle] = true
		}
		if !more || len(handles) == 0 || handles[len(handles)-1] >= nvIndexLast {
			break
		}
		next = handles[len(handles)-1] + 1
	}
	for handle := start; handle >= start && handle <= nvIndexLast; handle++ {
		if !defined[handle] {
			return handle, nil
		}
	}
	return 0, errors.New("the TPM has no free NV index")
}

// define defines the buffer at an NV index, as nitro-tpm-attest does: in
// the owner hierarchy, whose password is empty, read and written with the
// authorization value of the index. It reports false when the index exists.
func (tpm *tpm) define(index uint32, auth []byte, size int) (bool, error) {
	public := u32(index)
	public = append(public, u16(algorithmSHA512)...)
	public = append(public, u32(nvAttributes)...)
	public = append(public, sized(nil)...)
	public = append(public, u16(uint16(size))...)
	_, err := tpm.execute("TPM2_NV_DefineSpace", encode(tagSessions, commandNVDefineSpace,
		u32(handleOwner), password(nil), sized(auth), sized(public)))
	if responseCode(err) == responseNVDefined {
		return false, nil
	}
	return err == nil, err
}

// reserve defines the buffer at the first free NV index. Defining is what
// reserves the index: when another process takes it first, the search goes
// on behind it.
func (tpm *tpm) reserve(ctx context.Context, auth []byte, size int) (uint32, error) {
	start := nvIndexFirst
	for attempt := 0; attempt < maxReservations; attempt++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		index, err := tpm.freeIndex(start)
		if err != nil {
			return 0, err
		}
		defined, err := tpm.define(index, auth, size)
		if err != nil {
			return 0, err
		}
		if defined {
			return index, nil
		}
		start = index + 1
	}
	return 0, fmt.Errorf("no NV index could be reserved in %d attempts", maxReservations)
}

func (tpm *tpm) undefine(index uint32) error {
	_, err := tpm.execute("TPM2_NV_UndefineSpace", encode(tagSessions, commandNVUndefineSpace,
		u32(handleOwner, index), password(nil)))
	return err
}

func (tpm *tpm) write(index uint32, auth, data []byte, offset int) error {
	_, err := tpm.execute("TPM2_NV_Write", encode(tagSessions, commandNVWrite,
		u32(index, index), password(auth), sized(data), u16(uint16(offset))))
	return err
}

func (tpm *tpm) read(index uint32, auth []byte, size, offset int) ([]byte, error) {
	const name = "TPM2_NV_Read"
	body, err := tpm.execute(name, encode(tagSessions, commandNVRead,
		u32(index, index), password(auth), u16(uint16(size)), u16(uint16(offset))))
	if err != nil {
		return nil, err
	}
	data, err := parameters(name, body)
	if err != nil {
		return nil, err
	}
	if len(data) < 2 || int(binary.BigEndian.Uint16(data)) != len(data)-2 {
		return nil, fmt.Errorf("%s: the response does not hold one buffer", name)
	}
	data = data[2:]
	if len(data) > size {
		return nil, fmt.Errorf("%s: the TPM returned %d bytes for a read of %d", name, len(data), size)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s: the TPM returned nothing for a read of %d bytes", name, size)
	}
	return data, nil
}

// nsmRequest has the hypervisor answer the request in the buffer.
func (tpm *tpm) nsmRequest(index uint32, auth []byte) error {
	_, err := tpm.execute("the NitroTPM attestation command", encode(tagSessions, commandNSMRequest,
		u32(index, index), password(auth)))
	return err
}

// newAuth returns the authorization value of a buffer: random, of the
// largest size. A TPM drops the zeros at the end of an authorization value
// and of a password, so the value does not end with one and is the same in
// both forms.
func newAuth() ([]byte, error) {
	auth := make([]byte, authSize)
	if _, err := rand.Read(auth); err != nil {
		return nil, err
	}
	auth[authSize-1] |= 1
	return auth, nil
}

// exchange sends a request of the NSM API through the TPM and returns the
// attestation document of the response. vendor sends the vendor command; it
// is given the index and its authorization value.
//
// The buffer is an NV index, which stays in the TPM until it is undefined:
// it is undefined on every way out, also when the context ends. A command
// that the TPM is executing cannot be interrupted; the context is looked at
// between commands.
func (tpm *tpm) exchange(ctx context.Context, request []byte, size int, vendor func(index uint32, auth []byte) error) (document []byte, err error) {
	limit, exists, err := tpm.property(propertyNVIndexMax)
	if err != nil {
		return nil, err
	}
	if !exists || int64(limit) < int64(size) {
		return nil, fmt.Errorf("the TPM takes NV indexes of at most %d bytes; the attestation buffer needs %d", limit, size)
	}
	chunk := chunkMaxSize
	if reported, exists, err := tpm.property(propertyNVBufferMax); err != nil {
		return nil, err
	} else if exists && reported < chunkMaxSize {
		chunk = int(reported)
	}
	if chunk == 0 {
		return nil, errors.New("the TPM reports an NV buffer of 0 bytes")
	}
	auth, err := newAuth()
	if err != nil {
		return nil, fmt.Errorf("generate the authorization value of the buffer: %w", err)
	}
	index, err := tpm.reserve(ctx, auth, size)
	if err != nil {
		return nil, err
	}
	defer func() {
		if failure := tpm.undefine(index); failure != nil {
			document = nil
			err = errors.Join(err, fmt.Errorf("NV index %#08x stays in the TPM until it is undefined (tpm2_nvundefine %#08x): %w", index, index, failure))
		}
	}()

	for offset := 0; offset < len(request); offset += chunk {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(offset+chunk, len(request))
		if err := tpm.write(index, auth, request[offset:end], offset); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := vendor(index, auth); err != nil {
		return nil, err
	}
	var response []byte
	for len(response) < size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := tpm.read(index, auth, min(chunk, size-len(response)), len(response))
		if err != nil {
			return nil, err
		}
		response = append(response, data...)
		document, err := nitro.AttestationResponse(response)
		if errors.Is(err, nitro.ErrIncompleteResponse) {
			continue
		}
		return document, err
	}
	return nil, fmt.Errorf("the response does not end within the %d bytes of the attestation buffer", size)
}
