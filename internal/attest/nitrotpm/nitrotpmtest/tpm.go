package nitrotpmtest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"github.com/shore-technologies/teesta/internal/attest/nitro/nitrotest"
)

// TPM devices of Linux.
const (
	ResourceManagerDevice = "/dev/tpmrm0"
	DirectDevice          = "/dev/tpm0"
)

// Command codes that the stand-in answers.
const (
	NVUndefineSpace uint32 = 0x00000122
	NVDefineSpace   uint32 = 0x0000012a
	NVWrite         uint32 = 0x00000137
	NVRead          uint32 = 0x0000014e
	GetCapability   uint32 = 0x0000017a
	// NSMRequest is the vendor command of the NitroTPM attestation.
	NSMRequest uint32 = 0x20000001
)

// Response codes.
const (
	RCFailure       uint32 = 0x00000101
	RCCommandSize   uint32 = 0x00000142
	RCCommandCode   uint32 = 0x00000143
	RCNVRange       uint32 = 0x00000146
	RCNVUninitiated uint32 = 0x0000014a
	RCNVDefined     uint32 = 0x0000014c
	RCBadTag        uint32 = 0x0000001e
	RCHandle        uint32 = 0x0000018b
	RCSize          uint32 = 0x000002d5
	RCYielded       uint32 = 0x00000908
	RCTesting       uint32 = 0x0000090a
	RCRetry         uint32 = 0x00000922
	RCBadAuth       uint32 = 0x000009a2
	// RCUnsupported is how the resource manager of a kernel before Linux
	// 6.3 answers a vendor command.
	RCUnsupported uint32 = 0x000b0143
)

// FirstIndex is the first handle of an NV index.
const FirstIndex uint32 = 0x01000000

// Failure makes a command fail.
type Failure struct {
	// After is how often the command is answered before it fails.
	After int
	// Response is the response code of the failure. Err, when set, is the
	// error of the device instead.
	Response uint32
	Err      error
}

// Command is a command that the stand-in received.
type Command struct {
	Device string
	Code   uint32
	// Response is the response code; Raw is the command as it was sent.
	Response uint32
	Raw      []byte
}

// TPM stands in for the NitroTPM of an instance behind the TPM devices of
// Linux. It implements the commands of an attestation request and nothing
// else: TPM2_GetCapability, TPM2_NV_DefineSpace, TPM2_NV_Write, the vendor
// command of the attestation, TPM2_NV_Read and TPM2_NV_UndefineSpace. It
// checks that the commands are encoded the way nitro-tpm-attest sends them
// and records every departure as a violation.
type TPM struct {
	// Issue returns the attestation document for the parameters of a
	// request; a parameter that the request leaves out is nil.
	Issue func(publicKey, userData, nonce []byte) ([]byte, error)
	// NVIndexMax is the largest NV index; 8192 bytes when zero.
	NVIndexMax int
	// NVBufferMax is the largest chunk of an NV read or write; 1024 bytes
	// when zero. The TPM does not report it when negative, and then takes
	// 2048 bytes.
	NVBufferMax int
	// NoVendorCommand makes this a TPM without the attestation command: it
	// lists another vendor command and refuses the attestation command.
	NoVendorCommand bool
	// NotTPM2 makes the device answer every command as a TPM 1.2 does.
	NotTPM2 bool
	// Unavailable is the error of opening a device, fs.ErrNotExist for a
	// device that the machine does not have.
	Unavailable map[string]error
	// KernelRejectsVendorCommand makes the resource manager device refuse
	// the vendor command, as a kernel before Linux 6.3 does.
	KernelRejectsVendorCommand bool
	// Defined are NV indexes of other owners that exist from the start.
	Defined []uint32
	// Races is how often another process takes the NV index first: that
	// many TPM2_NV_DefineSpace commands are answered with
	// TPM_RC_NV_DEFINED, and the index then exists.
	Races int
	// Fail makes commands fail, by command code.
	Fail map[uint32]Failure
	// Busy lists, by command code, the response codes that the first
	// submissions of the command are answered with.
	Busy map[uint32][]uint32
	// Buffer, when set, is what the vendor command leaves in the buffer in
	// place of a response, cut to the size of the buffer.
	Buffer []byte
	// ReadExtra makes TPM2_NV_Read return that many bytes more than asked.
	ReadExtra int
	// Page is the largest number of entries of one capability answer; 254
	// when zero.
	Page int
	// Mangle, when set, changes the response to a command.
	Mangle func(code uint32, response []byte) []byte
	// OnCommand, when set, is called before a command is executed.
	OnCommand func(device string, code uint32)

	mutex      sync.Mutex
	started    bool
	indexes    map[uint32]*index
	created    []uint32
	commands   []Command
	submitted  map[uint32]int
	answered   map[uint32]int
	races      int
	requests   [][]byte
	violations []string
	open       map[string]int
	opened     map[string]int
}

type index struct {
	auth    []byte
	data    []byte
	written int
}

func (tpm *TPM) start() {
	if tpm.started {
		return
	}
	tpm.started = true
	tpm.indexes = map[uint32]*index{}
	for _, handle := range tpm.Defined {
		tpm.indexes[handle] = &index{auth: []byte("another owner"), data: make([]byte, 32)}
	}
	tpm.submitted = map[uint32]int{}
	tpm.answered = map[uint32]int{}
	tpm.open = map[string]int{}
	tpm.opened = map[string]int{}
}

// Commands returns the commands that the stand-in received.
func (tpm *TPM) Commands() []Command {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return append([]Command(nil), tpm.commands...)
}

// Count returns how often a command was received.
func (tpm *TPM) Count(code uint32) int {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return tpm.submitted[code]
}

// Requests returns the content of the buffer at each vendor command that
// was executed, up to the last byte written.
func (tpm *TPM) Requests() [][]byte {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return append([][]byte(nil), tpm.requests...)
}

// Violations returns what the commands did that nitro-tpm-attest does not.
func (tpm *TPM) Violations() []string {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return append([]string(nil), tpm.violations...)
}

// Created returns the NV indexes that commands defined, in order.
func (tpm *TPM) Created() []uint32 {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return append([]uint32(nil), tpm.created...)
}

// Leaked returns the NV indexes that commands defined and did not undefine.
func (tpm *TPM) Leaked() []uint32 {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	var leaked []uint32
	for _, handle := range tpm.created {
		if _, exists := tpm.indexes[handle]; exists {
			leaked = append(leaked, handle)
		}
	}
	return leaked
}

// Indexes returns the NV indexes that exist, in order.
func (tpm *TPM) Indexes() []uint32 {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	tpm.start()
	return tpm.handles()
}

// Opened returns how often a device was opened, and how many of its
// descriptors are still open.
func (tpm *TPM) Opened(device string) (opened, open int) {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return tpm.opened[device], tpm.open[device]
}

func (tpm *TPM) handles() []uint32 {
	handles := make([]uint32, 0, len(tpm.indexes))
	for handle := range tpm.indexes {
		handles = append(handles, handle)
	}
	sort.Slice(handles, func(i, j int) bool { return handles[i] < handles[j] })
	return handles
}

func (tpm *TPM) violation(format string, arguments ...any) {
	tpm.violations = append(tpm.violations, fmt.Sprintf(format, arguments...))
}

// Open opens one of the TPM devices. It is the opener of
// nitrotpm.NewCollectorWithTransport.
func (tpm *TPM) Open(device string) (io.ReadWriteCloser, error) {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	tpm.start()
	if device != ResourceManagerDevice && device != DirectDevice {
		return nil, &fs.PathError{Op: "open", Path: device, Err: fs.ErrNotExist}
	}
	if err := tpm.Unavailable[device]; err != nil {
		return nil, &fs.PathError{Op: "open", Path: device, Err: err}
	}
	// One process at a time has the device without the resource manager.
	if device == DirectDevice && tpm.open[device] != 0 {
		tpm.violation("%s was opened while it was open", device)
		return nil, &fs.PathError{Op: "open", Path: device, Err: errors.New("device or resource busy")}
	}
	tpm.open[device]++
	tpm.opened[device]++
	return &connection{tpm: tpm, device: device}, nil
}

type connection struct {
	tpm      *TPM
	device   string
	response []byte
	closed   bool
}

func (connection *connection) Write(command []byte) (int, error) {
	tpm := connection.tpm
	if hook := tpm.OnCommand; hook != nil && len(command) >= 10 {
		hook(connection.device, binary.BigEndian.Uint32(command[6:]))
	}
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	if connection.closed {
		tpm.violation("a command was written to the closed %s", connection.device)
		return 0, fs.ErrClosed
	}
	if connection.response != nil {
		tpm.violation("a command was written to %s before the response to the last one was read", connection.device)
	}
	response, err := tpm.execute(connection.device, command)
	if err != nil {
		return 0, err
	}
	connection.response = response
	return len(command), nil
}

func (connection *connection) Read(buffer []byte) (int, error) {
	tpm := connection.tpm
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	if connection.closed {
		return 0, fs.ErrClosed
	}
	if connection.response == nil {
		return 0, io.EOF
	}
	if len(buffer) < len(connection.response) {
		tpm.violation("a response of %d bytes was read into %d bytes", len(connection.response), len(buffer))
		return 0, errors.New("input/output error")
	}
	length := copy(buffer, connection.response)
	connection.response = nil
	return length, nil
}

func (connection *connection) Close() error {
	tpm := connection.tpm
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	if connection.closed {
		tpm.violation("%s was closed twice", connection.device)
		return fs.ErrClosed
	}
	connection.closed = true
	tpm.open[connection.device]--
	return nil
}

func respond(tag uint16, code uint32, body []byte) []byte {
	response := make([]byte, 10, 10+len(body))
	binary.BigEndian.PutUint16(response, tag)
	binary.BigEndian.PutUint32(response[2:], uint32(10+len(body)))
	binary.BigEndian.PutUint32(response[6:], code)
	return append(response, body...)
}

// succeed is the response to a command with a password session: the
// parameters, their size in front and the authorization area behind.
func succeed(parameters []byte) []byte {
	body := binary.BigEndian.AppendUint32(nil, uint32(len(parameters)))
	body = append(body, parameters...)
	// An empty nonce, the attribute continueSession and an empty HMAC.
	body = append(body, 0, 0, 1, 0, 0)
	return respond(0x8002, 0, body)
}

// reader reads the fields of a command.
type reader struct {
	data   []byte
	failed bool
}

func (reader *reader) take(size int) []byte {
	if reader.failed || size < 0 || size > len(reader.data) {
		reader.failed = true
		return nil
	}
	taken := reader.data[:size]
	reader.data = reader.data[size:]
	return taken
}

func (reader *reader) u8() uint8 {
	if taken := reader.take(1); taken != nil {
		return taken[0]
	}
	return 0
}

func (reader *reader) u16() uint16 {
	if taken := reader.take(2); taken != nil {
		return binary.BigEndian.Uint16(taken)
	}
	return 0
}

func (reader *reader) u32() uint32 {
	if taken := reader.take(4); taken != nil {
		return binary.BigEndian.Uint32(taken)
	}
	return 0
}

func (reader *reader) sized() []byte {
	return reader.take(int(reader.u16()))
}

func (reader *reader) done() bool {
	return !reader.failed && len(reader.data) == 0
}

// password reads the authorization area of a command and returns the
// password of its one password session.
func (tpm *TPM) password(name string, command *reader) ([]byte, bool) {
	area := command.take(int(command.u32()))
	if command.failed {
		tpm.violation("%s: the authorization area is cut off", name)
		return nil, false
	}
	session := &reader{data: area}
	handle, nonce, attributes := session.u32(), session.sized(), session.u8()
	auth := session.sized()
	if !session.done() || handle != 0x40000009 || len(nonce) != 0 || attributes != 0 {
		tpm.violation("%s: the authorization area %x is not one password session with an empty nonce and no attributes", name, area)
		return nil, false
	}
	return auth, true
}

// authorized reads the handles and the authorization area of a command that
// an NV index authorizes, and returns the index.
func (tpm *TPM) authorized(name string, command *reader) (uint32, *index, uint32) {
	authHandle, handle := command.u32(), command.u32()
	auth, valid := tpm.password(name, command)
	if !valid {
		return 0, nil, RCFailure
	}
	if authHandle != handle {
		tpm.violation("%s: index %#x is authorized by %#x, not by itself", name, handle, authHandle)
		return 0, nil, RCFailure
	}
	index, exists := tpm.indexes[handle]
	if !exists {
		tpm.violation("%s: NV index %#x is not defined", name, handle)
		return 0, nil, RCHandle
	}
	if !bytes.Equal(auth, index.auth) {
		tpm.violation("%s: the password is not the authorization value of index %#x", name, handle)
		return 0, nil, RCBadAuth
	}
	return handle, index, 0
}

func (tpm *TPM) nvIndexMax() int {
	if tpm.NVIndexMax == 0 {
		return 8192
	}
	return tpm.NVIndexMax
}

func (tpm *TPM) nvBufferMax() int {
	switch {
	case tpm.NVBufferMax == 0:
		return 1024
	case tpm.NVBufferMax < 0:
		return 2048
	}
	return tpm.NVBufferMax
}

// commandAttributes are the TPMA_CC of the commands of the TPM, in the
// order of TPM_CAP_COMMANDS: the commands of the specification from
// TPM_CC_FIRST on, then the vendor commands. The upper bits are attributes
// of the commands, as a TPM states them.
func (tpm *TPM) commandAttributes() []uint32 {
	var attributes []uint32
	for code := uint32(0x11f); code <= 0x193; code++ {
		attributes = append(attributes, code|0x02000000)
	}
	if tpm.NoVendorCommand {
		return append(attributes, 0x20000002|0x04400000)
	}
	return append(attributes, 0x20000000|0x02000000, NSMRequest|0x04400000)
}

// properties are the properties of the TPM. Those that an attestation
// request does not read are there so that a property is found among others.
func (tpm *TPM) properties() [][2]uint32 {
	properties := [][2]uint32{
		{0x100, 0x322e3000},
		{0x101, 0},
		{0x116, 6},
		{0x117, uint32(tpm.nvIndexMax())},
		{0x129, uint32(len(tpm.commandAttributes()))},
		{0x12d, 4096},
	}
	if tpm.NVBufferMax >= 0 {
		properties = append(properties, [2]uint32{0x12c, uint32(tpm.nvBufferMax())})
	}
	sort.Slice(properties, func(i, j int) bool { return properties[i][0] < properties[j][0] })
	return properties
}

func (tpm *TPM) capability(command *reader) []byte {
	capability, property, count := command.u32(), command.u32(), command.u32()
	if !command.done() {
		tpm.violation("TPM2_GetCapability: the command is not three 32-bit values")
		return respond(0x8001, RCCommandSize, nil)
	}
	limit := tpm.Page
	if limit == 0 {
		limit = 254
	}
	if uint32(limit) > count {
		limit = int(count)
	}
	var entries [][]uint32
	switch capability {
	case 1:
		if property>>24 == 0x01 {
			for _, handle := range tpm.handles() {
				if handle >= property {
					entries = append(entries, []uint32{handle})
				}
			}
		}
	case 2:
		for _, attributes := range tpm.commandAttributes() {
			if attributes&0x2000ffff >= property {
				entries = append(entries, []uint32{attributes})
			}
		}
	case 6:
		for _, entry := range tpm.properties() {
			if entry[0] >= property {
				entries = append(entries, entry[:])
			}
		}
	default:
		tpm.violation("TPM2_GetCapability: capability %#x is none of handles, commands and properties", capability)
		return respond(0x8001, RCFailure, nil)
	}
	more := byte(0)
	if len(entries) > limit {
		entries, more = entries[:limit], 1
	}
	body := []byte{more}
	body = binary.BigEndian.AppendUint32(body, capability)
	body = binary.BigEndian.AppendUint32(body, uint32(len(entries)))
	for _, entry := range entries {
		for _, value := range entry {
			body = binary.BigEndian.AppendUint32(body, value)
		}
	}
	return respond(0x8001, 0, body)
}

func (tpm *TPM) defineSpace(command *reader) []byte {
	const name = "TPM2_NV_DefineSpace"
	hierarchy := command.u32()
	ownerAuth, valid := tpm.password(name, command)
	auth := command.sized()
	public := &reader{data: command.sized()}
	if !valid || !command.done() {
		tpm.violation("%s: the command is not a handle, an authorization area, an authorization value and a public area", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	handle, nameAlgorithm, attributes := public.u32(), public.u16(), public.u32()
	policy, size := public.sized(), int(public.u16())
	if !public.done() {
		tpm.violation("%s: the public area is malformed", name)
		return respond(0x8001, RCSize, nil)
	}
	if hierarchy != 0x40000001 || len(ownerAuth) != 0 {
		tpm.violation("%s: the index is not defined in the owner hierarchy with an empty password", name)
		return respond(0x8001, RCBadAuth, nil)
	}
	if handle>>24 != 0x01 {
		tpm.violation("%s: %#x is not the handle of an NV index", name, handle)
		return respond(0x8001, RCHandle, nil)
	}
	if nameAlgorithm != 0x000d || attributes != 0x00040004 || len(policy) != 0 {
		tpm.violation("%s: name algorithm %#x, attributes %#x and a policy of %d bytes are not SHA-512, AUTHREAD|AUTHWRITE and no policy", name, nameAlgorithm, attributes, len(policy))
	}
	if len(auth) != 64 || auth[63] == 0 {
		tpm.violation("%s: the authorization value has %d bytes or ends with a zero", name, len(auth))
	}
	if size > tpm.nvIndexMax() {
		return respond(0x8001, RCSize, nil)
	}
	if tpm.races < tpm.Races {
		tpm.races++
		tpm.indexes[handle] = &index{auth: []byte("another process"), data: make([]byte, size)}
		return respond(0x8001, RCNVDefined, nil)
	}
	if _, exists := tpm.indexes[handle]; exists {
		return respond(0x8001, RCNVDefined, nil)
	}
	tpm.indexes[handle] = &index{auth: append([]byte(nil), auth...), data: make([]byte, size)}
	tpm.created = append(tpm.created, handle)
	return succeed(nil)
}

func (tpm *TPM) undefineSpace(command *reader) []byte {
	const name = "TPM2_NV_UndefineSpace"
	hierarchy, handle := command.u32(), command.u32()
	ownerAuth, valid := tpm.password(name, command)
	if !valid || !command.done() {
		tpm.violation("%s: the command is not two handles and an authorization area", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	if hierarchy != 0x40000001 || len(ownerAuth) != 0 {
		tpm.violation("%s: the index is not undefined in the owner hierarchy with an empty password", name)
		return respond(0x8001, RCBadAuth, nil)
	}
	if _, exists := tpm.indexes[handle]; !exists {
		tpm.violation("%s: NV index %#x is not defined", name, handle)
		return respond(0x8001, RCHandle, nil)
	}
	created := false
	for _, own := range tpm.created {
		created = created || own == handle
	}
	if !created {
		tpm.violation("%s: NV index %#x belongs to another owner", name, handle)
	}
	delete(tpm.indexes, handle)
	return succeed(nil)
}

func (tpm *TPM) write(command *reader) []byte {
	const name = "TPM2_NV_Write"
	_, index, code := tpm.authorized(name, command)
	if code != 0 {
		return respond(0x8001, code, nil)
	}
	data, offset := command.sized(), int(command.u16())
	if !command.done() {
		tpm.violation("%s: the command is not two handles, an authorization area, a buffer and an offset", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	if len(data) == 0 || len(data) > tpm.nvBufferMax() {
		tpm.violation("%s: %d bytes are not between 1 and the %d bytes of an NV buffer", name, len(data), tpm.nvBufferMax())
		return respond(0x8001, RCSize, nil)
	}
	if offset+len(data) > len(index.data) {
		tpm.violation("%s: %d bytes at offset %d are outside the index of %d bytes", name, len(data), offset, len(index.data))
		return respond(0x8001, RCNVRange, nil)
	}
	copy(index.data[offset:], data)
	index.written = max(index.written, offset+len(data))
	return succeed(nil)
}

func (tpm *TPM) read(command *reader) []byte {
	const name = "TPM2_NV_Read"
	_, index, code := tpm.authorized(name, command)
	if code != 0 {
		return respond(0x8001, code, nil)
	}
	size, offset := int(command.u16()), int(command.u16())
	if !command.done() {
		tpm.violation("%s: the command is not two handles, an authorization area, a size and an offset", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	if size == 0 || size > tpm.nvBufferMax() {
		tpm.violation("%s: %d bytes are not between 1 and the %d bytes of an NV buffer", name, size, tpm.nvBufferMax())
		return respond(0x8001, RCSize, nil)
	}
	if offset+size > len(index.data) {
		tpm.violation("%s: %d bytes at offset %d are outside the index of %d bytes", name, size, offset, len(index.data))
		return respond(0x8001, RCNVRange, nil)
	}
	if index.written == 0 {
		tpm.violation("%s: the index was never written", name)
		return respond(0x8001, RCNVUninitiated, nil)
	}
	data := append([]byte(nil), index.data[offset:offset+size]...)
	data = append(data, make([]byte, tpm.ReadExtra)...)
	return succeed(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...))
}

// nsmRequest answers the request in the buffer the way the Nitro Secure
// Module answers a request of its API.
func (tpm *TPM) nsmRequest(device string, command *reader) []byte {
	const name = "the vendor command"
	if tpm.NoVendorCommand || (tpm.KernelRejectsVendorCommand && device == ResourceManagerDevice) {
		if device == ResourceManagerDevice {
			return respond(0x8001, RCUnsupported, nil)
		}
		return respond(0x8001, RCCommandCode, nil)
	}
	_, index, code := tpm.authorized(name, command)
	if code != 0 {
		return respond(0x8001, code, nil)
	}
	if !command.done() {
		tpm.violation("%s: the command is not two handles and an authorization area", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	if index.written == 0 {
		tpm.violation("%s: the buffer was never written", name)
		return respond(0x8001, RCNVUninitiated, nil)
	}
	tpm.requests = append(tpm.requests, append([]byte(nil), index.data[:index.written]...))
	answer := tpm.Buffer
	if answer == nil {
		answer = tpm.answer(index.data)
	}
	copy(index.data, answer)
	return succeed(nil)
}

func nsmError(code string) []byte {
	return nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Error"), Value: nitrotest.Text(code)})
}

func (tpm *TPM) answer(buffer []byte) []byte {
	var request map[string]map[string]any
	if _, err := cbor.UnmarshalFirst(buffer, &request); err != nil {
		tpm.violation("the buffer does not hold a request of the NSM API: %v", err)
		return nsmError("InvalidOperation")
	}
	parameters, isAttestation := request["Attestation"]
	if !isAttestation || len(request) != 1 {
		tpm.violation("the buffer holds another request than Attestation")
		return nsmError("InvalidOperation")
	}
	var fields [3][]byte
	for position, field := range []string{"public_key", "user_data", "nonce"} {
		switch parameter := parameters[field].(type) {
		case nil:
		case []byte:
			if len(parameter) > 1024 {
				return nsmError("InputTooLarge")
			}
			fields[position] = parameter
		default:
			tpm.violation("parameter %s of the request is not a byte string", field)
			return nsmError("InvalidArgument")
		}
	}
	if tpm.Issue == nil {
		return nsmError("InternalError")
	}
	document, err := tpm.Issue(fields[0], fields[1], fields[2])
	if err != nil {
		return nsmError("InternalError")
	}
	return nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(
		nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Bytes(document)})})
}

// execute answers one command. The mutex is held.
func (tpm *TPM) execute(device string, raw []byte) ([]byte, error) {
	record := Command{Device: device, Raw: append([]byte(nil), raw...)}
	finish := func(response []byte) ([]byte, error) {
		if len(response) >= 10 {
			record.Response = binary.BigEndian.Uint32(response[6:])
		}
		if record.Response == 0 {
			tpm.answered[record.Code]++
		}
		tpm.commands = append(tpm.commands, record)
		if tpm.Mangle != nil {
			response = tpm.Mangle(record.Code, response)
		}
		return response, nil
	}
	if len(raw) < 10 || len(raw) > 4096 || binary.BigEndian.Uint32(raw[2:]) != uint32(len(raw)) {
		tpm.violation("a command of %d bytes has no header that states its size: %x", len(raw), raw[:min(len(raw), 10)])
		return finish(respond(0x8001, RCCommandSize, nil))
	}
	tag := binary.BigEndian.Uint16(raw)
	record.Code = binary.BigEndian.Uint32(raw[6:])
	submission := tpm.submitted[record.Code]
	tpm.submitted[record.Code]++
	if tpm.NotTPM2 {
		// The tag of a TPM 1.2 response and TPM_BADTAG.
		return finish(respond(0x00c4, RCBadTag, nil))
	}
	if codes := tpm.Busy[record.Code]; submission < len(codes) {
		return finish(respond(0x8001, codes[submission], nil))
	}
	if failure, fails := tpm.Fail[record.Code]; fails && tpm.answered[record.Code] >= failure.After {
		if failure.Err != nil {
			record.Response = RCFailure
			tpm.commands = append(tpm.commands, record)
			return nil, failure.Err
		}
		return finish(respond(0x8001, failure.Response, nil))
	}
	wanted := uint16(0x8002)
	if record.Code == GetCapability {
		wanted = 0x8001
	}
	command := &reader{data: raw[10:]}
	switch record.Code {
	case GetCapability, NVDefineSpace, NVUndefineSpace, NVWrite, NVRead, NSMRequest:
		if tag != wanted {
			tpm.violation("command %#x has tag %#x, not %#x", record.Code, tag, wanted)
			return finish(respond(0x8001, RCBadTag, nil))
		}
	}
	switch record.Code {
	case GetCapability:
		return finish(tpm.capability(command))
	case NVDefineSpace:
		return finish(tpm.defineSpace(command))
	case NVUndefineSpace:
		return finish(tpm.undefineSpace(command))
	case NVWrite:
		return finish(tpm.write(command))
	case NVRead:
		return finish(tpm.read(command))
	case NSMRequest:
		return finish(tpm.nsmRequest(device, command))
	}
	tpm.violation("command %#x is none of the commands of an attestation request", record.Code)
	return finish(respond(0x8001, RCCommandCode, nil))
}
