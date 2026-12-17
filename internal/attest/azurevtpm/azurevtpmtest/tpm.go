package azurevtpmtest

import (
	"bytes"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"sync"
)

// TPM devices of Linux.
const (
	ResourceManagerDevice = "/dev/tpmrm0"
	DirectDevice          = "/dev/tpm0"
)

// Handles of the virtual TPM of an Azure confidential VM.
const (
	ReportIndex          uint32 = 0x01400001
	AttestationKeyHandle uint32 = 0x81000003
)

// Command codes that the stand-in answers. None of them changes a TPM.
const (
	NVRead        uint32 = 0x0000014e
	TPMQuote      uint32 = 0x00000158
	NVReadPublic  uint32 = 0x00000169
	GetCapability uint32 = 0x0000017a
	PCRRead       uint32 = 0x0000017e
)

// Response codes.
const (
	RCFailure     uint32 = 0x00000101
	RCCommandSize uint32 = 0x00000142
	RCCommandCode uint32 = 0x00000143
	RCNVRange     uint32 = 0x00000146
	RCBadTag      uint32 = 0x0000001e
	RCHandle      uint32 = 0x0000018b
	RCValue       uint32 = 0x000001c4
	RCRetry       uint32 = 0x00000922
	RCBadAuth     uint32 = 0x000009a2
)

// NVOwnerRead and NVWritten are attributes of an NV index.
const (
	NVOwnerRead uint32 = 0x00020000
	NVWritten   uint32 = 0x20000000
)

// Failure makes a command fail.
type Failure struct {
	// After is how often the command is answered before it fails.
	After int
	// Code is the response code of the failure; Err, when set, is the
	// error of the device instead.
	Code uint32
	Err  error
}

// Command is a command that the stand-in received.
type Command struct {
	Device string
	Code   uint32
	Raw    []byte
}

// TPM stands in for the virtual TPM of an Azure confidential VM, or for
// another TPM when it has no report or no key. It answers the commands of
// the collector, checks how they are encoded and records every command.
// Set the fields before the first command.
type TPM struct {
	// Index is the content of NV index 0x01400001; a TPM without the
	// index when nil.
	Index []byte
	// IndexAttributes are the attributes of the index; those of an index
	// that the owner reads when zero.
	IndexAttributes uint32
	// Key is the attestation key at 0x81000003; a TPM without it when nil.
	Key *rsa.PrivateKey
	// PCRs are the 24 values of the SHA-256 bank.
	PCRs [][]byte
	// NVBufferMax is the largest read of an NV index; 1024 when zero, and
	// a TPM that does not state it when negative.
	NVBufferMax int
	// Unavailable are the errors of opening a device; a device that is
	// not named here exists.
	Unavailable map[string]error
	// Fail makes commands fail, by command code.
	Fail map[uint32]Failure
	// Busy are the numbers of times that a command is answered with
	// TPM_RC_RETRY first, by command code.
	Busy map[uint32]int
	// Extend is the number of quotes after each of which a PCR changes
	// before the collector reads the PCRs.
	Extend int
	// OnCommand, when set, is called before a command is answered.
	OnCommand func(code uint32)
	// Mangle, when set, replaces the response to a command.
	Mangle func(code uint32, response []byte) []byte

	mutex      sync.Mutex
	commands   []Command
	violations []string
	answered   map[uint32]int
	opened     map[string]int
	open       map[string]int
}

// NewTPM returns the virtual TPM of a machine with the given report and
// attestation key.
func NewTPM(index []byte, key *rsa.PrivateKey, pcrs [][]byte) *TPM {
	return &TPM{Index: index, Key: key, PCRs: pcrs}
}

// Commands returns the commands that the stand-in received.
func (tpm *TPM) Commands() []Command {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return append([]Command(nil), tpm.commands...)
}

// Count returns how often a command was received.
func (tpm *TPM) Count(code uint32) int {
	count := 0
	for _, command := range tpm.Commands() {
		if command.Code == code {
			count++
		}
	}
	return count
}

// Writes returns the codes of the received commands that are not among the
// commands which read: everything that could have changed a TPM.
func (tpm *TPM) Writes() []uint32 {
	var codes []uint32
	for _, command := range tpm.Commands() {
		switch command.Code {
		case NVRead, TPMQuote, NVReadPublic, GetCapability, PCRRead:
		default:
			codes = append(codes, command.Code)
		}
	}
	return codes
}

// Violations returns what was wrong with the commands that were received.
func (tpm *TPM) Violations() []string {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return append([]string(nil), tpm.violations...)
}

// Opened returns how often a device was opened and how many of those are
// still open.
func (tpm *TPM) Opened(device string) (opened, open int) {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	return tpm.opened[device], tpm.open[device]
}

func (tpm *TPM) violation(format string, arguments ...any) {
	tpm.violations = append(tpm.violations, fmt.Sprintf(format, arguments...))
}

// Open opens a device of the stand-in: the opener of a collector.
func (tpm *TPM) Open(device string) (io.ReadWriteCloser, error) {
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	if device != ResourceManagerDevice && device != DirectDevice {
		return nil, fs.ErrNotExist
	}
	if err, unavailable := tpm.Unavailable[device]; unavailable {
		return nil, err
	}
	if tpm.opened == nil {
		tpm.opened, tpm.open, tpm.answered = map[string]int{}, map[string]int{}, map[uint32]int{}
	}
	tpm.opened[device]++
	tpm.open[device]++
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
	tpm.mutex.Lock()
	defer tpm.mutex.Unlock()
	if connection.closed {
		return 0, fs.ErrClosed
	}
	if connection.response != nil {
		tpm.violation("a command was sent before the response to the previous one was read")
	}
	response, err := tpm.execute(connection.device, append([]byte(nil), command...))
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
	response := binary.BigEndian.AppendUint16(nil, tag)
	response = binary.BigEndian.AppendUint32(response, uint32(10+len(body)))
	response = binary.BigEndian.AppendUint32(response, code)
	return append(response, body...)
}

// succeed is the response to a command with a password session.
func succeed(parameters []byte) []byte {
	body := binary.BigEndian.AppendUint32(nil, uint32(len(parameters)))
	body = append(body, parameters...)
	return respond(0x8002, 0, append(body, 0, 0, 0, 0, 0))
}

func sized(value []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(value))), value...)
}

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

func (reader *reader) done() bool {
	return !reader.failed && len(reader.data) == 0
}

// password reads the authorization area of a command and requires one
// password session with an empty password.
func (tpm *TPM) password(name string, command *reader) bool {
	area := command.take(int(command.u32()))
	if !bytes.Equal(area, []byte{0x40, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0}) {
		tpm.violation("%s: the authorization area %x is not one password session with an empty password", name, area)
		return false
	}
	return true
}

func (tpm *TPM) handles() []uint32 {
	handles := []uint32{0x01000001, 0x01c00002, 0x81000001}
	if tpm.Index != nil {
		handles = append(handles, ReportIndex)
	}
	if tpm.Key != nil {
		handles = append(handles, AttestationKeyHandle)
	}
	sort.Slice(handles, func(i, j int) bool { return handles[i] < handles[j] })
	return handles
}

func (tpm *TPM) capability(command *reader) []byte {
	const name = "TPM2_GetCapability"
	capability, property, count := command.u32(), command.u32(), command.u32()
	if !command.done() {
		tpm.violation("%s: the command is not three 32-bit values", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	if count == 0 {
		tpm.violation("%s: no entry was asked for", name)
	}
	body := []byte{0}
	body = binary.BigEndian.AppendUint32(body, capability)
	var entries [][]uint32
	switch capability {
	case 1:
		for _, handle := range tpm.handles() {
			if handle>>24 == property>>24 && handle >= property {
				entries = append(entries, []uint32{handle})
			}
		}
	case 6:
		if tpm.NVBufferMax >= 0 && property <= 0x12c {
			size := tpm.NVBufferMax
			if size == 0 {
				size = 1024
			}
			entries = append(entries, []uint32{0x12c, uint32(size)})
		}
	default:
		tpm.violation("%s: capability %#x was asked for", name, capability)
		return respond(0x8001, RCValue, nil)
	}
	if uint32(len(entries)) > count {
		entries, body[0] = entries[:count], 1
	}
	body = binary.BigEndian.AppendUint32(body, uint32(len(entries)))
	for _, entry := range entries {
		for _, value := range entry {
			body = binary.BigEndian.AppendUint32(body, value)
		}
	}
	return respond(0x8001, 0, body)
}

func (tpm *TPM) attributes() uint32 {
	if tpm.IndexAttributes != 0 {
		return tpm.IndexAttributes
	}
	return NVOwnerRead | NVWritten | 0x00000002
}

func (tpm *TPM) readPublic(command *reader) []byte {
	const name = "TPM2_NV_ReadPublic"
	index := command.u32()
	if !command.done() {
		tpm.violation("%s: the command is not one handle", name)
		return respond(0x8001, RCCommandSize, nil)
	}
	if index != ReportIndex || tpm.Index == nil {
		return respond(0x8001, RCHandle, nil)
	}
	public := binary.BigEndian.AppendUint32(nil, index)
	public = binary.BigEndian.AppendUint16(public, AlgSHA256)
	public = binary.BigEndian.AppendUint32(public, tpm.attributes())
	public = append(public, 0, 0)
	public = binary.BigEndian.AppendUint16(public, uint16(len(tpm.Index)))
	body := sized(public)
	return respond(0x8001, 0, append(body, sized(append([]byte{0x00, 0x0b}, make([]byte, 32)...))...))
}

func (tpm *TPM) read(command *reader) []byte {
	const name = "TPM2_NV_Read"
	authorization, index := command.u32(), command.u32()
	authorized := tpm.password(name, command)
	size, offset := int(command.u16()), int(command.u16())
	if !command.done() {
		tpm.violation("%s: the command does not end after size and offset", name)
		return respond(0x8002, RCCommandSize, nil)
	}
	if authorization != 0x40000001 {
		tpm.violation("%s: the index is read with the authorization of %#08x, not of the owner", name, authorization)
		return respond(0x8002, RCBadAuth, nil)
	}
	if !authorized {
		return respond(0x8002, RCBadAuth, nil)
	}
	if index != ReportIndex || tpm.Index == nil {
		return respond(0x8002, RCHandle, nil)
	}
	limit := tpm.NVBufferMax
	if limit <= 0 {
		limit = 1024
	}
	if size > limit {
		tpm.violation("%s: %d bytes were asked for, more than the buffer of %d", name, size, limit)
		return respond(0x8002, RCValue, nil)
	}
	if offset+size > len(tpm.Index) {
		tpm.violation("%s: bytes %d to %d of an index of %d bytes were asked for", name, offset, offset+size, len(tpm.Index))
		return respond(0x8002, RCNVRange, nil)
	}
	return succeed(sized(tpm.Index[offset : offset+size]))
}

// selected reads a TPML_PCR_SELECTION with one selection of three bytes.
func (tpm *TPM) selected(name string, command *reader) (uint16, []byte, bool) {
	count, bank := command.u32(), command.u16()
	bitmap := command.take(int(command.u8()))
	if command.failed || count != 1 || len(bitmap) != 3 {
		tpm.violation("%s: the PCR selection is not one selection of three bytes", name)
		return 0, nil, false
	}
	return bank, bitmap, true
}

func (tpm *TPM) pcrRead(command *reader) []byte {
	const name = "TPM2_PCR_Read"
	bank, bitmap, valid := tpm.selected(name, command)
	if !valid || !command.done() {
		if valid {
			tpm.violation("%s: the command does not end after the selection", name)
		}
		return respond(0x8001, RCCommandSize, nil)
	}
	if bank != AlgSHA256 {
		tpm.violation("%s: the bank of algorithm %#04x was asked for", name, bank)
	}
	returned := make([]byte, 3)
	var digests []byte
	count := 0
	for index := 0; index < PCRCount && count < 8 && bank == AlgSHA256; index++ {
		if bitmap[index/8]&(1<<(index%8)) != 0 {
			returned[index/8] |= 1 << (index % 8)
			digests = append(digests, sized(tpm.PCRs[index])...)
			count++
		}
	}
	body := binary.BigEndian.AppendUint32(nil, 42)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint16(body, bank)
	body = append(body, 3)
	body = append(body, returned...)
	body = binary.BigEndian.AppendUint32(body, uint32(count))
	return respond(0x8001, 0, append(body, digests...))
}

func (tpm *TPM) quote(command *reader) []byte {
	const name = "TPM2_Quote"
	handle := command.u32()
	authorized := tpm.password(name, command)
	qualifying := command.take(int(command.u16()))
	scheme := command.u16()
	bank, bitmap, valid := tpm.selected(name, command)
	if !valid || !command.done() {
		if valid {
			tpm.violation("%s: the command does not end after the selection", name)
		}
		return respond(0x8002, RCCommandSize, nil)
	}
	if !authorized {
		return respond(0x8002, RCBadAuth, nil)
	}
	if handle != AttestationKeyHandle || tpm.Key == nil {
		return respond(0x8002, RCHandle, nil)
	}
	if scheme != AlgNull {
		tpm.violation("%s: scheme %#04x was asked for, not the scheme of the key", name, scheme)
	}
	if bank != AlgSHA256 || !bytes.Equal(bitmap, []byte{0xff, 0xff, 0xff}) {
		tpm.violation("%s: the selection %#04x %x is not all PCRs of the SHA-256 bank", name, bank, bitmap)
	}
	if len(qualifying) != 32 {
		tpm.violation("%s: the qualifying data has %d bytes, not the 32 of a SHA-256 digest", name, len(qualifying))
	}
	attestation := Quote{QualifyingData: qualifying, PCRs: tpm.PCRs}.Attestation(&tpm.Key.PublicKey)
	signature, err := signAttestation(tpm.Key, attestation, 0, 0)
	if err != nil {
		return respond(0x8002, RCFailure, nil)
	}
	if tpm.Extend > 0 {
		// Something extends a PCR right after the quote.
		tpm.Extend--
		values := append([][]byte(nil), tpm.PCRs...)
		values[10] = bytes.Repeat([]byte{byte(0xe0 + tpm.Extend)}, 32)
		tpm.PCRs = values
	}
	return succeed(append(sized(attestation), signature...))
}

func (tpm *TPM) execute(device string, raw []byte) ([]byte, error) {
	if len(raw) < 10 {
		tpm.violation("a command of %d bytes is shorter than a header", len(raw))
		return respond(0x8001, RCCommandSize, nil), nil
	}
	tag, size, code := binary.BigEndian.Uint16(raw), binary.BigEndian.Uint32(raw[2:]), binary.BigEndian.Uint32(raw[6:])
	tpm.commands = append(tpm.commands, Command{Device: device, Code: code, Raw: raw})
	if tpm.OnCommand != nil {
		tpm.OnCommand(code)
	}
	if size != uint32(len(raw)) {
		tpm.violation("command %#x states %d bytes and has %d", code, size, len(raw))
		return respond(0x8001, RCCommandSize, nil), nil
	}
	if tpm.Busy[code] > 0 {
		tpm.Busy[code]--
		return respond(0x8001, RCRetry, nil), nil
	}
	if failure, fails := tpm.Fail[code]; fails && tpm.answered[code] >= failure.After {
		if failure.Err != nil {
			return nil, failure.Err
		}
		return respond(0x8001, failure.Code, nil), nil
	}
	tpm.answered[code]++
	sessions := map[uint32]bool{NVRead: true, TPMQuote: true, NVReadPublic: false, GetCapability: false, PCRRead: false}
	withSessions, known := sessions[code]
	if !known {
		tpm.violation("command %#x was sent: the collector reads only", code)
		return respond(0x8001, RCCommandCode, nil), nil
	}
	if want := map[bool]uint16{false: 0x8001, true: 0x8002}[withSessions]; tag != want {
		tpm.violation("command %#x has tag %#04x, want %#04x", code, tag, want)
		return respond(0x8001, RCBadTag, nil), nil
	}
	command := &reader{data: raw[10:]}
	var response []byte
	switch code {
	case GetCapability:
		response = tpm.capability(command)
	case NVReadPublic:
		response = tpm.readPublic(command)
	case NVRead:
		response = tpm.read(command)
	case PCRRead:
		response = tpm.pcrRead(command)
	case TPMQuote:
		response = tpm.quote(command)
	}
	if tpm.Mangle != nil {
		response = tpm.Mangle(code, response)
	}
	return response, nil
}
