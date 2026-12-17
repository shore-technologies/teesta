// Package pipelinetest provides fixtures for tests of payload handling.
package pipelinetest

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"testing"
)

// WriteELF writes a minimal 64-bit ELF executable for machine. A dynamic
// file carries a PT_INTERP program header, as a dynamically linked binary does.
func WriteELF(t testing.TB, path string, machine elf.Machine, dynamic bool) string {
	t.Helper()
	interpreter := []byte("/lib64/ld-linux-x86-64.so.2\x00")
	programs := []elf.Prog64{{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Align: 0x1000}}
	if dynamic {
		programs = append(programs, elf.Prog64{Type: uint32(elf.PT_INTERP), Flags: uint32(elf.PF_R), Filesz: uint64(len(interpreter)), Memsz: uint64(len(interpreter)), Align: 1})
	}
	header := elf.Header64{
		Ident:     [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     uint64(binary.Size(elf.Header64{})),
		Ehsize:    uint16(binary.Size(elf.Header64{})),
		Phentsize: uint16(binary.Size(elf.Prog64{})),
		Phnum:     uint16(len(programs)),
		Shentsize: uint16(binary.Size(elf.Section64{})),
	}
	dataOffset := header.Phoff + uint64(len(programs))*uint64(header.Phentsize)
	for index := range programs {
		if programs[index].Type == uint32(elf.PT_INTERP) {
			programs[index].Off = dataOffset
		}
	}
	var contents bytes.Buffer
	for _, part := range []any{header, programs, interpreter} {
		if err := binary.Write(&contents, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, contents.Bytes(), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}
