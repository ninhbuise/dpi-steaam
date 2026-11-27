//go:build windows

package autostart

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyAsGUI(t *testing.T) {
	self, err := os.Executable() // the test binary: a console PE
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(self)
	off, err := subsystemOffset(orig)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(orig[off:]); got != 3 {
		t.Fatalf("test binary subsystem = %d, want 3 (console)", got)
	}

	dst := filepath.Join(t.TempDir(), "x.exe")
	if err := copyAsGUI(self, dst); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dst)
	if got := binary.LittleEndian.Uint16(b[off:]); got != 2 {
		t.Fatalf("copied subsystem = %d, want 2 (GUI)", got)
	}
	if len(b) != len(orig) {
		t.Fatal("size changed")
	}
	for i := range b {
		if b[i] != orig[i] && (i < off || i > off+1) {
			t.Fatalf("byte %d changed outside the subsystem field", i)
		}
	}
}

func TestSubsystemOffsetRejectsJunk(t *testing.T) {
	if _, err := subsystemOffset([]byte("not an exe at all, definitely not")); err == nil {
		t.Fatal("expected error")
	}
}
