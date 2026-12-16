package core

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlockSave(t *testing.T) {
	t.Setenv("KIKI_DELTA_SAVE", "1")
	s, e := Open(filepath.Join(t.TempDir(), "incidents.json"))
	if e != nil {
		t.Fatal(e)
	}
	s.state.ArchivedEventKeys = []string{strings.Repeat("x", 1<<20)}
	for i := 1; i <= 8; i++ {
		s.state.CorrelatedEventIDs = []string{strings.Repeat("y", i)}
		if e = s.save(); e != nil {
			t.Fatal(e)
		}
		f, e := os.Open(s.path)
		if e != nil {
			t.Fatal(e)
		}
		var v State
		if e = readState(f, &v); e != nil || v.CorrelatedEventIDs[0] != s.state.CorrelatedEventIDs[0] || v.ArchivedEventKeys[0] != s.state.ArchivedEventKeys[0] {
			t.Fatal(e)
		}
		f.Close()
	}
	f, _ := os.Open(s.path)
	defer f.Close()
	b, _ := io.ReadAll(f)
	for i := 0; i < 3; i++ {
		s.state.ArchivedEventKeys = nil
		if e = s.save(); e != nil {
			t.Fatal(e)
		}
	}
	f.Seek(0, 0)
	after, _ := io.ReadAll(f)
	if !bytes.Equal(b, after) {
		t.Fatal("changed reader")
	}
}
