package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUserHistoryStagingRelease(t *testing.T) {
	t.Setenv("KIKI_DELTA_SAVE", "1")
	for _, mode := range []string{"normal", "changed", "replaced", "alias", "missing-live"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			db := filepath.Join(dir, "incidents.json")
			s, err := Open(db)
			if err != nil {
				t.Fatal(err)
			}
			for j := 0; j < 2; j++ {
				if err := s.save(); err != nil {
					t.Fatal(err)
				}
			}
			slot := s.slot
			if slot == "" {
				t.Fatal("missing prior snapshot")
			}
			other, err := os.CreateTemp(dir, ".incident-block-*")
			if err != nil {
				t.Fatal(err)
			}
			other.Close()
			switch mode {
			case "changed":
				err = os.WriteFile(slot, []byte("modified"), 0600)
			case "replaced", "alias":
				if err = os.Rename(slot, slot+".old"); err != nil {
					t.Fatal(err)
				}
				if mode == "alias" {
					err = os.Link(db, slot)
				} else {
					err = os.WriteFile(slot, []byte("other"), 0600)
				}
			case "missing-live":
				err = os.Remove(db)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = s.ReleaseStaging(); (err != nil) != (mode == "missing-live") {
				t.Fatal(err)
			}
			if _, err = os.Stat(slot); os.IsNotExist(err) != (mode == "normal") {
				t.Fatal("wrong cleanup", err)
			}
			if _, err = os.Stat(other.Name()); err != nil {
				t.Fatal(err)
			}
			if mode != "missing-live" {
				if _, err = Open(db); err != nil {
					t.Fatal(err)
				}
			}
			if err = s.ReleaseStaging(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
