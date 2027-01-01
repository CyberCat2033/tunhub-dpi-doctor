package localfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateDirReadWriteRejectsSymlinks(t *testing.T) {
	base := t.TempDir()
	dir, err := PrivateDir(filepath.Join(base, "priv"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	if err := Write(dir, "sample.json", []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	got, err := Read(dir, "sample.json", 64)
	if err != nil || string(got) != `{"ok":true}` {
		t.Fatalf("read mismatch: %q %v", got, err)
	}
	if _, err := Read(dir, "sample.json", 4); err == nil {
		t.Fatal("accepted oversized file")
	}

	info, err := os.Stat(filepath.Join(base, "priv/sample.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("bad file mode: %v %v", info, err)
	}
	dirInfo, err := os.Stat(filepath.Join(base, "priv"))
	if err != nil || dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("bad dir mode: %v %v", dirInfo, err)
	}

	if err := os.Symlink(filepath.Join(base, "priv/sample.json"), filepath.Join(base, "priv/link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, "link.json", 64); err == nil {
		t.Fatal("accepted symlink file")
	}

	// P1 #7: PrivateDir and OpenPrivateDir must never follow parent symlinks.
	realParent := filepath.Join(base, "real-parent")
	if err := os.Mkdir(realParent, 0700); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(base, "link-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	if r, err := PrivateDir(filepath.Join(linkParent, "child")); err == nil {
		r.Close()
		t.Fatal("PrivateDir followed parent symlink")
	}
	if _, err := os.Stat(filepath.Join(realParent, "child")); !os.IsNotExist(err) {
		t.Fatal("PrivateDir created child directory through symlink")
	}
	if r, err := OpenPrivateDir(filepath.Join(base, "does-not-exist", "reports")); !os.IsNotExist(err) {
		if r != nil {
			r.Close()
		}
		t.Fatalf("expected os.ErrNotExist from OpenPrivateDir, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "does-not-exist")); !os.IsNotExist(err) {
		t.Fatal("OpenPrivateDir unexpectedly created missing directory")
	}
}
