// Package localfs handles private local files with symlink-safe os.Root pinning.
package localfs

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const MaxYAML = 262144

// Home respects the launcher's temporary session home.
func Home() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("missing absolute home directory")
	}
	return home, nil
}

// Subdir pins the verified non-symlink directory even if its pathname changes later.
func Subdir(parent *os.Root, name string, create bool) (*os.Root, error) {
	if create {
		if err := parent.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errors.New("expected a non-symlink directory")
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := dir.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		dir.Close()
		return nil, errors.New("directory changed")
	}
	return dir, nil
}

// PrivateDir creates (if needed) and pins a 0700 private directory without following parent symlinks.
func PrivateDir(path string) (*os.Root, error) {
	return openPrivateDir(path, true)
}

// OpenPrivateDir pins an existing private directory without creating it or following parent symlinks.
func OpenPrivateDir(path string) (*os.Root, error) {
	return openPrivateDir(path, false)
}

func openPrivateDir(path string, create bool) (*os.Root, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("expected an absolute directory path")
	}
	for _, seg := range strings.Split(path, string(filepath.Separator)) {
		if seg == ".." {
			return nil, errors.New("parent traversal not allowed")
		}
	}
	clean := filepath.Clean(path)
	if clean == string(filepath.Separator) {
		return nil, errors.New("cannot use filesystem root as private directory")
	}

	base := string(filepath.Separator)
	rel := strings.TrimPrefix(clean, base)
	if home, err := Home(); err == nil {
		cleanHome := filepath.Clean(home)
		if canonicalHome, evalErr := filepath.EvalSymlinks(cleanHome); evalErr == nil && canonicalHome == cleanHome {
			if r, relErr := filepath.Rel(cleanHome, clean); relErr == nil && r != "." && filepath.IsLocal(r) {
				base = cleanHome
				rel = r
			}
		}
	}

	cur, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		next, err := Subdir(cur, part, create)
		cur.Close()
		if err != nil {
			return nil, err
		}
		cur = next
	}
	if create {
		if err := cur.Chmod(".", 0700); err != nil {
			cur.Close()
			return nil, err
		}
	}
	return cur, nil
}

// Read opens a regular non-symlink file inside dir with a strict byte cap.
func Read(dir *os.Root, name string, limit int) ([]byte, error) {
	before, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("expected a non-symlink file")
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, before) || info.Size() > int64(limit) {
		return nil, errors.New("invalid or oversized file")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if len(data) > limit {
		return nil, errors.New("oversized file")
	}
	return data, err
}

// Write atomically writes a 0600 file inside dir via temp file + rename.
func Write(dir *os.Root, name string, data []byte) error {
	tmp := ".tmp-" + rand.Text()
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return dir.Rename(tmp, name)
}
