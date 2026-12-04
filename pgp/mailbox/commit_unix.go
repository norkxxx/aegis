//go:build !windows

package mailbox

import (
	"os"
	"path/filepath"
)

func commit(staged, path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	if err = os.Rename(staged, path); err != nil {
		return err
	}
	return directory.Sync()
}
