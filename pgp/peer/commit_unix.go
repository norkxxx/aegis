//go:build !windows

package peer

import (
	"os"
	"path/filepath"
)

func commitChatFile(staged, path string) error {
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
