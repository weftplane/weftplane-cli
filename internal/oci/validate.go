package oci

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"
)

// ValidateTarEntries applies the Registry §7.3 traversal validator: entries
// must be relative, no `..` segments, no absolute paths, no device/symlink
// escapes. Checked at push AND pull (defense in depth; §7.3).
func ValidateTarEntries(data []byte) error { return validateTarEntries(data) }

func validateTarEntries(data []byte) error {
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("parse tar: %w", err)
		}
		name := hdr.Name
		switch hdr.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("tar entry %q: link entries are not allowed", name)
		case tar.TypeBlock, tar.TypeChar, tar.TypeFifo:
			return fmt.Errorf("tar entry %q: device/fifo entries are not allowed", name)
		}
		if name == "" || strings.HasPrefix(name, "/") || path.IsAbs(name) {
			return fmt.Errorf("tar entry %q: absolute paths are not allowed", name)
		}
		clean := path.Clean(name)
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(name, "\x00") {
			return fmt.Errorf("tar entry %q: traversal segments are not allowed", name)
		}
	}
}
