package collector

// zip.go packs an output folder into a single .zip file (the --zip flag), which
// is easier to move off a jump host or hand to a colleague.

import (
	"archive/zip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ZipDir writes every file under dir into a zip archive at dest.
// Paths inside the archive start with the folder's own name, so unzipping
// recreates "openshifthound-<host>-<time>/..." rather than spilling files.
func ZipDir(dir, dest string) (err error) {
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// This deferred function runs last. If everything else succeeded but
	// closing the file fails (e.g. disk full on flush), we still report it,
	// thanks to the NAMED return value "err".
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()

	zw := zip.NewWriter(out)
	base := filepath.Base(filepath.Clean(dir))

	// filepath.WalkDir calls our function for every file and folder under dir.
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil // folders are implied by the file paths
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		// Zip paths always use forward slashes, even on Windows.
		name := filepath.ToSlash(filepath.Join(base, rel))
		dst, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(dst, src) // streams the file; never loads it all into memory
		return err
	})
	if walkErr != nil {
		zw.Close()
		return walkErr
	}
	return zw.Close() // writes the zip's central directory; required for a valid archive
}
