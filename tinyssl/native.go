package tinyssl

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// CacheDir is where the embedded library is written, because the system loader needs a file (TINYSSL_CACHE overrides it).
func CacheDir() string {
	if d := os.Getenv("TINYSSL_CACHE"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "tinyssl")
	}
	return filepath.Join(os.TempDir(), "tinyssl")
}

// LibraryPath returns the native library of this module. It is embedded in the program (only the one of the target
// platform) and written to CacheDir; an existing file is compared byte by byte at every start. Nothing is downloaded.
// TINYSSL_LIBRARY names a library of your own instead.
func LibraryPath() (string, error) {
	if p := os.Getenv("TINYSSL_LIBRARY"); p != "" {
		return p, nil
	}
	if len(libData) == 0 {
		return "", fmt.Errorf("tinyssl %s: no library for %s/%s", abi.Version, runtime.GOOS, runtime.GOARCH)
	}
	dir, err := filepath.Abs(filepath.Join(CacheDir(), abi.Version, runtime.GOOS+"-"+runtime.GOARCH))
	if err != nil {
		return "", err
	}
	lib := filepath.Join(dir, libFile)
	if have, err := os.ReadFile(lib); err == nil && bytes.Equal(have, libData) {
		return lib, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, "lib-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(libData); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), lib); err != nil {
		// another process may have written it first
		if have, err := os.ReadFile(lib); err == nil && bytes.Equal(have, libData) {
			return lib, nil
		}
		return "", err
	}
	return lib, nil
}
