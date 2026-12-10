package nextssl

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// PlatformName is the GitHub release platform of this process, e.g. "linux-x64".
func PlatformName() (string, error) {
	osn := map[string]string{"linux": "linux", "darwin": "macos", "windows": "windows"}[runtime.GOOS]
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	p := osn + "-" + arch
	switch p {
	case "linux-x64", "linux-arm64", "windows-x64", "windows-arm64", "macos-arm64":
		return p, nil
	}
	return "", fmt.Errorf("nextssl %s: no prebuilt library for %s/%s", abi.Version, runtime.GOOS, runtime.GOARCH)
}

func libName(p string) string {
	switch {
	case strings.HasPrefix(p, "windows"):
		return "nextssl_ffi.dll"
	case strings.HasPrefix(p, "macos"):
		return "libnextssl_ffi.dylib"
	}
	return "libnextssl_ffi.so"
}

// CacheDir is where downloaded libraries are kept (NEXTSSL_CACHE overrides it).
func CacheDir() string {
	if d := os.Getenv("NEXTSSL_CACHE"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "nextssl")
	}
	return filepath.Join(os.TempDir(), "nextssl")
}

var client = &http.Client{Timeout: 10 * time.Minute}

func get(url string) ([]byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nextssl-go/"+abi.Version)
	r, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("nextssl: %s: HTTP %d", url, r.StatusCode)
	}
	return io.ReadAll(r.Body)
}

// LibraryPath returns the native library of this release, downloading it from the GitHub release on first use
// and checking it against the release's SHA256SUMS. NEXTSSL_LIBRARY overrides it with a library of your own.
func LibraryPath(copyleft bool) (string, error) {
	if p := os.Getenv("NEXTSSL_LIBRARY"); p != "" {
		return p, nil
	}
	plat, err := PlatformName()
	if err != nil {
		return "", err
	}
	key := plat
	if copyleft {
		key += "-copyleft"
	}
	archive := fmt.Sprintf("nextssl-%s-%s.tar.gz", abi.Version, key)
	dest := filepath.Join(CacheDir(), abi.Version, key)
	lib := filepath.Join(dest, libName(plat))
	if _, err := os.Stat(filepath.Join(dest, "VERIFIED")); err == nil {
		return lib, nil
	}
	sums, err := get(abi.ReleaseURL + "/SHA256SUMS")
	if err != nil {
		return "", err
	}
	want := ""
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == archive {
			want = f[0]
		}
	}
	if want == "" {
		return "", fmt.Errorf("nextssl: %s is not in the release's SHA256SUMS", archive)
	}
	data, err := get(abi.ReleaseURL + "/" + archive)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return "", fmt.Errorf("nextssl: %s has SHA-256 %s, expected %s", archive, got, want)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", err
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		name := filepath.Base(h.Name)
		if h.Typeflag != tar.TypeReg || (name != libName(plat) && name != "LICENSE" && name != "BUILD_INFO.txt") {
			continue
		}
		tmp, err := os.CreateTemp(dest, "dl-*")
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(tmp, tr); err != nil {
			tmp.Close()
			return "", err
		}
		tmp.Close()
		if err := os.Rename(tmp.Name(), filepath.Join(dest, name)); err != nil {
			return "", err
		}
		found = found || name == libName(plat)
	}
	if !found {
		return "", fmt.Errorf("nextssl: %s holds no %s", archive, libName(plat))
	}
	if err := os.WriteFile(filepath.Join(dest, "VERIFIED"), []byte(want+"\n"), 0o644); err != nil {
		return "", err
	}
	return lib, nil
}
