package value

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wzshiming/bored/config"
)

// IsHTTP reports whether file is an http or https URL.
func IsHTTP(file string) bool {
	return strings.HasPrefix(file, "http://") || strings.HasPrefix(file, "https://")
}

// LocalPath is the path of a local file of the config: a leading "~" is the home directory, a leading "." configDir.
func LocalPath(configDir, file string) (string, error) {
	if strings.HasPrefix(file, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, file[1:]), nil
	}
	if strings.HasPrefix(file, ".") {
		return filepath.Join(configDir, file[1:]), nil
	}
	return file, nil
}

// Location is where something is read from: a file or a URL, exactly one of the two, and how the URL is downloaded.
type Location struct {
	File, URL string
	Download  config.Download
}

// LocalFile is the file a Location is read from.
type LocalFile struct {
	Path string
	// Downloaded tells that a URL is downloaded into the file, which is not there until it first is.
	Downloaded bool
}

// Local is the file l is read from: its own, resolved against configDir, or the one of cacheDir its URL is downloaded
// into, see CacheFile.
func (l Location) Local(configDir, cacheDir string) (LocalFile, error) {
	if err := l.check(); err != nil {
		return LocalFile{}, err
	}
	if l.URL != "" {
		return LocalFile{Path: CacheFile(cacheDir, l.URL), Downloaded: true}, nil
	}
	path, err := LocalPath(configDir, l.File)
	return LocalFile{Path: path}, err
}

// check checks that l is one file or one URL, and what tells how its URL is downloaded.
func (l Location) check() error {
	if err := checkInterval(l.Download, "download"); err != nil {
		return err
	}
	switch {
	case l.File != "" && l.URL != "":
		return errors.New("file and url cannot both be set")
	case l.File == "" && l.URL == "":
		return errors.New("has neither file nor url")
	case l.URL == "" && l.Download != (config.Download{}):
		return config.Errorf("%s only used with url", config.Term("download is"))
	case l.URL != "" && !IsHTTP(l.URL):
		return fmt.Errorf("url %q is no http or https URL", l.URL)
	}
	return nil
}
