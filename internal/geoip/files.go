package geoip

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/iplocation"
	"github.com/wzshiming/iplocation/source"
)

// checkInterval is how often at most a lookup has the downloaded files looked at for a change, and how long after one
// that was not there it is looked for again.
const checkInterval = time.Second

// fileTransport answers the requests package iplocation makes for its databases with the files they were downloaded
// into, those of dir: it sends no request. A file that is not there is not found.
type fileTransport struct{ dir string }

func (t fileTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response := &http.Response{Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody, Request: req}
	answer := func(status int) (*http.Response, error) {
		response.StatusCode, response.Status = status, http.StatusText(status)
		return response, nil
	}
	file, err := os.Open(value.CacheFile(t.dir, req.URL.String()))
	if errors.Is(err, os.ErrNotExist) {
		return answer(http.StatusNotFound)
	}
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	etag := fmt.Sprintf(`"%x-%x"`, info.Size(), info.ModTime().UnixNano())
	response.Header.Set("ETag", etag)
	if req.Header.Get("If-None-Match") == etag {
		file.Close()
		return answer(http.StatusNotModified)
	}
	response.ContentLength, response.Body = info.Size(), file
	return answer(http.StatusOK)
}

// File is where url is downloaded, one of URLs.
func (s Settings) File(url string) string { return value.CacheFile(s.DownloadPath, url) }

// URLs are what is to be downloaded for the databases s selects, none when IP location is off.
func (s Settings) URLs() ([]string, error) {
	if s.Disabled {
		return nil, nil
	}
	s = s.Normalize()
	var urls urlRecorder
	for _, name := range []string{s.CountrySource, s.ASNSource} {
		// A copy whose files are never found asks for each of them, one for each family or one for both.
		db, err := source.New(name, iplocation.WithCachePath(os.DevNull), iplocation.WithTransport(&urls))
		if err != nil {
			return nil, err
		}
		for _, addr := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
			_, _ = db.Lookup(netip.MustParseAddr(addr))
		}
	}
	slices.Sort(urls.urls)
	return slices.Compact(urls.urls), nil
}

// urlRecorder keeps the URLs asked for, and finds none.
type urlRecorder struct {
	mu   sync.Mutex
	urls []string
}

func (r *urlRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.urls = append(r.urls, req.URL.String())
	r.mu.Unlock()
	return &http.Response{StatusCode: http.StatusNotFound, Status: "Not Found", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: http.NoBody, Request: req}, nil
}
