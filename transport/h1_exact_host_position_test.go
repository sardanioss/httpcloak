package transport

import (
	"strings"
	"testing"

	http "github.com/sardanioss/http"
	"github.com/sardanioss/httpcloak/fingerprint"
)

// A listed Host and Connection go out where listed, as Android's
// HttpsURLConnection sends them. Host's value is always the request's host.
func TestExactHeadersPlaceHostAndConnectionOverHTTP1(t *testing.T) {
	srv := startH1LineCapture(t)
	ua := "User-Agent: Dalvik/2.1.0 (Linux; U; Android 14; Pixel 8 Build/AP2A.240805.005)"
	listed := []string{"Accept-Encoding: gzip", ua, "Host: stale.example", "Connection: Keep-Alive"}
	want := []string{"Accept-Encoding: gzip", ua, "Host: " + captureHost(srv), "Connection: Keep-Alive"}
	assertExactH1Lines(t, srv, listed, want)
}

// An unlisted Host still goes first; an unlisted Connection is not added.
func TestExactHeadersUnlistedHostStaysFirstOverHTTP1(t *testing.T) {
	srv := startH1LineCapture(t)
	listed := []string{"Accept-Encoding: gzip", "User-Agent: test/1.0"}
	want := append([]string{"Host: " + captureHost(srv)}, listed...)
	assertExactH1Lines(t, srv, listed, want)
}

// Lowercase names keep their spelling and position. A lowercase connection
// used to be dropped.
func TestExactHeadersLowercaseHostAndConnectionOverHTTP1(t *testing.T) {
	srv := startH1LineCapture(t)
	listed := []string{"accept: */*", "connection: keep-alive", "host: stale.example"}
	want := []string{"accept: */*", "connection: keep-alive", "host: " + captureHost(srv)}
	assertExactH1Lines(t, srv, listed, want)
}

// A Host listed twice still goes out once: a second one is a 400 (RFC 9112).
func TestExactHeadersSendOneHostOverHTTP1(t *testing.T) {
	srv := startH1LineCapture(t)
	listed := []string{"Host: a.example", "Accept: */*", "host: b.example"}
	want := []string{"Host: " + captureHost(srv), "Accept: */*"}
	assertExactH1Lines(t, srv, listed, want)
}

func captureHost(srv *h1LineCapture) string {
	return strings.TrimSuffix(strings.TrimPrefix(srv.url, "https://"), "/")
}

// assertExactH1Lines sends listed as ExactHeaders on every HTTP/1.1 path and
// expects want on the wire.
func assertExactH1Lines(t *testing.T, srv *h1LineCapture, listed, want []string) {
	t.Helper()
	var exact []fingerprint.HeaderPair
	for _, l := range listed {
		k, v, _ := strings.Cut(l, ": ")
		exact = append(exact, hp(k, v))
	}
	for _, path := range h1Paths {
		t.Run(path, func(t *testing.T) {
			got := srv.send(t, path, "chrome-latest", &Request{ExactHeaders: exact})
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// A listed close keeps the connection out of the pool in any spelling. A
// lowercase connection used to be dropped, so this never came up.
func TestExactHeadersCloseInAnySpellingIsNotPooled(t *testing.T) {
	tr := &HTTP1Transport{}
	resp := &http.Response{ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}}
	for _, name := range []string{"Connection", "connection"} {
		req := &http.Request{Header: http.Header{name: {"close"}, exactHeadersKey: {"1"}}}
		if tr.shouldKeepAlive(req, resp) {
			t.Errorf("%s: close was kept alive", name)
		}
	}
}
