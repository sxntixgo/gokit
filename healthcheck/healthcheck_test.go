package healthcheck

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var stderr bytes.Buffer
	if code := Probe(srv.URL+"/health", "", 2*time.Second, &stderr); code != 0 {
		t.Errorf("got exit %d, want 0", code)
	}
	if stderr.String() != "" {
		t.Errorf("a healthy probe must print nothing, got %q", stderr.String())
	}
}

func TestProbeBadStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "db down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var stderr bytes.Buffer
	if code := Probe(srv.URL+"/health", "", 2*time.Second, &stderr); code != 1 {
		t.Errorf("got exit %d, want 1", code)
	}
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "503") {
		t.Errorf("want one stderr line mentioning the status, got %q", stderr.String())
	}
}

func TestProbeTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close() // nothing listens anymore

	var stderr bytes.Buffer
	if code := Probe(url+"/health", "", 2*time.Second, &stderr); code != 1 {
		t.Errorf("got exit %d, want 1", code)
	}
	if strings.TrimSpace(stderr.String()) == "" {
		t.Error("a failed request must print one line on stderr")
	}
}

func TestProbeTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var stderr bytes.Buffer
	if code := Probe(srv.URL+"/health", "", 20*time.Millisecond, &stderr); code != 1 {
		t.Errorf("got exit %d, want 1 (the request should have timed out)", code)
	}
}

func TestProbeHostHeader(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var stderr bytes.Buffer
	if code := Probe(srv.URL+"/health", "books.example.com", 2*time.Second, &stderr); code != 0 {
		t.Fatalf("got exit %d, want 0 (%s)", code, stderr.String())
	}
	if gotHost != "books.example.com" {
		t.Errorf("host override: server saw Host %q, want books.example.com", gotHost)
	}

	gotHost = ""
	if code := Probe(srv.URL+"/health", "", 2*time.Second, &stderr); code != 0 {
		t.Fatalf("got exit %d, want 0", code)
	}
	if !strings.HasPrefix(gotHost, "127.0.0.1:") {
		t.Errorf("empty host must keep the URL's own Host, server saw %q", gotHost)
	}
}
