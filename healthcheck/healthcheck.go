// Package healthcheck is the probe a container's HEALTHCHECK runs inside it:
// one GET against the app itself, an exit code Docker understands and at most
// one line of output for `docker inspect` to show.
//
//	if os.Args[1] == "healthcheck" {
//	    os.Exit(healthcheck.Probe("http://127.0.0.1:"+port+"/health", "", 8*time.Second, os.Stderr))
//	}
package healthcheck

import (
	"fmt"
	"io"
	"net/http"
	"time"
)

// Probe GETs url and returns the process exit code: 0 on HTTP 200, else 1 with
// one line written to stderr. A non-empty host overrides the request's Host
// header — for apps (Django's ALLOWED_HOSTS included) that validate it before
// any route runs. timeout bounds connect and read together.
func Probe(url, host string, timeout time.Duration, stderr io.Writer) int {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	if host != "" {
		req.Host = host // sent Host header; the URL still decides where we connect
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(stderr, "healthcheck:", resp.Status)
		return 1
	}
	return 0
}
