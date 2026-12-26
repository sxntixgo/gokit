package ssoconfig_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sxntixgo/gokit/ssoconfig"
)

func TestHandler(t *testing.T) {
	idp, dead, store := goodIdP(t), deadIdP(t), &memStore{}
	mgr, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: store, RedirectURL: "https://app.example.com/cb"})
	if err != nil {
		t.Fatal(err)
	}
	h := mgr.Handler(func(*http.Request) string { return "admin-1" })
	ask := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/api/admin/sso"+path, strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("%s %s %s = %d %s, want %d", method, path, body, rec.Code, rec.Body, want)
		}
		if strings.Contains(rec.Body.String(), secret) || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: the secret came back, or the answer may be stored: %s", method, path, rec.Body)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return out
	}

	if v := ask("GET", "", "", 200); v["source"] != "off" || v["redirect_url"] != "https://app.example.com/cb" {
		t.Errorf("first view = %v", v)
	}
	full := `{"enabled":true,"issuer":"` + idp.URL + `","client_id":"myapp","client_secret":"` + secret + `"}`
	if v := ask("PUT", "", full, 200); v["source"] != "app" || v["has_secret"] != true || v["updated_by"] != "admin-1" {
		t.Errorf("saved view = %v", v)
	}
	if v := ask("PUT", "", `{"issuer":"ftp://x"}`, 400); v["field"] != "issuer" || v["reason"] == "" || v["error"] != v["reason"] {
		t.Errorf("refused field = %v", v)
	}
	ask("PUT", "", `{"issuer":"`+dead.URL+`"}`, 502)
	ask("PUT", "", `{"unknown":1}`, 400)
	ask("PUT", "", `[]`, 400)
	if v := ask("POST", "/test", `{"issuer":" `+idp.URL+` "}`, 200); v["ok"] != true || v["authorization_endpoint"] != idp.URL+"/authorize" {
		t.Errorf("test = %v", v)
	}
	ask("POST", "/test", `{"issuer":"`+dead.URL+`"}`, 502)
	ask("POST", "/test", `nonsense`, 400)
	ask("POST", "", `{}`, 405)
	ask("GET", "/test", "", 405)

	store.setSaveErr(errors.New("disk full of " + secret))
	ask("PUT", "", `{"button_label":"x"}`, 500)
	if mgr.ButtonLabel() == "x" {
		t.Error("a failed save changed the settings")
	}
}
