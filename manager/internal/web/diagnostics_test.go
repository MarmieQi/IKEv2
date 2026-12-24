package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiagnosticsAccess(t *testing.T) {
	s := &Server{}
	token := s.ensureAuth().create("")
	h := s.Handler()
	r := httptest.NewRequest("GET", "/diagnostics", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "封禁与异常 IP") {
		t.Fatal(w.Body.String())
	}
}
