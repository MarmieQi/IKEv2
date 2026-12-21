package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticsAccess(t *testing.T) {
	s := &Server{sessions: map[string]time.Time{"test": time.Now().Add(time.Hour)}}
	h := s.Handler()
	r := httptest.NewRequest("GET", "/diagnostics", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "test"})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "暂无握手事件") {
		t.Fatal(w.Body.String())
	}
}
