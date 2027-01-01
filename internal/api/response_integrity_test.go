package api

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netsa/internal/auth"
)

func TestRequestEnvelope(t *testing.T) {
	for _, tc := range []struct {
		typ, body string
		ok        bool
	}{
		{"Application/JSON; charset=utf-8", "{\"n\":2} \n", true},
		{"application/jsonp", "{}", false},
		{"application/json; charset=latin1", "{}", false},
		{"application/json", "null", false},
		{"application/json", "{} {}", false},
		{"application/json", "{\"x\":0}", false},
		{"application/json", "{}" + strings.Repeat(" ", 30), false},
	} {
		r := httptest.NewRequest("POST", "/api/settings", strings.NewReader(tc.body))
		r.ContentLength = -1
		r.Header.Set("Content-Type", tc.typ)
		var dst struct{ N int }
		if got := decodeFormMax(httptest.NewRecorder(), r, &dst, 16); got != tc.ok || got && dst.N != 2 {
			t.Errorf("type=%q body=%q ok=%v data=%v", tc.typ, tc.body, got, dst)
		}
	}
}

func TestWriteOriginSignalsMustAgree(t *testing.T) {
	h := sameOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		origin string
		status int
	}{
		{"https://soc.example", 204}, {"", 204}, {"http://soc.example", 403}, {"https://other.example", 403},
	} {
		r := httptest.NewRequest("POST", "https://soc.example/api/settings", nil)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("origin=%q code=%d", tc.origin, w.Code)
		}
	}
}

func TestProxyOriginRequiresUnambiguousBrowserSignal(t *testing.T) {
	h := sameOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		origin, site, extra string
	}{
		{"https://public.example", "none", ""},
		{"http://public.example", "same-origin", ""},
		{"https://", "same-origin", ""},
		{"https://public.example?", "same-origin", ""},
		{"https://public.example#frag", "same-origin", ""},
		{"https://public.example,https://other.example", "same-origin", ""},
		{"https://public.example", "same-origin", "Origin"},
		{"https://public.example", "same-origin", "Sec-Fetch-Site"},
	} {
		r := httptest.NewRequest("POST", "http://backend/api/settings", nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		if tc.extra != "" {
			r.Header.Add(tc.extra, r.Header.Get(tc.extra))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("%+v returned %d", tc, w.Code)
		}
	}
}

func TestCompressedCacheIsolationAndAccounting(t *testing.T) {
	cache := newRespCache()
	calls := 0
	payload := strings.Repeat("aggregate ", 2000)
	h := gzipHandler(cache.wrap(time.Minute, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, sessionOf(r).User+payload)
	}))
	read := func(user, encoding string, wantZip bool) int {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/overview", nil)
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, &auth.Session{User: user, Role: "viewer"}))
		r.Header.Set("Accept-Encoding", encoding)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		n := w.Body.Len()
		if (w.Header().Get("Content-Encoding") == "gzip") != wantZip {
			t.Fatalf("wrong encoding for %q", encoding)
		}
		var body io.Reader = w.Body
		if wantZip {
			gz, err := gzip.NewReader(body)
			if err != nil {
				t.Fatal(err)
			}
			defer gz.Close()
			body = gz
		}
		got, err := io.ReadAll(body)
		if err != nil || string(got) != user+payload {
			t.Fatalf("user %s invalid response, %v", user, err)
		}
		return n
	}
	zipped := read("alice", "GZip", true)
	for range 10 {
		read("alice", "br, gzip;q=0.8", true)
	}
	plain := read("alice", "gzip;q=0", false)
	read("alice", "no-gzip", false)
	if calls != 1 || cache.size() != int64(plain+zipped) {
		t.Fatalf("loads=%d bytes=%d", calls, cache.size())
	}
	read("bob", "gzip", true)
	if calls != 2 {
		t.Fatalf("shared response across users: %d", calls)
	}
	cache.clear()
	read("alice", "identity", false)
	if calls != 3 || cache.size() != int64(plain) {
		t.Fatal("stale compressed generation after clear")
	}
}

func TestLateCompletionCannotChargeReplacement(t *testing.T) {
	cache := newRespCache()
	stale := cache.entry("same")
	cache.clear()
	current := cache.entry("same")
	cache.account(current, 20)
	cache.account(stale, 200)
	if cache.size() != 20 {
		t.Fatal("discarded result was accounted against the current generation")
	}
}

func TestCacheDoesNotShareCookies(t *testing.T) {
	cache := newRespCache()
	calls := 0
	h := cache.wrap(time.Minute, func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.SetCookie(w, &http.Cookie{Name: "sample", Value: "changed"})
		_, _ = io.WriteString(w, "ok")
	})
	for range 2 {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("GET", "/api/overview", nil))
		if rec.Header().Get("Set-Cookie") == "" {
			t.Fatal("dropped cookie")
		}
	}
	if calls != 2 || cache.size() != 0 {
		t.Fatal("cached a response with a cookie")
	}
}

func BenchmarkAggregateCompression(b *testing.B) {
	payload := strings.Repeat("aggregate measurements ", 8192)
	handler := func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, payload) }
	for _, tc := range []struct {
		name  string
		cache bool
	}{{"uncached", false}, {"cached", true}} {
		b.Run(tc.name, func(b *testing.B) {
			h := http.HandlerFunc(handler)
			if tc.cache {
				h = newRespCache().wrap(time.Minute, h)
			}
			g := gzipHandler(h)
			r := httptest.NewRequest("GET", "/api/overview", nil)
			r.Header.Set("Accept-Encoding", "gzip")
			g.ServeHTTP(httptest.NewRecorder(), r)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				g.ServeHTTP(httptest.NewRecorder(), r)
			}
		})
	}
}
