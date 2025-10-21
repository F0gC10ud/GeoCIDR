package geocidr

import (
    "context"
    "net/http"
    "net/http/httptest"
    "net"
    "os"
    "strings"
    "testing"
    "time"
)

// fake next handler
type okHandler struct{}
func (okHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }

// fake geo provider
type fakeGeo struct{ m map[string]string }
func (f fakeGeo) Country(ip net.IP) (string, error) { if v, ok := f.m[ip.String()]; ok {return v, nil}; return "", nil }
func (f fakeGeo) Close() error { return nil }

func writeTestFiles(t *testing.T) (defPath, wlPath string) {
    t.Helper()
    def := t.TempDir() + "/default.txt"
    wl := t.TempDir() + "/whitelist.txt"
    mustWrite(t, def, "# default list\n1.2.3.4\n10.0.0.0/8\n")
    mustWrite(t, wl, "# whitelist\n1.2.3.4\n")
    return def, wl
}

func mustWrite(t *testing.T, p, s string) { t.Helper(); if err := os.WriteFile(p, []byte(s), 0o600); err != nil { t.Fatalf("write %s: %v", p, err) } }

func TestBlocklistAndWhitelist(t *testing.T) {
    // This test spins up an HTTP server and performs client requests
    // (middleware fetches from a local maltrail stub). Skip in restricted CI.
    skipServerTests(t)
    def, wl := writeTestFiles(t)

    // Prepare a maltrail test server
    ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.WriteHeader(200)
        _, _ = w.Write([]byte("5.6.7.0/24\n# comment\n"))
    }))
    defer ts.Close()

    cfg := CreateConfig()
    cfg.DefaultBlocklistPath = def
    cfg.WhitelistPath = wl
    cfg.MaltrailURL = ts.URL
    cfg.UpdateInterval = 50 * time.Millisecond
    cfg.MetricsPath = "/metrics"

    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()

    h, err := New(ctx, okHandler{}, cfg, "test")
    if err != nil { t.Fatal(err) }
    mw := h.(*GeoCIDR)

    // wait for initial load
    time.Sleep(120 * time.Millisecond)

    // 1. 1.2.3.4 is whitelisted
    rr := doReq(mw, "1.2.3.4", cfg)
    if rr.Code != http.StatusOK { t.Fatalf("expected 200 for whitelisted ip, got %d", rr.Code) }

    // 2. 10.1.2.3 is in default blocklist cidr
    rr = doReq(mw, "10.1.2.3", cfg)
    if rr.Code != http.StatusForbidden { t.Fatalf("expected 403 for default cidr, got %d", rr.Code) }
    if !strings.Contains(rr.Body.String(), "default") { t.Fatalf("expected default in body: %q", rr.Body.String()) }

    // 3. 5.6.7.9 is in maltrail cidr
    rr = doReq(mw, "5.6.7.9", cfg)
    if rr.Code != http.StatusForbidden { t.Fatalf("expected 403 for maltrail cidr, got %d", rr.Code) }
    if !strings.Contains(rr.Body.String(), "maltrail") { t.Fatalf("expected maltrail in body: %q", rr.Body.String()) }

    // 4. 203.0.113.10 is not blocked by lists
    rr = doReq(mw, "203.0.113.10", cfg)
    if rr.Code != http.StatusOK { t.Fatalf("expected 200 for allowed ip, got %d", rr.Code) }
}

func doReq(h http.Handler, ip string, cfg *Config) *httptest.ResponseRecorder {
    rr := httptest.NewRecorder()
    r := httptest.NewRequest(http.MethodGet, "http://unit/", nil)
    r.Header.Set(cfg.RealIPHeader, ip)
    h.ServeHTTP(rr, r)
    return rr
}

func TestGeoBlocking(t *testing.T) {
    cfg := CreateConfig()
    cfg.BlockCountries = []string{"RU"}
    cfg.MetricsPath = "/metrics"

    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()

    h, err := New(ctx, okHandler{}, cfg, "test")
    if err != nil { t.Fatal(err) }
    mw := h.(*GeoCIDR)
    // inject fake geo provider
    mw.geo = fakeGeo{m: map[string]string{"203.0.113.5": "RU", "203.0.113.10": "US"}}

    rr := doReq(mw, "203.0.113.5", cfg)
    if rr.Code != http.StatusForbidden { t.Fatalf("expected 403 for RU, got %d", rr.Code) }
    rr = doReq(mw, "203.0.113.10", cfg)
    if rr.Code != http.StatusOK { t.Fatalf("expected 200 for US, got %d", rr.Code) }
}

func TestMetricsEndpoint(t *testing.T) {
    cfg := CreateConfig()
    cfg.MetricsPath = "/metrics"
    cfg.UpdateInterval = time.Hour // avoid background churn
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    h, err := New(ctx, okHandler{}, cfg, "test")
    if err != nil { t.Fatal(err) }

    rr := httptest.NewRecorder()
    r := httptest.NewRequest(http.MethodGet, "http://unit/metrics", nil)
    h.ServeHTTP(rr, r)
    if rr.Code != http.StatusOK { t.Fatalf("metrics code=%d body=%q", rr.Code, rr.Body.String()) }
    if !strings.Contains(rr.Body.String(), "geo_cidr_not_filtered_total") {
        t.Fatalf("expected metrics output, got: %q", rr.Body.String())
    }
}
