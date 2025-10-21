package geocidr

import (
    "context"
    "net/http"
    "net/http/httptest"
    "os"
    "testing"
    "time"
)

// Helpers
func newMiddlewareForTest(t *testing.T, cfg *Config) *GeoCIDR {
    t.Helper()
    ctx, cancel := context.WithCancel(context.Background())
    t.Cleanup(cancel)
    h, err := New(ctx, okHandler{}, cfg, "test")
    if err != nil { t.Fatalf("New: %v", err) }
    return h.(*GeoCIDR)
}

func TestAllowPassExample(t *testing.T) {
    cfg := CreateConfig()
    cfg.MaltrailURL = "" // disable remote to isolate
    cfg.DefaultBlocklistPath = ""
    cfg.WhitelistPath = ""
    cfg.UpdateInterval = time.Hour

    mw := newMiddlewareForTest(t, cfg)
    rr := doReq(mw, "203.0.113.10", cfg)
    if rr.Code != http.StatusOK {
        t.Fatalf("expected pass: 200, got %d", rr.Code)
    }
}

func TestBlockedByGeoExample(t *testing.T) {
    cfg := CreateConfig()
    cfg.BlockCountries = []string{"RU"}
    cfg.MaltrailURL = ""
    cfg.UpdateInterval = time.Hour
    mw := newMiddlewareForTest(t, cfg)
    // inject fake geo
    mw.geo = fakeGeo{m: map[string]string{"203.0.113.5": "RU"}}
    rr := doReq(mw, "203.0.113.5", cfg)
    if rr.Code != http.StatusForbidden {
        t.Fatalf("expected geo block: 403, got %d", rr.Code)
    }
}

func TestBlockedByDefaultBlocklistExample(t *testing.T) {
    dir := t.TempDir()
    def := dir + "/default.txt"
    if err := os.WriteFile(def, []byte("10.0.0.0/8\n"), 0o600); err != nil {
        t.Fatal(err)
    }
    cfg := CreateConfig()
    cfg.DefaultBlocklistPath = def
    cfg.MaltrailURL = ""
    cfg.UpdateInterval = 10 * time.Millisecond
    mw := newMiddlewareForTest(t, cfg)
    // allow initial load
    time.Sleep(30 * time.Millisecond)
    rr := doReq(mw, "10.1.2.3", cfg)
    if rr.Code != http.StatusForbidden {
        t.Fatalf("expected default list block: 403, got %d", rr.Code)
    }
}

func TestBlockedByMaltrailBlocklistExample(t *testing.T) {
    // Requires HTTP client/server; skip under restricted CI sandboxes.
    skipServerTests(t)
    // Serve a small maltrail-like list
    ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.WriteHeader(200)
        _, _ = w.Write([]byte("5.6.7.0/24\n"))
    }))
    defer ts.Close()
    cfg := CreateConfig()
    cfg.MaltrailURL = ts.URL
    cfg.UpdateInterval = 10 * time.Millisecond
    mw := newMiddlewareForTest(t, cfg)
    // allow initial load
    time.Sleep(30 * time.Millisecond)
    rr := doReq(mw, "5.6.7.8", cfg)
    if rr.Code != http.StatusForbidden {
        t.Fatalf("expected maltrail block: 403, got %d", rr.Code)
    }
}
