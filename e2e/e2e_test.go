package e2e

import (
    "context"
    "net/http"
    "net/http/httptest"
    "net/url"
    "os"
    "path/filepath"
    "testing"
    "time"

    geocidr "github.com/F0gC10ud/geo-cidr"
)

type okHandler struct{}
func (okHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }

func TestEndToEnd_BlocklistsAndMetrics(t *testing.T) {
    // Skip in CI-friendly mode when server-based tests are restricted.
    if testing.Short() || os.Getenv("SKIP_SERVER_TESTS") == "1" || os.Getenv("CI_RESTRICTED") == "1" {
        t.Skip("Skipping server-based e2e test in restricted mode")
    }
    // Best-effort detection: try a quick round-trip to an httptest server.
    probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
    u, _ := url.Parse(probe.URL)
    client := &http.Client{Timeout: 200 * time.Millisecond}
    if resp, err := client.Get(probe.URL); err != nil || resp.StatusCode != http.StatusNoContent {
        if resp != nil { resp.Body.Close() }
        probe.Close()
        t.Skipf("Skipping e2e (network restricted to %s): %v", u.Host, err)
    }
    probe.Close()

    // Maltrail stub returning a CIDR
    maltrail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.WriteHeader(200)
        _, _ = w.Write([]byte("198.51.100.0/24\n# comment\n"))
    }))
    defer maltrail.Close()

    dir := t.TempDir()
    defPath := filepath.Join(dir, "default.txt")
    wlPath := filepath.Join(dir, "whitelist.txt")
    if err := os.WriteFile(defPath, []byte("10.0.0.0/8\n"), 0o600); err != nil { t.Fatal(err) }
    if err := os.WriteFile(wlPath, []byte("10.1.2.3\n"), 0o600); err != nil { t.Fatal(err) }

    cfg := geocidr.CreateConfig()
    cfg.MaltrailURL = maltrail.URL
    cfg.DefaultBlocklistPath = defPath
    cfg.WhitelistPath = wlPath
    cfg.MetricsPath = "/metrics"
    cfg.UpdateInterval = 30 * time.Millisecond
    cfg.GeoDBPath = "" // disable geo

    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    h, err := geocidr.New(ctx, okHandler{}, cfg, "e2e")
    if err != nil { t.Fatal(err) }

    srv := httptest.NewServer(h)
    defer srv.Close()

    // Allow initial update
    time.Sleep(80 * time.Millisecond)

    // Whitelisted address should pass even if inside default CIDR
    mustCode(t, doXFF(srv.URL+"/", cfg.RealIPHeader, "10.1.2.3"), http.StatusOK)

    // Default blocklist should block 10.2.3.4
    mustCode(t, doXFF(srv.URL+"/", cfg.RealIPHeader, "10.2.3.4"), http.StatusForbidden)

    // Maltrail CIDR should block 198.51.100.25
    mustCode(t, doXFF(srv.URL+"/", cfg.RealIPHeader, "198.51.100.25"), http.StatusForbidden)

    // Allowed address
    mustCode(t, doXFF(srv.URL+"/", cfg.RealIPHeader, "203.0.113.10"), http.StatusOK)

    // Metrics available
    resp, err := http.Get(srv.URL + "/metrics")
    if err != nil { t.Fatalf("metrics req: %v", err) }
    resp.Body.Close()
    if resp.StatusCode != http.StatusOK { t.Fatalf("metrics status=%d", resp.StatusCode) }
}

func doXFF(url, hdr, ip string) *http.Response {
    r, _ := http.NewRequest(http.MethodGet, url, nil)
    r.Header.Set(hdr, ip)
    resp, _ := http.DefaultClient.Do(r)
    return resp
}

func mustCode(t *testing.T, resp *http.Response, want int) {
    t.Helper()
    if resp == nil { t.Fatalf("nil response") }
    defer resp.Body.Close()
    if resp.StatusCode != want {
        t.Fatalf("status=%d, want=%d", resp.StatusCode, want)
    }
}
