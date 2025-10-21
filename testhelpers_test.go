package geocidr

import (
    "net/http"
    "net/http/httptest"
    "os"
    "testing"
    "time"
)

// skipServerTests skips tests that require starting an HTTP server or making
// real HTTP client calls when running under restricted sandboxes (e.g. CI) or
// when the user explicitly requests it.
func skipServerTests(t *testing.T) {
    t.Helper()
    if testing.Short() || os.Getenv("SKIP_SERVER_TESTS") == "1" || os.Getenv("CI_RESTRICTED") == "1" {
        t.Skip("Skipping server-based tests in CI-friendly/restricted mode")
    }

    // Best-effort detection: try to round-trip to an httptest server.
    // If even loopback is blocked, assume restricted and skip.
    ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.WriteHeader(http.StatusNoContent)
    }))
    defer ts.Close()
    c := &http.Client{Timeout: 200 * time.Millisecond}
    resp, err := c.Get(ts.URL)
    if err != nil {
        t.Skipf("Skipping server-based tests (network restricted: %v)", err)
    }
    _ = resp.Body.Close()
}

