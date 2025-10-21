package geocidr

import (
    "context"
    "crypto/sha256"
    "fmt"
    "io"
    "net"
    "net/http"
    "os"
    "path/filepath"
    "strings"
)

// GeoCIDR is the Traefik middleware.
type GeoCIDR struct {
    next     http.Handler
    name     string
    cfg      *Config
    bl       *Blocklist
    geo      GeoProvider
    metrics  *Metrics
    promPath string
    promH    http.Handler
}

// New creates a new middleware instance.
func New(ctx context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
    if cfg == nil {
        cfg = CreateConfig()
    }
    bl := NewBlocklist()
    metrics := NewMetrics()
    // prepare geo provider
    mmdb, err := NewMMDBProvider(cfg.GeoDBPath)
    if err != nil {
        if !cfg.FailOpen {
            return nil, fmt.Errorf("failed to open geo db: %w", err)
        }
    }
    m := &GeoCIDR{
        next:     next,
        name:     name,
        cfg:      cfg,
        bl:       bl,
        geo:      mmdb,
        metrics:  metrics,
        promPath: cfg.MetricsPath,
    }
    // Start updaters
    startBlocklistUpdater(ctx, cfg, bl, metrics, &http.Client{Timeout: cfg.Timeout})
    // Dynamic reload of local files (optional)
    startBlocklistFileWatcher(ctx, cfg, bl, metrics, &http.Client{Timeout: cfg.Timeout})

    // Geo DB update support (optional)
    if mmdb != nil && cfg.GeoDBUpdateURL != "" && cfg.GeoDBPath != "" {
        startGeoDBUpdater(ctx, cfg, mmdb, metrics, m.fetchAndReplace)
    }

    // Prepare Prometheus handler
    m.promH = m.promHandler()

    return m, nil
}

func (m *GeoCIDR) promHandler() http.Handler {
    // Lazy import to keep handler creation here
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        // Defer import to avoid a hard dependency here in signature
        // Handler wired in ServeHTTP below using client_golang promhttp.
        // Rebuild handler on demand to use current registry.
        h := m.buildPromHTTP()
        h.ServeHTTP(w, r)
    })
}

func (m *GeoCIDR) buildPromHTTP() http.Handler {
    // Construct a promhttp handler for our registry
    return promHTTPHandlerFor(m.metrics.reg)
}

// promHTTPHandlerFor is a small indirection to make testing easier.
var promHTTPHandlerFor = func(reg prometheusGatherer) http.Handler { return defaultPromHTTPHandlerFor(reg) }

type prometheusGatherer interface{ Gather() ([]*prometheusMetricFamily, error) }

// These types/functions are declared in a separate file to avoid importing promhttp here directly.

// ServeHTTP is the core middleware logic.
func (m *GeoCIDR) ServeHTTP(w http.ResponseWriter, r *http.Request) {
    // Metrics endpoint
    if m.promPath != "" && r.URL != nil && r.URL.Path == m.promPath {
        m.promH.ServeHTTP(w, r)
        return
    }

    ip := m.extractClientIP(r)

    // Check whitelist + blocklists
    if blocked, src := m.bl.IsBlocked(ip); blocked {
        m.metrics.blocks.WithLabelValues(src).Inc()
        http.Error(w, fmt.Sprintf("forbidden by %s blocklist", src), http.StatusForbidden)
        return
    }

    // Geo blocking
    if len(m.cfg.BlockCountries) > 0 && m.geo != nil && ip != nil {
        if cc, err := m.geo.Country(ip); err == nil && cc != "" {
            for _, bcc := range m.cfg.BlockCountries {
                if strings.EqualFold(cc, bcc) {
                    m.metrics.blocks.WithLabelValues("geo").Inc()
                    m.metrics.geoCountryBlocks.WithLabelValues(strings.ToUpper(cc)).Inc()
                    http.Error(w, fmt.Sprintf("forbidden by geo block (%s)", cc), http.StatusForbidden)
                    return
                }
            }
        }
    }

    m.metrics.notFiltered.Inc()
    m.next.ServeHTTP(w, r)
}

func (m *GeoCIDR) extractClientIP(r *http.Request) net.IP {
    h := strings.TrimSpace(m.cfg.RealIPHeader)
    if h != "" {
        if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
            // take first from XFF
            if i := strings.IndexByte(v, ','); i >= 0 {
                v = v[:i]
            }
            v = strings.TrimSpace(v)
            if ip := net.ParseIP(v); ip != nil {
                return ip
            }
        }
    }
    host, _, err := net.SplitHostPort(r.RemoteAddr)
    if err == nil {
        if ip := net.ParseIP(host); ip != nil {
            return ip
        }
    }
    // fallback: try whole RemoteAddr
    if ip := net.ParseIP(r.RemoteAddr); ip != nil {
        return ip
    }
    return nil
}

// fetchAndReplace downloads a URL to a temp file and atomically replaces dest.
func (m *GeoCIDR) fetchAndReplace(ctx context.Context, url, dest string) error {
    req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
    if err != nil { return err }
    cli := &http.Client{Timeout: m.cfg.Timeout}
    resp, err := cli.Do(req)
    if err != nil { return err }
    defer resp.Body.Close()
    if resp.StatusCode < 200 || resp.StatusCode >= 300 { return fmt.Errorf("download status %s", resp.Status) }

    dir := filepath.Dir(dest)
    tmp, err := os.CreateTemp(dir, ".geodb-*")
    if err != nil { return err }
    tmpPath := tmp.Name()
    defer func(){ tmp.Close(); os.Remove(tmpPath) }()

    h := sha256.New()
    mw := io.MultiWriter(tmp, h)
    if _, err := io.Copy(mw, resp.Body); err != nil { return err }
    if err := tmp.Sync(); err != nil { return err }
    if err := os.Rename(tmpPath, dest); err != nil { return err }
    return nil
}

// Below are small shims to allow building promhttp handler without importing it in this file.
// They are implemented in promshim.go to keep dependencies tidy.
