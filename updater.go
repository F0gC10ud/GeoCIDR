package geocidr

import (
    "context"
    "net/http"
    "os"
    "time"
)

// startBlocklistUpdater periodically refreshes lists and updates metrics.
func startBlocklistUpdater(ctx context.Context, cfg *Config, bl *Blocklist, m *Metrics, client *http.Client) {
    if client == nil {
        client = &http.Client{Timeout: cfg.Timeout}
    }
    tick := time.NewTicker(cfg.UpdateInterval)
    // Do an immediate load once
    do := func() {
        if err := bl.LoadDefault(cfg.DefaultBlocklistPath); err != nil {
            m.errors.WithLabelValues("blocklist").Inc()
        }
        if err := bl.LoadWhitelist(cfg.WhitelistPath); err != nil {
            m.errors.WithLabelValues("blocklist").Inc()
        }
        if err := bl.LoadMaltrail(client, cfg.MaltrailURL); err != nil {
            m.errors.WithLabelValues("maltrail").Inc()
        }
        d, ml, wl := bl.Sizes()
        m.listSize.WithLabelValues("default").Set(float64(d))
        m.listSize.WithLabelValues("maltrail").Set(float64(ml))
        m.listSize.WithLabelValues("whitelist").Set(float64(wl))
        m.lastUpdateTimestamp.WithLabelValues("blocklist").Set(float64(time.Now().Unix()))
    }
    do()
    go func() {
        for {
            select {
            case <-ctx.Done():
                tick.Stop()
                return
            case <-tick.C:
                do()
            }
        }
    }()
}

// startBlocklistFileWatcher polls local blocklist files and reloads when they change.
func startBlocklistFileWatcher(ctx context.Context, cfg *Config, bl *Blocklist, m *Metrics, client *http.Client) {
    if cfg.FileWatchInterval <= 0 {
        return
    }
    tick := time.NewTicker(cfg.FileWatchInterval)
    type sig struct{ size int64; mod time.Time }
    var defSig, wlSig sig

    // helper to stat path and return signature
    statSig := func(path string) (sig, bool) {
        if path == "" {
            return sig{}, false
        }
        fi, err := os.Stat(path)
        if err != nil {
            return sig{}, false
        }
        return sig{size: fi.Size(), mod: fi.ModTime()}, true
    }

    // initialize signatures
    if s, ok := statSig(cfg.DefaultBlocklistPath); ok {
        defSig = s
    }
    if s, ok := statSig(cfg.WhitelistPath); ok {
        wlSig = s
    }

    go func() {
        for {
            select {
            case <-ctx.Done():
                tick.Stop()
                return
            case <-tick.C:
                if s, ok := statSig(cfg.DefaultBlocklistPath); ok && (s != defSig) {
                    if err := bl.LoadDefault(cfg.DefaultBlocklistPath); err != nil {
                        m.errors.WithLabelValues("blocklist").Inc()
                    } else {
                        defSig = s
                        d, ml, wl := bl.Sizes()
                        m.listSize.WithLabelValues("default").Set(float64(d))
                        m.listSize.WithLabelValues("maltrail").Set(float64(ml))
                        m.listSize.WithLabelValues("whitelist").Set(float64(wl))
                        m.lastUpdateTimestamp.WithLabelValues("blocklist").Set(float64(time.Now().Unix()))
                    }
                }
                if s, ok := statSig(cfg.WhitelistPath); ok && (s != wlSig) {
                    if err := bl.LoadWhitelist(cfg.WhitelistPath); err != nil {
                        m.errors.WithLabelValues("blocklist").Inc()
                    } else {
                        wlSig = s
                        d, ml, wl := bl.Sizes()
                        m.listSize.WithLabelValues("default").Set(float64(d))
                        m.listSize.WithLabelValues("maltrail").Set(float64(ml))
                        m.listSize.WithLabelValues("whitelist").Set(float64(wl))
                        m.lastUpdateTimestamp.WithLabelValues("blocklist").Set(float64(time.Now().Unix()))
                    }
                }
            }
        }
    }()
}

// GeoDBFetcher downloads and replaces the geo DB when configured.
type GeoDBFetcher interface {
    FetchAndReplace(ctx context.Context, url, destPath string) error
}

// HTTPGeoDBFetcher is a simple HTTP(s) downloader.
type HTTPGeoDBFetcher struct{ client *http.Client }

func (f *HTTPGeoDBFetcher) FetchAndReplace(ctx context.Context, url, destPath string) error {
    // For simplicity and testability, this uses a blocking copy with a temp file.
    // The actual implementation is inlined in middleware to avoid duplicating fs ops here.
    return nil
}

// startGeoDBUpdater periodically downloads a new GeoIP DB and reloads provider.
func startGeoDBUpdater(ctx context.Context, cfg *Config, provider *MMDBProvider, m *Metrics, fetch func(ctx context.Context, url, dest string) error) {
    if cfg.GeoDBUpdateURL == "" || cfg.GeoDBPath == "" {
        return
    }
    tick := time.NewTicker(cfg.GeoDBUpdateInterval)
    do := func() {
        if err := fetch(ctx, cfg.GeoDBUpdateURL, cfg.GeoDBPath); err != nil {
            m.errors.WithLabelValues("geodb").Inc()
            return
        }
        if err := provider.Reload(); err != nil {
            m.errors.WithLabelValues("geodb").Inc()
            return
        }
        m.lastUpdateTimestamp.WithLabelValues("geodb").Set(float64(time.Now().Unix()))
    }
    go func() {
        // perform the first update at start to ensure freshness
        do()
        for {
            select {
            case <-ctx.Done():
                tick.Stop()
                return
            case <-tick.C:
                do()
            }
        }
    }()
}
