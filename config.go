package geocidr

import "time"

// Config holds the plugin configuration.
type Config struct {
    MaltrailURL           string        `json:"maltrailURL,omitempty"`
    DefaultBlocklistPath  string        `json:"defaultBlocklistPath,omitempty"`
    WhitelistPath         string        `json:"whitelistPath,omitempty"`
    MetricsPath           string        `json:"metricsPath,omitempty"`
    UpdateInterval        time.Duration `json:"updateInterval,omitempty"`
    GeoDBPath             string        `json:"geoDBPath,omitempty"`
    GeoDBUpdateURL        string        `json:"geoDBUpdateURL,omitempty"`
    GeoDBUpdateInterval   time.Duration `json:"geoDBUpdateInterval,omitempty"`
    BlockCountries        []string      `json:"blockCountries,omitempty"`
    RealIPHeader          string        `json:"realIPHeader,omitempty"`
    FailOpen              bool          `json:"failOpen,omitempty"`
    Timeout               time.Duration `json:"timeout,omitempty"`
}

// CreateConfig returns a default config.
func CreateConfig() *Config {
    return &Config{
        MaltrailURL:         "http://127.0.0.1:8338/fail2ban",
        MetricsPath:         "/metrics",
        UpdateInterval:      5 * time.Minute,
        GeoDBUpdateInterval: 24 * time.Hour,
        RealIPHeader:        "X-Forwarded-For",
        Timeout:             10 * time.Second,
    }
}
