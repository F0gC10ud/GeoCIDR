package geocidr

import (
    "errors"
    "net"
    "strings"
    "sync/atomic"

    "github.com/oschwald/geoip2-golang"
)

// GeoProvider abstracts country lookups.
type GeoProvider interface {
    Country(ip net.IP) (string, error)
    Close() error
}

// MMDBProvider implements GeoProvider backed by a MaxMind DB.
type MMDBProvider struct {
    reader atomic.Pointer[geoip2.Reader]
    path   string
}

func NewMMDBProvider(path string) (*MMDBProvider, error) {
    if path == "" {
        return &MMDBProvider{}, nil
    }
    r, err := geoip2.Open(path)
    if err != nil {
        return nil, err
    }
    p := &MMDBProvider{path: path}
    p.reader.Store(r)
    return p, nil
}

func (p *MMDBProvider) Country(ip net.IP) (string, error) {
    r := p.reader.Load()
    if r == nil {
        return "", errors.New("geo db not loaded")
    }
    rec, err := (*r).Country(ip)
    if err != nil {
        return "", err
    }
    return strings.ToUpper(rec.Country.IsoCode), nil
}

func (p *MMDBProvider) Close() error {
    r := p.reader.Swap(nil)
    if r != nil {
        return (*r).Close()
    }
    return nil
}

// Reload reloads the DB from the same path (used after updater replaces the file).
func (p *MMDBProvider) Reload() error {
    if p.path == "" {
        return nil
    }
    r, err := geoip2.Open(p.path)
    if err != nil {
        return err
    }
    old := p.reader.Swap(r)
    if old != nil {
        (*old).Close()
    }
    return nil
}

