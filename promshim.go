package geocidr

import (
    "net/http"

    "github.com/prometheus/client_golang/prometheus"
    "github.com/prometheus/client_golang/prometheus/promhttp"
    dto "github.com/prometheus/client_model/go"
)

// Re-export types to satisfy interfaces without importing here.
type prometheusMetricFamily = dto.MetricFamily

// defaultPromHTTPHandlerFor builds a promhttp handler for a registry/gatherer.
func defaultPromHTTPHandlerFor(reg prometheusGatherer) http.Handler {
    if r, ok := reg.(*prometheus.Registry); ok {
        return promhttp.HandlerFor(r, promhttp.HandlerOpts{})
    }
    // If it's another gatherer, wrap it using an adapter that satisfies prometheus.Gatherer
    return promhttp.HandlerFor(promShimGatherer{g: reg}, promhttp.HandlerOpts{})
}

// promShimGatherer adapts our local gatherer interface to prometheus.Gatherer
type promShimGatherer struct{ g prometheusGatherer }

func (p promShimGatherer) Gather() ([]*dto.MetricFamily, error) { return p.g.Gather() }
