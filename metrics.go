package geocidr

import (
    "github.com/prometheus/client_golang/prometheus"
)

type Metrics struct {
    reg                 *prometheus.Registry
    blocks              *prometheus.CounterVec
    notFiltered         prometheus.Counter
    listSize            *prometheus.GaugeVec
    geoCountryBlocks    *prometheus.CounterVec
    lastUpdateTimestamp *prometheus.GaugeVec
    errors              *prometheus.CounterVec
}

func NewMetrics() *Metrics {
    reg := prometheus.NewRegistry()
    m := &Metrics{reg: reg}
    m.blocks = prometheus.NewCounterVec(prometheus.CounterOpts{
        Name: "geo_cidr_block_total",
        Help: "Total requests blocked by source",
    }, []string{"source"})
    m.notFiltered = prometheus.NewCounter(prometheus.CounterOpts{
        Name: "geo_cidr_not_filtered_total",
        Help: "Total requests not filtered by the middleware",
    })
    m.listSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{
        Name: "geo_cidr_list_size",
        Help: "Number of entries in a list",
    }, []string{"list"})
    m.geoCountryBlocks = prometheus.NewCounterVec(prometheus.CounterOpts{
        Name: "geo_cidr_geo_block_by_country_total",
        Help: "Total requests blocked by geo per country",
    }, []string{"country"})
    m.lastUpdateTimestamp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
        Name: "geo_cidr_last_update_timestamp_seconds",
        Help: "Unix timestamp of the last successful update",
    }, []string{"component"})
    m.errors = prometheus.NewCounterVec(prometheus.CounterOpts{
        Name: "geo_cidr_errors_total",
        Help: "Total errors by component",
    }, []string{"component"})
    reg.MustRegister(m.blocks, m.notFiltered, m.listSize, m.geoCountryBlocks, m.lastUpdateTimestamp, m.errors)
    return m
}

