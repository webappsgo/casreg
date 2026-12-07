package metrics

import (
	"context"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

func registerSystemMetrics(registry *prometheus.Registry, dataDir string) {
	errors := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "casreg_system_metrics_collection_errors_total", Help: "System metric collection errors."}, []string{"metric"})
	registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_system_cpu_usage_percent", Help: "Current system CPU usage percentage."}, func() float64 {
			values, err := cpu.PercentWithContext(context.Background(), 0, false)
			if err != nil || len(values) == 0 {
				errors.WithLabelValues("cpu").Inc()
				return 0
			}
			return values[0]
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_system_memory_usage_percent", Help: "Current system memory usage percentage."}, func() float64 {
			value, err := mem.VirtualMemoryWithContext(context.Background())
			if err != nil {
				errors.WithLabelValues("memory").Inc()
				return 0
			}
			return value.UsedPercent
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_system_memory_used_bytes", Help: "System memory currently in use."}, func() float64 {
			value, err := mem.VirtualMemoryWithContext(context.Background())
			if err != nil {
				errors.WithLabelValues("memory").Inc()
				return 0
			}
			return float64(value.Used)
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "casreg_system_memory_total_bytes", Help: "Total system memory."}, func() float64 {
			value, err := mem.VirtualMemoryWithContext(context.Background())
			if err != nil {
				errors.WithLabelValues("memory").Inc()
				return 0
			}
			return float64(value.Total)
		}),
		newSystemDiskCollector(dataDir, errors),
		errors,
	)
}

type systemDiskCollector struct {
	path   string
	errors *prometheus.CounterVec
	usage  *prometheus.Desc
	used   *prometheus.Desc
	total  *prometheus.Desc
}

func (c *systemDiskCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.usage
	ch <- c.used
	ch <- c.total
}

func (c *systemDiskCollector) Collect(ch chan<- prometheus.Metric) {
	usage, err := disk.UsageWithContext(context.Background(), c.path)
	if err != nil {
		c.errors.WithLabelValues("disk").Inc()
		ch <- prometheus.MustNewConstMetric(c.usage, prometheus.GaugeValue, 0, c.path)
		ch <- prometheus.MustNewConstMetric(c.used, prometheus.GaugeValue, 0, c.path)
		ch <- prometheus.MustNewConstMetric(c.total, prometheus.GaugeValue, 0, c.path)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.usage, prometheus.GaugeValue, usage.UsedPercent, c.path)
	ch <- prometheus.MustNewConstMetric(c.used, prometheus.GaugeValue, float64(usage.Used), c.path)
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.GaugeValue, float64(usage.Total), c.path)
}

func newSystemDiskCollector(path string, errors *prometheus.CounterVec) *systemDiskCollector {
	return &systemDiskCollector{
		path:   path,
		errors: errors,
		usage:  prometheus.NewDesc("casreg_system_disk_usage_percent", "Disk usage percentage for the application data directory.", []string{"path"}, nil),
		used:   prometheus.NewDesc("casreg_system_disk_used_bytes", "Disk space used by the application data directory.", []string{"path"}, nil),
		total:  prometheus.NewDesc("casreg_system_disk_total_bytes", "Total disk space for the application data directory.", []string{"path"}, nil),
	}
}
