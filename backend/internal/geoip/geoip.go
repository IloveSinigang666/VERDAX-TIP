// Package geoip resolves IP addresses to ISO-3166 country codes using a
// MaxMind-format mmdb file. By default the free DB-IP Country Lite database
// (CC BY 4.0, updated monthly, no license key) is downloaded automatically.
package geoip

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	maxminddb "github.com/oschwald/maxminddb-golang"
)

const downloadURLTemplate = "https://download.db-ip.com/free/dbip-country-lite-%d-%02d.mmdb.gz"
const maxAge = 35 * 24 * time.Hour

// Resolver wraps an open mmdb reader.
type Resolver struct {
	reader *maxminddb.Reader
}

type mmdbRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// EnsureDB returns a path to a reasonably fresh mmdb file, downloading it on
// first use and refreshing when older than ~35 days. Missing downloads leave
// any previous file intact.
func EnsureDB(ctx context.Context, dataDir string, client *http.Client, log *slog.Logger) (string, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", fmt.Errorf("geoip: mkdir: %w", err)
	}
	path := filepath.Join(dataDir, "geoip-country.mmdb")

	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < maxAge {
		return path, nil
	}

	now := time.Now().UTC()
	urls := []string{
		fmt.Sprintf(downloadURLTemplate, now.Year(), int(now.Month())),
		fmt.Sprintf(downloadURLTemplate, now.Year(), int(now.Month())-1), // previous month fallback
	}
	for _, url := range urls {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}
		log.Info("geoip: downloading country database", "url", redact(url))
		if err := download(ctx, client, url, path); err != nil {
			log.Warn("geoip: download failed, trying fallback", "err", err)
			continue
		}
		return path, nil
	}
	// Stale file is better than nothing.
	if st, err := os.Stat(path); err == nil {
		log.Warn("geoip: using stale database", "age_days", time.Since(st.ModTime()).Hours()/24)
		return path, nil
	}
	return "", fmt.Errorf("geoip: could not obtain country database")
}

func download(ctx context.Context, client *http.Client, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d", resp.StatusCode)
	}

	// DB-IP publishes the mmdb gzip-compressed.
	var body io.Reader = resp.Body
	if strings.HasSuffix(url, ".gz") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		defer gz.Close()
		body = gz
	}

	tmp := dest + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

// Open loads the mmdb file for lookups.
func Open(path string) (*Resolver, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip: open %s: %w", path, err)
	}
	return &Resolver{reader: reader}, nil
}

// CountryCode returns the ISO-3166 alpha-2 country for an IP, or "" when
// unknown, private or reserved.
func (r *Resolver) CountryCode(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return ""
	}
	var rec mmdbRecord
	if err := r.reader.Lookup(ip, &rec); err != nil {
		return ""
	}
	return rec.Country.ISOCode
}

func (r *Resolver) Close() { _ = r.reader.Close() }

func redact(url string) string {
	if i := strings.IndexByte(url, '?'); i >= 0 {
		return url[:i] + "?..."
	}
	return url
}
