package model

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/tursodatabase/libsql-client-go/libsql"
)

// openLibSQL creates a single-instance remote libSQL connection. Credentials
// are passed separately so they never enter the URL or its error messages.
func openLibSQL(databaseURL, token string) (*sql.DB, error) {
	parsed, err := url.Parse(strings.TrimSpace(databaseURL))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid libSQL database URL")
	}
	if parsed.Scheme != "libsql" && parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, fmt.Errorf("libSQL database URL must use libsql://, https://, or private-network http://")
	}
	if len(parsed.Query()) != 0 {
		return nil, fmt.Errorf("libSQL database URL must not contain query parameters")
	}
	if parsed.Scheme == "http" {
		if err := validatePrivateLibSQLHost(parsed.Hostname()); err != nil {
			return nil, err
		}
	}
	options := []libsql.Option{}
	if token != "" {
		options = append(options, libsql.WithAuthToken(token))
	}
	connector, err := libsql.NewConnector(parsed.String(), options...)
	if err != nil {
		return nil, fmt.Errorf("create libSQL connector: URL or connector options are invalid")
	}
	return sql.OpenDB(connector), nil
}

func validatePrivateLibSQLHost(host string) error {
	if address, err := netip.ParseAddr(host); err == nil {
		if address.IsPrivate() || address.IsLoopback() {
			return nil
		}
		return fmt.Errorf("unencrypted libSQL HTTP requires a private or loopback host")
	}
	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("unencrypted libSQL HTTP host must resolve only to private or loopback addresses")
	}
	for _, item := range addresses {
		address, parseErr := netip.ParseAddr(item.IP.String())
		if parseErr != nil || !address.IsPrivate() && !address.IsLoopback() {
			return fmt.Errorf("unencrypted libSQL HTTP host must resolve only to private or loopback addresses")
		}
	}
	return nil
}
