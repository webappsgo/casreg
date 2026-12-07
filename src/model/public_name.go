package model

import (
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var publicNamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

var reservedPublicNames = map[string]struct{}{}

var reservedPublicNameList = strings.Fields(`api server static assets healthz health status metrics version webhook webhooks internal private public well-known cgi-bin tmp temp backup backups debug test dev staging null undefined nil true false default index home main admin administrator administration root superuser sysadmin sysop system sys operator owner staff moderator mod manager management manage console panel cpanel backend config configuration wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply bot bots anonymous guest everyone nobody me self www mail ftp smtp imap pop ns ns1 ns2 localhost login logout register signup signin signout auth oauth callback account accounts profile settings dashboard user users org orgs organization organizations team teams group groups password reset verify invite invites preferences search explore discover trending help support docs documentation about contact terms privacy legal security info new edit delete create update all download downloads upload billing sales hello graphql mcp swagger rest rpc ws websocket cdn media uploads files images css js fonts img feed rss atom sitemap robots favicon manifest library v1 v2 _catalog streams alpine ubuntu debian centos fedora rocky almalinux busybox scratch nginx apache httpd caddy traefik haproxy redis memcached mysql mariadb postgres postgresql mongodb mongo cassandra elasticsearch opensearch influxdb node python ruby golang rust php openjdk dotnet perl swift wordpress drupal ghost nextcloud jenkins registry vault consul rabbitmq kafka nats prometheus grafana portainer minio etcd coredns docker moby google microsoft amazon aws azure apple meta facebook github gitlab bitbucket atlassian hashicorp canonical redhat suse kubernetes k8s cncf mozilla cloudflare fastly bitnami chainguard linuxfoundation eclipse`)

var privilegedPublicNames = map[string]struct{}{}

var publicNameFileExtensions = []string{".xml", ".txt", ".json", ".ico", ".html", ".htm", ".php", ".js", ".css", ".map", ".webmanifest", ".png", ".jpg", ".svg", ".zip"}

func init() {
	for _, name := range reservedPublicNameList {
		reservedPublicNames[name] = struct{}{}
	}
	for _, name := range strings.Fields("admin administrator administration root superuser sysadmin sysop system sys operator owner staff moderator mod manager management manage console panel cpanel backend config configuration wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply bot bots anonymous guest everyone nobody me self www") {
		privilegedPublicNames[name] = struct{}{}
	}
}

// NormalizePublicName applies the shared namespace normalization rules.
func NormalizePublicName(value string) string {
	return strings.ToLower(norm.NFKC.String(strings.TrimSpace(value)))
}

// ValidPublicName rejects names that cannot safely occupy vanity URL space.
func ValidPublicName(value string) bool {
	name := NormalizePublicName(value)
	return PublicNameSyntaxValid(name) && !IsReservedPublicName(name)
}

// PublicNameSyntaxValid checks the common lowercase slug syntax and length.
func PublicNameSyntaxValid(value string) bool {
	name := NormalizePublicName(value)
	if len(name) < 2 || len(name) > 39 || !publicNamePattern.MatchString(name) || strings.Contains(name, "--") {
		return false
	}
	return true
}

// IsReservedPublicName implements the cross-resource reserved-name checks.
func IsReservedPublicName(value string) bool {
	name := NormalizePublicName(value)
	name = strings.TrimPrefix(name, "@")
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	if _, ok := reservedPublicNames[name]; ok {
		return true
	}
	for _, extension := range publicNameFileExtensions {
		if strings.HasSuffix(name, extension) {
			return true
		}
	}
	for privileged := range privilegedPublicNames {
		if strings.HasPrefix(name, privileged) && len(name) > len(privileged) && allASCIIDigits(name[len(privileged):]) {
			return true
		}
	}
	return false
}

func allASCIIDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}
