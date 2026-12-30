package webapp

import "strings"

// DefaultProfileID is the default web application profile when none is specified.
const DefaultProfileID = "nginx_app"

// Profile describes the built-in identity, default headers, and default ports
// for a supported web server, reverse proxy, or middleware stack.
type Profile struct {
	ID            string
	DisplayName   string
	ServerHeader  string
	PoweredBy     string
	ExtraHeaders  map[string]string
	DefaultHTTP   uint16
	DefaultHTTPS  uint16
	Version       string
	Description   string
}

var profiles = map[string]Profile{
	"nginx_app": {
		ID:           "nginx_app",
		DisplayName:  "Nginx 1.26.2 Web & Reverse Proxy",
		ServerHeader: "nginx/1.26.2",
		PoweredBy:    "",
		ExtraHeaders: map[string]string{},
		DefaultHTTP:  80,
		DefaultHTTPS: 443,
		Version:      "1.26.2",
		Description:  "Nginx 1.26.2 web/API server and reverse proxy",
	},
	"apache_php": {
		ID:           "apache_php",
		DisplayName:  "Apache 2.4.62 + PHP 8.3.12 (WordPress)",
		ServerHeader: "Apache/2.4.62 (Debian)",
		PoweredBy:    "PHP/8.3.12",
		ExtraHeaders: map[string]string{},
		DefaultHTTP:  80,
		DefaultHTTPS: 443,
		Version:      "2.4.62",
		Description:  "Apache HTTP Server with PHP 8.3 and WordPress-style CMS endpoints",
	},
	"iis_aspnet": {
		ID:           "iis_aspnet",
		DisplayName:  "Microsoft IIS 10.0 + ASP.NET",
		ServerHeader: "Microsoft-IIS/10.0",
		PoweredBy:    "ASP.NET",
		ExtraHeaders: map[string]string{
			"X-AspNet-Version": "4.0.30319",
		},
		DefaultHTTP:  80,
		DefaultHTTPS: 443,
		Version:      "10.0",
		Description:  "Microsoft IIS 10.0 application server with ASP.NET headers and endpoints",
	},
	"tomcat_java": {
		ID:           "tomcat_java",
		DisplayName:  "Apache Tomcat 10.1",
		ServerHeader: "Apache Tomcat/10.1.31",
		PoweredBy:    "",
		ExtraHeaders: map[string]string{},
		DefaultHTTP:  8080,
		DefaultHTTPS: 443,
		Version:      "10.1.31",
		Description:  "Apache Tomcat 10.1 servlet container with Manager application and health API",
	},
	"grafana_dash": {
		ID:           "grafana_dash",
		DisplayName:  "Grafana 11.3",
		ServerHeader: "Grafana",
		PoweredBy:    "",
		ExtraHeaders: map[string]string{
			"X-Frame-Options": "deny",
		},
		DefaultHTTP:  3000,
		DefaultHTTPS: 443,
		Version:      "11.3.1",
		Description:  "Grafana 11.3 observability dashboard and datasource API",
	},
	"jenkins_ci": {
		ID:           "jenkins_ci",
		DisplayName:  "Jenkins 2.479.1 CI",
		ServerHeader: "Jetty(12.0.14)",
		PoweredBy:    "",
		ExtraHeaders: map[string]string{
			"X-Jenkins":         "2.479.1",
			"X-Jenkins-Session": "9f8c2a1b",
		},
		DefaultHTTP:  8080,
		DefaultHTTPS: 443,
		Version:      "2.479.1",
		Description:  "Jenkins 2.479 CI/CD server with job, crumb, and stateful build execution APIs",
	},
}

// ResolveProfile returns the Profile matching name (case-insensitive, with common aliases),
// falling back to DefaultProfileID ("nginx_app").
func ResolveProfile(name string) Profile {
	norm := strings.ToLower(strings.TrimSpace(name))
	norm = strings.ReplaceAll(norm, "-", "_")
	switch norm {
	case "", "nginx", "nginx_app":
		return profiles["nginx_app"]
	case "apache", "apache_php", "wordpress", "lamp":
		return profiles["apache_php"]
	case "iis", "iis_aspnet", "aspnet":
		return profiles["iis_aspnet"]
	case "tomcat", "tomcat_java", "java":
		return profiles["tomcat_java"]
	case "grafana", "grafana_dash":
		return profiles["grafana_dash"]
	case "jenkins", "jenkins_ci", "ci":
		return profiles["jenkins_ci"]
	default:
		if p, ok := profiles[norm]; ok {
			return p
		}
		return profiles[DefaultProfileID]
	}
}

// KnownProfiles returns all canonical profile IDs in deterministic order.
func KnownProfiles() []string {
	return []string{
		"nginx_app",
		"apache_php",
		"iis_aspnet",
		"tomcat_java",
		"grafana_dash",
		"jenkins_ci",
	}
}
