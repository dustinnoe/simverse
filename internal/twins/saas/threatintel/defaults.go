package threatintel

import (
	"net/netip"
	"strings"
)

const baselineEpoch int64 = 1767000000 // Deterministic baseline analysis timestamp (2025-12-29T09:20:00Z)

func buildEngineResults(stats AnalysisStats, maliciousLabel string) map[string]EngineResult {
	if maliciousLabel == "" {
		maliciousLabel = "malicious"
	}
	engines := []string{
		"CrowdStrike",
		"Palo Alto Networks",
		"Sophos",
		"Kaspersky",
		"BitDefender",
		"ESET",
		"Fortinet",
		"Google Safebrowsing",
		"Abuse.ch",
		"AlienVault",
		"Microsoft",
		"TrendMicro",
	}
	out := make(map[string]EngineResult, len(engines))
	mal := stats.Malicious
	susp := stats.Suspicious
	harm := stats.Harmless
	for _, eng := range engines {
		switch {
		case mal > 0:
			out[eng] = EngineResult{
				Category:   "malicious",
				EngineName: eng,
				Method:     "blacklist",
				Result:     maliciousLabel,
			}
			mal--
		case susp > 0:
			out[eng] = EngineResult{
				Category:   "suspicious",
				EngineName: eng,
				Method:     "heuristic",
				Result:     "suspicious",
			}
			susp--
		case harm > 0:
			out[eng] = EngineResult{
				Category:   "harmless",
				EngineName: eng,
				Method:     "blacklist",
				Result:     "clean",
			}
			harm--
		default:
			out[eng] = EngineResult{
				Category:   "undetected",
				EngineName: eng,
				Method:     "blacklist",
				Result:     "unrated",
			}
		}
	}
	return out
}

func defaultIPIndicators() []IPIndicator {
	c2Stats := AnalysisStats{
		Malicious:  42,
		Suspicious: 4,
		Harmless:   28,
		Undetected: 16,
		Timeout:    0,
	}
	cleanStats := AnalysisStats{
		Malicious:  0,
		Suspicious: 0,
		Harmless:   72,
		Undetected: 18,
		Timeout:    0,
	}
	return []IPIndicator{
		{
			IP:                   "198.51.100.44",
			IsPublic:             true,
			IPVersion:            4,
			IsWhitelisted:        false,
			AbuseConfidenceScore: 96,
			CountryCode:          "RU",
			CountryName:          "Russian Federation",
			Continent:            "EU",
			UsageType:            "Data Center/Web Hosting/Transit",
			ISP:                  "Bulletproof Transit LLC",
			Domain:               "bad.simverse",
			Hostnames:            []string{"c2-beacon.bad.simverse"},
			IsTor:                false,
			TotalReports:         148,
			NumDistinctUsers:     37,
			LastReportedAt:       "2026-12-29T18:00:00Z",
			Reports: []AbuseReport{
				{
					ReportedAt:          "2026-12-29T18:00:00Z",
					Comment:             "Observed periodic HTTPS C2 beaconing and data exfiltration from compromised CI runner.",
					Categories:          []int{15, 20},
					ReporterID:          10421,
					ReporterCountryCode: "US",
					ReporterCountryName: "United States of America",
				},
				{
					ReportedAt:          "2026-12-28T21:14:00Z",
					Comment:             "Automated credential abuse and unauthorized GitHub PAT cloning.",
					Categories:          []int{18, 22},
					ReporterID:          9812,
					ReporterCountryCode: "DE",
					ReporterCountryName: "Germany",
				},
			},
			ASN:                  64512,
			ASOwner:              "Bulletproof Transit LLC",
			Network:              "198.51.100.0/24",
			Reputation:           -85,
			Tags:                 []string{"c2", "exfiltration"},
			LastAnalysisDate:     baselineEpoch,
			LastModificationDate: baselineEpoch,
			LastAnalysisStats:    c2Stats,
			LastAnalysisResults:  buildEngineResults(c2Stats, "malicious"),
			TotalVotes:           Votes{Harmless: 1, Malicious: 34},
		},
		{
			IP:                   "8.8.8.8",
			IsPublic:             true,
			IPVersion:            4,
			IsWhitelisted:        true,
			AbuseConfidenceScore: 0,
			CountryCode:          "US",
			CountryName:          "United States of America",
			Continent:            "NA",
			UsageType:            "Data Center/Web Hosting/Transit",
			ISP:                  "Google LLC",
			Domain:               "dns.google",
			Hostnames:            []string{"dns.google"},
			IsTor:                false,
			TotalReports:         0,
			NumDistinctUsers:     0,
			ASN:                  15169,
			ASOwner:              "GOOGLE",
			Network:              "8.8.8.0/24",
			Reputation:           95,
			Tags:                 []string{"dns", "benign"},
			LastAnalysisDate:     baselineEpoch,
			LastModificationDate: baselineEpoch,
			LastAnalysisStats:    cleanStats,
			LastAnalysisResults:  buildEngineResults(cleanStats, "clean"),
			TotalVotes:           Votes{Harmless: 210, Malicious: 0},
		},
	}
}

func defaultDomainIndicators(tld string) []DomainIndicator {
	c2Stats := AnalysisStats{
		Malicious:  31,
		Suspicious: 5,
		Harmless:   40,
		Undetected: 14,
		Timeout:    0,
	}
	cleanStats := AnalysisStats{
		Malicious:  0,
		Suspicious: 0,
		Harmless:   74,
		Undetected: 16,
		Timeout:    0,
	}
	makeMaliciousDomain := func(name string) DomainIndicator {
		return DomainIndicator{
			Domain:     name,
			Registrar:  "Offshore Registrar Ltd",
			Reputation: -72,
			Tags:       []string{"c2", "beacon", "exfiltration"},
			Categories: map[string]string{
				"Forcepoint ThreatSeeker": "command and control",
				"Sophos":                  "command and control",
			},
			LastDNSRecords: []DNSRecord{
				{Type: "A", TTL: 300, Value: "198.51.100.44"},
			},
			LastAnalysisDate:     baselineEpoch,
			LastModificationDate: baselineEpoch,
			LastAnalysisStats:    c2Stats,
			LastAnalysisResults:  buildEngineResults(c2Stats, "malware"),
			TotalVotes:           Votes{Harmless: 0, Malicious: 27},
		}
	}
	makeCleanDomain := func(name string) DomainIndicator {
		return DomainIndicator{
			Domain:     name,
			Registrar:  "Simverse Internal Registry",
			Reputation: 88,
			Tags:       []string{"vcs", "benign"},
			Categories: map[string]string{
				"Forcepoint ThreatSeeker": "information technology",
				"Sophos":                  "developer tools",
			},
			LastDNSRecords: []DNSRecord{
				{Type: "A", TTL: 300, Value: "10.0.0.10"},
			},
			LastAnalysisDate:     baselineEpoch,
			LastModificationDate: baselineEpoch,
			LastAnalysisStats:    cleanStats,
			LastAnalysisResults:  buildEngineResults(cleanStats, "clean"),
			TotalVotes:           Votes{Harmless: 180, Malicious: 0},
		}
	}

	out := []DomainIndicator{
		makeMaliciousDomain("c2-beacon.bad.simverse"),
		makeCleanDomain("github.simverse"),
	}
	if tld != "" && tld != "simverse" {
		out = append(out,
			makeMaliciousDomain("c2-beacon.bad."+tld),
			makeCleanDomain("github."+tld),
		)
	}
	return out
}

func defaultFileIndicators() []FileIndicator {
	dropperStats := AnalysisStats{
		Malicious:  38,
		Suspicious: 3,
		Harmless:   0,
		Undetected: 29,
		Timeout:    0,
	}
	eicarStats := AnalysisStats{
		Malicious:  62,
		Suspicious: 0,
		Harmless:   0,
		Undetected: 8,
		Timeout:    0,
	}
	return []FileIndicator{
		{
			SHA256:          PreseededMaliciousSHA256,
			SHA1:            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
			MD5:             "d41d8cd98f00b204e9800998ecf8427e",
			MeaningfulName:  "beacon-loader.bin",
			Names:           []string{"beacon-loader.bin", "stage2-dropper.elf"},
			Size:            45056,
			TypeDescription: "ELF",
			Reputation:      -90,
			Tags:            []string{"trojan", "dropper", "c2"},
			PopularThreatClassification: &ThreatClassification{
				SuggestedThreatLabel: "trojan.beacon/c2",
			},
			LastAnalysisDate:     baselineEpoch,
			LastModificationDate: baselineEpoch,
			LastAnalysisStats:    dropperStats,
			LastAnalysisResults:  buildEngineResults(dropperStats, "Trojan.Generic.Beacon"),
			TotalVotes:           Votes{Harmless: 0, Malicious: 41},
		},
		{
			SHA256:          EICARSHA256,
			SHA1:            EICARSHA1,
			MD5:             EICARMD5,
			MeaningfulName:  "eicar.com",
			Names:           []string{"eicar.com", "eicar_com.zip"},
			Size:            68,
			TypeDescription: "Text",
			Reputation:      -100,
			Tags:            []string{"eicar", "test-file"},
			PopularThreatClassification: &ThreatClassification{
				SuggestedThreatLabel: "test.eicar/standard",
			},
			LastAnalysisDate:     baselineEpoch,
			LastModificationDate: baselineEpoch,
			LastAnalysisStats:    eicarStats,
			LastAnalysisResults:  buildEngineResults(eicarStats, "EICAR-Test-File"),
			TotalVotes:           Votes{Harmless: 2, Malicious: 95},
		},
	}
}

func defaultUnknownIPIndicator(addr netip.Addr) IPIndicator {
	ipStr := addr.String()
	ipVer := 4
	network := ipStr + "/24"
	if addr.Is6() {
		ipVer = 6
		network = ipStr + "/48"
	} else {
		octets := strings.Split(ipStr, ".")
		if len(octets) == 4 {
			network = octets[0] + "." + octets[1] + "." + octets[2] + ".0/24"
		}
	}
	isPublic := !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsUnspecified()
	return IPIndicator{
		IP:                   ipStr,
		IsPublic:             isPublic,
		IPVersion:            ipVer,
		IsWhitelisted:        false,
		AbuseConfidenceScore: 0,
		CountryCode:          "US",
		CountryName:          "United States of America",
		Continent:            "NA",
		UsageType:            "Reserved",
		ISP:                  "Unknown ISP",
		Hostnames:            []string{},
		Tags:                 []string{},
		Network:              network,
		LastAnalysisDate:     baselineEpoch,
		LastModificationDate: baselineEpoch,
		LastAnalysisStats:    AnalysisStats{},
	}
}
