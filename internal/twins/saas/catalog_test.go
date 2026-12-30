package saas_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas"
)

func TestCatalogDefaultBootZeroConflictsAndLifecycle(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := core.NewRegistry("simverse")
	twins := saas.DefaultTwins("simverse", st)
	if len(twins) != 50 {
		t.Fatalf("expected 50 built-in SaaS twins, got %d", len(twins))
	}

	dnsSrv, err := core.NewDNSServer("127.0.0.1:0", "simverse", "127.0.0.1", "", reg, nil)
	if err != nil {
		t.Fatalf("new dns: %v", err)
	}

	for _, tw := range twins {
		if err := reg.RegisterSaaS(tw); err != nil {
			t.Fatalf("register saas twin %q failed (hostname conflict?): %v", tw.Name(), err)
		}
		// Verify canonical instantiation, empty Seed, and Reset work for every twin.
		fresh, err := saas.NewByName(tw.Name(), "simverse", st)
		if err != nil {
			t.Fatalf("NewByName(%q) failed: %v", tw.Name(), err)
		}
		if fresh.Name() != tw.Name() {
			t.Fatalf("NewByName(%q) returned mismatched name %q", tw.Name(), fresh.Name())
		}
		if err := tw.Seed(ctx, map[string]any{}); err != nil {
			t.Fatalf("Seed empty for %q failed: %v", tw.Name(), err)
		}
		if err := tw.Reset(ctx); err != nil {
			t.Fatalf("Reset for %q failed: %v", tw.Name(), err)
		}
		for _, host := range tw.Hostnames() {
			if ip, ok := dnsSrv.ResolveHost(host); !ok || ip == nil {
				t.Fatalf("DNS failed to resolve host %q for twin %q", host, tw.Name())
			}
		}
	}

	// Verify suite & common aliases resolve properly.
	for alias, want := range map[string]string{
		"google":        "google_workspace",
		"gworkspace":    "google_workspace",
		"m365":          "microsoft365",
		"msgraph":       "microsoft365",
		"monday.com":    "monday",
		"sfdc":          "salesforce",
		"cf":              "cloudflare",
		"pd":              "pagerduty",
		"splunk":          "siem",
		"falcon":          "edr",
		"crowdstrike":     "edr",
		"snow":            "servicenow",
		"hashicorp_vault": "vault",
		"virustotal":      "threatintel",
		"abuseipdb":       "threatintel",
	} {
		if got := saas.CanonicalName(alias); got != want {
			t.Fatalf("CanonicalName(%q) = %q, want %q", alias, got, want)
		}
	}
}
