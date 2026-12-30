package servicenow

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type numberRule struct {
	prefix string
	start  int
}

var tableNumberRules = map[string]numberRule{
	"incident":       {prefix: "INC", start: 10001},
	"change_request": {prefix: "CHG", start: 30001},
	"problem":        {prefix: "PRB", start: 40001},
	"sc_request":     {prefix: "REQ", start: 10001},
	"sc_req_item":    {prefix: "RITM", start: 10001},
	"change_task":    {prefix: "CTASK", start: 10001},
	"task":           {prefix: "TASK", start: 10001},
}

func formatRecordNumber(prefix string, seq int) string {
	return fmt.Sprintf("%s%07d", prefix, seq)
}

func nextNumberForTable(meta *twinMeta, table string) string {
	rule, ok := tableNumberRules[table]
	if !ok {
		return ""
	}
	if meta.Counters == nil {
		meta.Counters = make(map[string]int)
	}
	seq := meta.Counters[table]
	if seq < rule.start {
		seq = rule.start
	}
	meta.Counters[table] = seq + 1
	return formatRecordNumber(rule.prefix, seq)
}

func advanceCounterFromNumber(meta *twinMeta, table, number string) {
	rule, ok := tableNumberRules[table]
	if !ok || !strings.HasPrefix(number, rule.prefix) {
		return
	}
	digits := strings.TrimPrefix(number, rule.prefix)
	n, err := strconv.Atoi(digits)
	if err != nil {
		return
	}
	if meta.Counters == nil {
		meta.Counters = make(map[string]int)
	}
	if n+1 > meta.Counters[table] {
		meta.Counters[table] = n + 1
	}
}

// Baseline sys_ids (32 lowercase hex chars) for deterministic tests and scenarios.
const (
	BaselineGroupNetOpsID = "10000000000000000000000000000001"
	BaselineGroupSecOpsID = "10000000000000000000000000000002"

	BaselineUserAdminID = "20000000000000000000000000000001"
	BaselineUserAliceID = "20000000000000000000000000000002"
	BaselineUserBobID   = "20000000000000000000000000000003"

	BaselineCIServerDC01ID  = "30000000000000000000000000000001"
	BaselineCIServerApp01ID = "30000000000000000000000000000002"
	BaselineCINetFW01ID     = "30000000000000000000000000000003"
	BaselineCINetSW01ID     = "30000000000000000000000000000004"

	BaselineIncident1ID = "40000000000000000000000000000001"
	BaselineIncident2ID = "40000000000000000000000000000002"

	BaselineChange1ID = "50000000000000000000000000000001"
)

func (t *Twin) ensureBootstrappedLocked(ctx context.Context) (twinMeta, error) {
	meta, err := t.loadMetaLocked(ctx)
	if err != nil {
		return meta, err
	}
	if meta.Bootstrapped {
		return meta, nil
	}

	now := snowNow()
	if err := t.writeBaselineLocked(ctx, &meta, now); err != nil {
		return meta, err
	}
	meta.Bootstrapped = true
	if err := t.saveMetaLocked(ctx, meta); err != nil {
		return meta, err
	}
	return meta, nil
}

func (t *Twin) writeBaselineLocked(ctx context.Context, meta *twinMeta, now string) error {
	baseMeta := func(rec map[string]any, className string) map[string]any {
		rec["sys_class_name"] = className
		rec["sys_created_on"] = now
		rec["sys_created_by"] = DefaultUsername
		rec["sys_updated_on"] = now
		rec["sys_updated_by"] = DefaultUsername
		rec["sys_mod_count"] = "0"
		return rec
	}

	// 2 baseline assignment groups (sys_user_group).
	groups := []map[string]any{
		baseMeta(map[string]any{
			"sys_id":      BaselineGroupNetOpsID,
			"name":        "Network Operations",
			"description": "Core routing, switching, firewall, and VPN operations",
			"email":       "netops@acme." + t.tld,
			"active":      "true",
		}, "sys_user_group"),
		baseMeta(map[string]any{
			"sys_id":      BaselineGroupSecOpsID,
			"name":        "Security Operations",
			"description": "Enterprise SOC, SIEM triage, and incident response",
			"email":       "secops@acme." + t.tld,
			"active":      "true",
		}, "sys_user_group"),
	}
	for _, g := range groups {
		if err := t.db.Put(ctx, storageKindForTable("sys_user_group"), g["sys_id"].(string), g); err != nil {
			return err
		}
	}

	// 3 baseline users (sys_user).
	users := []map[string]any{
		baseMeta(map[string]any{
			"sys_id":     BaselineUserAdminID,
			"user_name":  "admin",
			"first_name": "System",
			"last_name":  "Administrator",
			"name":       "System Administrator",
			"email":      "admin@acme." + t.tld,
			"title":      "ServiceNow Administrator",
			"active":     "true",
		}, "sys_user"),
		baseMeta(map[string]any{
			"sys_id":     BaselineUserAliceID,
			"user_name":  "alice.mercer",
			"first_name": "Alice",
			"last_name":  "Mercer",
			"name":       "Alice Mercer",
			"email":      "alice.mercer@acme." + t.tld,
			"title":      "Lead SOC Analyst",
			"department": "Security Operations",
			"active":     "true",
		}, "sys_user"),
		baseMeta(map[string]any{
			"sys_id":     BaselineUserBobID,
			"user_name":  "bob.chen",
			"first_name": "Bob",
			"last_name":  "Chen",
			"name":       "Bob Chen",
			"email":      "bob.chen@acme." + t.tld,
			"title":      "Senior Network Engineer",
			"department": "Network Operations",
			"active":     "true",
		}, "sys_user"),
	}
	for _, u := range users {
		if err := t.db.Put(ctx, storageKindForTable("sys_user"), u["sys_id"].(string), u); err != nil {
			return err
		}
	}

	// 4 baseline CMDB CIs (2 cmdb_ci_server + 2 cmdb_ci_netgear, all queryable via cmdb_ci).
	cis := []map[string]any{
		baseMeta(map[string]any{
			"sys_id":             BaselineCIServerDC01ID,
			"name":               "dc01.corp." + t.tld,
			"fqdn":               "dc01.corp." + t.tld,
			"ip_address":         "10.10.1.10",
			"os":                 "Windows Server 2022",
			"environment":        "production",
			"operational_status": "1",
			"install_status":     "1",
			"support_group":      BaselineGroupSecOpsID,
			"short_description":  "Primary Active Directory Domain Controller",
		}, "cmdb_ci_server"),
		baseMeta(map[string]any{
			"sys_id":             BaselineCIServerApp01ID,
			"name":               "app01.prod." + t.tld,
			"fqdn":               "app01.prod." + t.tld,
			"ip_address":         "10.10.2.20",
			"os":                 "Ubuntu 24.04 LTS",
			"environment":        "production",
			"operational_status": "1",
			"install_status":     "1",
			"support_group":      BaselineGroupNetOpsID,
			"short_description":  "Production ERP application server",
		}, "cmdb_ci_server"),
		baseMeta(map[string]any{
			"sys_id":             BaselineCINetFW01ID,
			"name":               "fw01.net." + t.tld,
			"fqdn":               "fw01.net." + t.tld,
			"ip_address":         "10.10.0.1",
			"manufacturer":       "Palo Alto Networks",
			"model_id":           "PA-3220",
			"environment":        "production",
			"operational_status": "1",
			"install_status":     "1",
			"support_group":      BaselineGroupNetOpsID,
			"short_description":  "Perimeter next-generation firewall",
		}, "cmdb_ci_netgear"),
		baseMeta(map[string]any{
			"sys_id":             BaselineCINetSW01ID,
			"name":               "sw01.net." + t.tld,
			"fqdn":               "sw01.net." + t.tld,
			"ip_address":         "10.10.0.2",
			"manufacturer":       "Cisco",
			"model_id":           "Catalyst 9300",
			"environment":        "production",
			"operational_status": "1",
			"install_status":     "1",
			"support_group":      BaselineGroupNetOpsID,
			"short_description":  "Core distribution switch",
		}, "cmdb_ci_netgear"),
	}
	for _, ci := range cis {
		if err := t.db.Put(ctx, storageKindForTable("cmdb_ci"), ci["sys_id"].(string), ci); err != nil {
			return err
		}
	}

	// 2 baseline incidents.
	incidents := []map[string]any{
		baseMeta(map[string]any{
			"sys_id":            BaselineIncident1ID,
			"number":            "INC0010001",
			"short_description": "Elevated BGP flap rate on perimeter firewall fw01",
			"description":       "SNMP traps indicate repeated BGP neighbor resets on outside interface ethernet1/1.",
			"state":             "2",
			"impact":            "1",
			"urgency":           "2",
			"priority":          "2",
			"category":          "network",
			"active":            "true",
			"caller_id":         BaselineUserBobID,
			"assigned_to":       BaselineUserBobID,
			"assignment_group":  BaselineGroupNetOpsID,
			"cmdb_ci":           BaselineCINetFW01ID,
		}, "incident"),
		baseMeta(map[string]any{
			"sys_id":            BaselineIncident2ID,
			"number":            "INC0010002",
			"short_description": "Suspicious Kerberos TGS requests targeting dc01",
			"description":       "SIEM correlation rule flagged anomalous RC4 service ticket volume against dc01.",
			"state":             "1",
			"impact":            "1",
			"urgency":           "1",
			"priority":          "1",
			"category":          "security",
			"active":            "true",
			"caller_id":         BaselineUserAliceID,
			"assigned_to":       BaselineUserAliceID,
			"assignment_group":  BaselineGroupSecOpsID,
			"cmdb_ci":           BaselineCIServerDC01ID,
		}, "incident"),
	}
	for _, inc := range incidents {
		advanceCounterFromNumber(meta, "incident", inc["number"].(string))
		if err := t.db.Put(ctx, storageKindForTable("incident"), inc["sys_id"].(string), inc); err != nil {
			return err
		}
	}

	// 1 baseline change_request.
	chg := baseMeta(map[string]any{
		"sys_id":            BaselineChange1ID,
		"number":            "CHG0030001",
		"short_description": "Upgrade PAN-OS firmware on fw01.net",
		"description":       "Scheduled maintenance window to apply security hotfix to perimeter firewall fw01.",
		"type":              "normal",
		"state":             "-4",
		"approval":          "requested",
		"risk":              "2",
		"impact":            "2",
		"priority":          "3",
		"active":            "true",
		"requested_by":      BaselineUserBobID,
		"assigned_to":       BaselineUserBobID,
		"assignment_group":  BaselineGroupNetOpsID,
		"cmdb_ci":           BaselineCINetFW01ID,
	}, "change_request")
	advanceCounterFromNumber(meta, "change_request", chg["number"].(string))
	if err := t.db.Put(ctx, storageKindForTable("change_request"), chg["sys_id"].(string), chg); err != nil {
		return err
	}

	return nil
}

var seedTableAliases = map[string]string{
	"incident":        "incident",
	"incidents":       "incident",
	"change_request":  "change_request",
	"change_requests": "change_request",
	"changes":         "change_request",
	"problem":         "problem",
	"problems":        "problem",
	"sc_request":      "sc_request",
	"sc_requests":     "sc_request",
	"requests":        "sc_request",
	"cmdb_ci":         "cmdb_ci",
	"cmdb_ci_server":  "cmdb_ci_server",
	"cmdb_ci_netgear": "cmdb_ci_netgear",
	"sys_user":        "sys_user",
	"users":           "sys_user",
	"sys_user_group":  "sys_user_group",
	"groups":          "sys_user_group",
}

// Seed populates custom credentials and ServiceNow table records deterministically.
// Passing an empty map seeds baseline defaults without error.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		_, err := t.ensureBootstrappedLocked(ctx)
		return err
	}

	// Optional replace: true wipes existing state before applying custom seed records.
	if replace, ok := data["replace"].(bool); ok && replace {
		if err := t.db.ClearTwin(ctx); err != nil {
			return fmt.Errorf("clear servicenow store for replace seed: %w", err)
		}
		meta := twinMeta{Bootstrapped: true, Counters: make(map[string]int)}
		if err := t.saveMetaLocked(ctx, meta); err != nil {
			return err
		}
	}

	if err := t.seedCredentialsLocked(ctx, data); err != nil {
		return fmt.Errorf("seed servicenow auth: %w", err)
	}

	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap servicenow defaults: %w", err)
	}

	now := snowNow()

	seedRecords := func(table string, raw any) error {
		b, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var rows []map[string]any
		if err := json.Unmarshal(b, &rows); err != nil {
			return fmt.Errorf("decode seed records for table %q: %w", table, err)
		}
		for _, row := range rows {
			if row == nil {
				continue
			}
			rec := prepareNewRecord(table, row, DefaultUsername, now, &meta)
			sysID := fieldStringValue(rec, "sys_id")
			if err := t.db.Put(ctx, storageKindForTable(table), sysID, rec); err != nil {
				return err
			}
		}
		return nil
	}

	// Direct table keys or friendly aliases (e.g., incidents, change_requests, cmdb_ci_server, sys_user).
	for key, val := range data {
		if val == nil {
			continue
		}
		if table, ok := seedTableAliases[strings.ToLower(strings.TrimSpace(key))]; ok {
			if err := seedRecords(table, val); err != nil {
				return err
			}
		}
	}

	// Generic "tables" map for arbitrary custom ServiceNow tables.
	if rawTables, ok := data["tables"]; ok && rawTables != nil {
		b, err := json.Marshal(rawTables)
		if err != nil {
			return err
		}
		var tablesMap map[string][]map[string]any
		if err := json.Unmarshal(b, &tablesMap); err != nil {
			return fmt.Errorf("decode servicenow seed tables: %w", err)
		}
		for tblName, rows := range tablesMap {
			norm := normalizeTableName(tblName)
			if norm == "" {
				continue
			}
			for _, row := range rows {
				if row == nil {
					continue
				}
				rec := prepareNewRecord(norm, row, DefaultUsername, now, &meta)
				sysID := fieldStringValue(rec, "sys_id")
				if err := t.db.Put(ctx, storageKindForTable(norm), sysID, rec); err != nil {
					return err
				}
			}
		}
	}

	return t.saveMetaLocked(ctx, meta)
}
