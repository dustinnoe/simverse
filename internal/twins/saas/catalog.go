package saas

import (
	"fmt"
	"strings"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/airtable"
	"github.com/dustinnoe/simverse/internal/twins/saas/asana"
	"github.com/dustinnoe/simverse/internal/twins/saas/aws"
	"github.com/dustinnoe/simverse/internal/twins/saas/bamboohr"
	"github.com/dustinnoe/simverse/internal/twins/saas/box"
	"github.com/dustinnoe/simverse/internal/twins/saas/calendly"
	"github.com/dustinnoe/simverse/internal/twins/saas/clickup"
	"github.com/dustinnoe/simverse/internal/twins/saas/cloudflare"
	"github.com/dustinnoe/simverse/internal/twins/saas/coda"
	"github.com/dustinnoe/simverse/internal/twins/saas/confluence"
	"github.com/dustinnoe/simverse/internal/twins/saas/contentful"
	"github.com/dustinnoe/simverse/internal/twins/saas/discord"
	"github.com/dustinnoe/simverse/internal/twins/saas/docusign"
	"github.com/dustinnoe/simverse/internal/twins/saas/dropbox"
	"github.com/dustinnoe/simverse/internal/twins/saas/edr"
	"github.com/dustinnoe/simverse/internal/twins/saas/github"
	"github.com/dustinnoe/simverse/internal/twins/saas/gitlab"
	"github.com/dustinnoe/simverse/internal/twins/saas/google_workspace"
	"github.com/dustinnoe/simverse/internal/twins/saas/greenhouse"
	"github.com/dustinnoe/simverse/internal/twins/saas/hubspot"
	"github.com/dustinnoe/simverse/internal/twins/saas/intercom"
	"github.com/dustinnoe/simverse/internal/twins/saas/jira"
	"github.com/dustinnoe/simverse/internal/twins/saas/linear"
	"github.com/dustinnoe/simverse/internal/twins/saas/mailchimp"
	"github.com/dustinnoe/simverse/internal/twins/saas/microsoft365"
	"github.com/dustinnoe/simverse/internal/twins/saas/miro"
	"github.com/dustinnoe/simverse/internal/twins/saas/monday"
	"github.com/dustinnoe/simverse/internal/twins/saas/notion"
	"github.com/dustinnoe/simverse/internal/twins/saas/okta"
	"github.com/dustinnoe/simverse/internal/twins/saas/openai"
	"github.com/dustinnoe/simverse/internal/twins/saas/pagerduty"
	"github.com/dustinnoe/simverse/internal/twins/saas/salesforce"
	"github.com/dustinnoe/simverse/internal/twins/saas/sendgrid"
	"github.com/dustinnoe/simverse/internal/twins/saas/servicenow"
	"github.com/dustinnoe/simverse/internal/twins/saas/shippo"
	"github.com/dustinnoe/simverse/internal/twins/saas/shopify"
	"github.com/dustinnoe/simverse/internal/twins/saas/siem"
	"github.com/dustinnoe/simverse/internal/twins/saas/slack"
	"github.com/dustinnoe/simverse/internal/twins/saas/smartsheet"
	"github.com/dustinnoe/simverse/internal/twins/saas/stripe"
	"github.com/dustinnoe/simverse/internal/twins/saas/threatintel"
	"github.com/dustinnoe/simverse/internal/twins/saas/todoist"
	"github.com/dustinnoe/simverse/internal/twins/saas/trello"
	"github.com/dustinnoe/simverse/internal/twins/saas/twilio"
	"github.com/dustinnoe/simverse/internal/twins/saas/typeform"
	"github.com/dustinnoe/simverse/internal/twins/saas/vault"
	"github.com/dustinnoe/simverse/internal/twins/saas/vercel"
	"github.com/dustinnoe/simverse/internal/twins/saas/xero"
	"github.com/dustinnoe/simverse/internal/twins/saas/zendesk"
	"github.com/dustinnoe/simverse/internal/twins/saas/zoom"
)

// DefaultTwins returns all built-in Simverse SaaS twins registered at startup.
func DefaultTwins(tld string, st *store.Store) []core.SaaSTwin {
	return []core.SaaSTwin{
		// Core Collaboration & Productivity Suites
		github.New(tld, st),
		jira.New(tld, st),
		slack.New(tld, st),
		google_workspace.New(tld, st),
		microsoft365.New(tld, st),
		notion.New(tld, st),
		airtable.New(tld, st),
		confluence.New(tld, st),

		// Task & Project Management
		asana.New(tld, st),
		trello.New(tld, st),
		linear.New(tld, st),
		monday.New(tld, st),
		clickup.New(tld, st),
		todoist.New(tld, st),

		// Knowledge, Whiteboards, Scheduling & Storage
		coda.New(tld, st),
		smartsheet.New(tld, st),
		miro.New(tld, st),
		calendly.New(tld, st),
		zoom.New(tld, st),
		dropbox.New(tld, st),
		box.New(tld, st),

		// Forms, Signing, Commerce, Billing & Shipping
		typeform.New(tld, st),
		docusign.New(tld, st),
		stripe.New(tld, st),
		shopify.New(tld, st),
		xero.New(tld, st),
		shippo.New(tld, st),

		// CRM, Marketing, CMS & Support
		hubspot.New(tld, st),
		salesforce.New(tld, st),
		mailchimp.New(tld, st),
		contentful.New(tld, st),
		zendesk.New(tld, st),
		intercom.New(tld, st),

		// Messaging, Email & People Ops
		twilio.New(tld, st),
		sendgrid.New(tld, st),
		discord.New(tld, st),
		bamboohr.New(tld, st),
		greenhouse.New(tld, st),

		// AI, DevOps, Edge, Alerting & Identity
		openai.New(tld, st),
		gitlab.New(tld, st),
		vercel.New(tld, st),
		cloudflare.New(tld, st),
		pagerduty.New(tld, st),
		okta.New(tld, st),

		// Cloud IaaS, Security & IT Operations Control Planes
		aws.New(tld, st),
		siem.New(tld, st),
		edr.New(tld, st),
		servicenow.New(tld, st),
		vault.New(tld, st),
		threatintel.New(tld, st),
	}
}

// CanonicalName maps a SaaS twin name or common alias to its canonical twin identifier.
func CanonicalName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "github":
		return "github"
	case "jira":
		return "jira"
	case "slack":
		return "slack"
	case "google_workspace", "google-workspace", "google", "gworkspace", "gmail", "gdrive", "gsheets", "gcalendar", "gdocs":
		return "google_workspace"
	case "microsoft365", "microsoft_365", "microsoft-365", "m365", "msgraph", "ms365", "graph", "outlook", "teams", "entra":
		return "microsoft365"
	case "notion":
		return "notion"
	case "airtable":
		return "airtable"
	case "confluence":
		return "confluence"
	case "asana":
		return "asana"
	case "trello":
		return "trello"
	case "linear":
		return "linear"
	case "monday", "monday.com", "mondaycom":
		return "monday"
	case "clickup":
		return "clickup"
	case "todoist":
		return "todoist"
	case "coda":
		return "coda"
	case "smartsheet":
		return "smartsheet"
	case "miro":
		return "miro"
	case "calendly":
		return "calendly"
	case "zoom":
		return "zoom"
	case "dropbox":
		return "dropbox"
	case "box":
		return "box"
	case "typeform":
		return "typeform"
	case "docusign":
		return "docusign"
	case "stripe":
		return "stripe"
	case "shopify":
		return "shopify"
	case "xero":
		return "xero"
	case "shippo", "goshippo":
		return "shippo"
	case "hubspot":
		return "hubspot"
	case "salesforce", "sfdc":
		return "salesforce"
	case "mailchimp":
		return "mailchimp"
	case "contentful":
		return "contentful"
	case "zendesk":
		return "zendesk"
	case "intercom":
		return "intercom"
	case "twilio":
		return "twilio"
	case "sendgrid":
		return "sendgrid"
	case "discord":
		return "discord"
	case "bamboohr", "bamboo":
		return "bamboohr"
	case "greenhouse":
		return "greenhouse"
	case "openai":
		return "openai"
	case "gitlab":
		return "gitlab"
	case "vercel":
		return "vercel"
	case "cloudflare", "cf":
		return "cloudflare"
	case "pagerduty", "pd":
		return "pagerduty"
	case "okta":
		return "okta"
	case "aws", "amazon_web_services", "iam", "ec2", "imds":
		return "aws"
	case "siem", "splunk", "hec":
		return "siem"
	case "edr", "xdr", "falcon", "crowdstrike":
		return "edr"
	case "servicenow", "snow", "itsm", "cmdb":
		return "servicenow"
	case "vault", "hashicorp_vault", "secrets":
		return "vault"
	case "threatintel", "threat_intel", "virustotal", "vt", "abuseipdb", "ti":
		return "threatintel"
	default:
		return ""
	}
}

// NewByName instantiates a built-in SaaS twin by canonical name or alias.
func NewByName(name, tld string, st *store.Store) (core.SaaSTwin, error) {
	switch CanonicalName(name) {
	case "github":
		return github.New(tld, st), nil
	case "jira":
		return jira.New(tld, st), nil
	case "slack":
		return slack.New(tld, st), nil
	case "google_workspace":
		return google_workspace.New(tld, st), nil
	case "microsoft365":
		return microsoft365.New(tld, st), nil
	case "notion":
		return notion.New(tld, st), nil
	case "airtable":
		return airtable.New(tld, st), nil
	case "confluence":
		return confluence.New(tld, st), nil
	case "asana":
		return asana.New(tld, st), nil
	case "trello":
		return trello.New(tld, st), nil
	case "linear":
		return linear.New(tld, st), nil
	case "monday":
		return monday.New(tld, st), nil
	case "clickup":
		return clickup.New(tld, st), nil
	case "todoist":
		return todoist.New(tld, st), nil
	case "coda":
		return coda.New(tld, st), nil
	case "smartsheet":
		return smartsheet.New(tld, st), nil
	case "miro":
		return miro.New(tld, st), nil
	case "calendly":
		return calendly.New(tld, st), nil
	case "zoom":
		return zoom.New(tld, st), nil
	case "dropbox":
		return dropbox.New(tld, st), nil
	case "box":
		return box.New(tld, st), nil
	case "typeform":
		return typeform.New(tld, st), nil
	case "docusign":
		return docusign.New(tld, st), nil
	case "stripe":
		return stripe.New(tld, st), nil
	case "shopify":
		return shopify.New(tld, st), nil
	case "xero":
		return xero.New(tld, st), nil
	case "shippo":
		return shippo.New(tld, st), nil
	case "hubspot":
		return hubspot.New(tld, st), nil
	case "salesforce":
		return salesforce.New(tld, st), nil
	case "mailchimp":
		return mailchimp.New(tld, st), nil
	case "contentful":
		return contentful.New(tld, st), nil
	case "zendesk":
		return zendesk.New(tld, st), nil
	case "intercom":
		return intercom.New(tld, st), nil
	case "twilio":
		return twilio.New(tld, st), nil
	case "sendgrid":
		return sendgrid.New(tld, st), nil
	case "discord":
		return discord.New(tld, st), nil
	case "bamboohr":
		return bamboohr.New(tld, st), nil
	case "greenhouse":
		return greenhouse.New(tld, st), nil
	case "openai":
		return openai.New(tld, st), nil
	case "gitlab":
		return gitlab.New(tld, st), nil
	case "vercel":
		return vercel.New(tld, st), nil
	case "cloudflare":
		return cloudflare.New(tld, st), nil
	case "pagerduty":
		return pagerduty.New(tld, st), nil
	case "okta":
		return okta.New(tld, st), nil
	case "aws":
		return aws.New(tld, st), nil
	case "siem":
		return siem.New(tld, st), nil
	case "edr":
		return edr.New(tld, st), nil
	case "servicenow":
		return servicenow.New(tld, st), nil
	case "vault":
		return vault.New(tld, st), nil
	case "threatintel":
		return threatintel.New(tld, st), nil
	default:
		return nil, fmt.Errorf("unsupported saas twin %q", name)
	}
}
