package linear

import (
	"fmt"
	"strings"
)

func matchStringComparator(val string, cond any) bool {
	if cond == nil {
		return true
	}
	if s, ok := cond.(string); ok {
		return val == s
	}
	m, ok := cond.(map[string]any)
	if !ok {
		return true
	}
	for op, raw := range m {
		switch op {
		case "eq":
			if val != fmt.Sprint(raw) {
				return false
			}
		case "neq":
			if val == fmt.Sprint(raw) {
				return false
			}
		case "eqIgnoreCase":
			if !strings.EqualFold(val, fmt.Sprint(raw)) {
				return false
			}
		case "neqIgnoreCase":
			if strings.EqualFold(val, fmt.Sprint(raw)) {
				return false
			}
		case "contains":
			if !strings.Contains(val, fmt.Sprint(raw)) {
				return false
			}
		case "notContains":
			if strings.Contains(val, fmt.Sprint(raw)) {
				return false
			}
		case "containsIgnoreCase":
			if !strings.Contains(strings.ToLower(val), strings.ToLower(fmt.Sprint(raw))) {
				return false
			}
		case "notContainsIgnoreCase":
			if strings.Contains(strings.ToLower(val), strings.ToLower(fmt.Sprint(raw))) {
				return false
			}
		case "startsWith":
			if !strings.HasPrefix(val, fmt.Sprint(raw)) {
				return false
			}
		case "endsWith":
			if !strings.HasSuffix(val, fmt.Sprint(raw)) {
				return false
			}
		case "in":
			items, _ := toStringList(raw)
			found := false
			for _, it := range items {
				if val == it {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		case "nin":
			items, _ := toStringList(raw)
			for _, it := range items {
				if val == it {
					return false
				}
			}
		case "null":
			if wantNull, ok := raw.(bool); ok {
				isNull := val == ""
				if wantNull != isNull {
					return false
				}
			}
		}
	}
	return true
}

func matchNumberComparator(val float64, cond any) bool {
	if cond == nil {
		return true
	}
	if f, ok := toFloat(cond); ok {
		return val == f
	}
	m, ok := cond.(map[string]any)
	if !ok {
		return true
	}
	for op, raw := range m {
		switch op {
		case "eq":
			if f, ok := toFloat(raw); !ok || val != f {
				return false
			}
		case "neq":
			if f, ok := toFloat(raw); ok && val == f {
				return false
			}
		case "gt":
			if f, ok := toFloat(raw); !ok || !(val > f) {
				return false
			}
		case "gte":
			if f, ok := toFloat(raw); !ok || !(val >= f) {
				return false
			}
		case "lt":
			if f, ok := toFloat(raw); !ok || !(val < f) {
				return false
			}
		case "lte":
			if f, ok := toFloat(raw); !ok || !(val <= f) {
				return false
			}
		case "in":
			list, ok := raw.([]any)
			if !ok {
				return false
			}
			found := false
			for _, item := range list {
				if f, ok := toFloat(item); ok && val == f {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		case "nin":
			if list, ok := raw.([]any); ok {
				for _, item := range list {
					if f, ok := toFloat(item); ok && val == f {
						return false
					}
				}
			}
		}
	}
	return true
}

func matchBoolComparator(val bool, cond any) bool {
	if cond == nil {
		return true
	}
	if b, ok := cond.(bool); ok {
		return val == b
	}
	m, ok := cond.(map[string]any)
	if !ok {
		return true
	}
	for op, raw := range m {
		b, ok := raw.(bool)
		if !ok {
			continue
		}
		switch op {
		case "eq":
			if val != b {
				return false
			}
		case "neq":
			if val == b {
				return false
			}
		}
	}
	return true
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	default:
		return 0, false
	}
}

func toStringList(v any) ([]string, bool) {
	switch x := v.(type) {
	case []string:
		return x, true
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if item == nil {
				continue
			}
			out = append(out, fmt.Sprint(item))
		}
		return out, true
	default:
		return nil, false
	}
}

func matchesTeamFilter(team Team, filter map[string]any) bool {
	if len(filter) == 0 {
		return true
	}
	for k, v := range filter {
		switch k {
		case "and":
			if list, ok := v.([]any); ok {
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && !matchesTeamFilter(team, sm) {
						return false
					}
				}
			}
		case "or":
			if list, ok := v.([]any); ok && len(list) > 0 {
				anyMatch := false
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && matchesTeamFilter(team, sm) {
						anyMatch = true
						break
					}
				}
				if !anyMatch {
					return false
				}
			}
		case "id":
			if !matchStringComparator(team.ID, v) {
				return false
			}
		case "key":
			if !matchStringComparator(team.Key, v) {
				return false
			}
		case "name":
			if !matchStringComparator(team.Name, v) {
				return false
			}
		}
	}
	return true
}

func matchesUserFilter(u *User, filter map[string]any, viewerID string) bool {
	if len(filter) == 0 {
		return true
	}
	if nullCond, hasNull := filter["null"]; hasNull {
		if wantNull, ok := nullCond.(bool); ok {
			isNull := u == nil
			if wantNull != isNull {
				return false
			}
		}
	}
	if u == nil {
		// If any non-"null" condition exists on a nil user, it does not match.
		for k := range filter {
			if k != "null" {
				return false
			}
		}
		return true
	}
	for k, v := range filter {
		switch k {
		case "null":
			// already handled
		case "and":
			if list, ok := v.([]any); ok {
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && !matchesUserFilter(u, sm, viewerID) {
						return false
					}
				}
			}
		case "or":
			if list, ok := v.([]any); ok && len(list) > 0 {
				anyMatch := false
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && matchesUserFilter(u, sm, viewerID) {
						anyMatch = true
						break
					}
				}
				if !anyMatch {
					return false
				}
			}
		case "id":
			if !matchStringComparator(u.ID, v) {
				return false
			}
		case "name":
			if !matchStringComparator(u.Name, v) {
				return false
			}
		case "displayName":
			if !matchStringComparator(u.DisplayName, v) {
				return false
			}
		case "email":
			if !matchStringComparator(u.Email, v) {
				return false
			}
		case "active":
			if !matchBoolComparator(u.Active, v) {
				return false
			}
		case "admin":
			if !matchBoolComparator(u.Admin, v) {
				return false
			}
		case "isMe":
			if !matchBoolComparator(u.ID == viewerID, v) {
				return false
			}
		}
	}
	return true
}

func matchesWorkflowStateFilter(st WorkflowState, filter map[string]any, snap *workspaceSnapshot) bool {
	if len(filter) == 0 {
		return true
	}
	for k, v := range filter {
		switch k {
		case "and":
			if list, ok := v.([]any); ok {
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && !matchesWorkflowStateFilter(st, sm, snap) {
						return false
					}
				}
			}
		case "or":
			if list, ok := v.([]any); ok && len(list) > 0 {
				anyMatch := false
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && matchesWorkflowStateFilter(st, sm, snap) {
						anyMatch = true
						break
					}
				}
				if !anyMatch {
					return false
				}
			}
		case "id":
			if !matchStringComparator(st.ID, v) {
				return false
			}
		case "name":
			if !matchStringComparator(st.Name, v) {
				return false
			}
		case "type":
			if !matchStringComparator(st.Type, v) {
				return false
			}
		case "team":
			if tm, ok := v.(map[string]any); ok {
				team, exists := snap.teamsByID[st.TeamID]
				if !exists || !matchesTeamFilter(team, tm) {
					return false
				}
			}
		}
	}
	return true
}

func matchesLabelFilter(lbl IssueLabel, filter map[string]any) bool {
	if len(filter) == 0 {
		return true
	}
	for k, v := range filter {
		switch k {
		case "id":
			if !matchStringComparator(lbl.ID, v) {
				return false
			}
		case "name":
			if !matchStringComparator(lbl.Name, v) {
				return false
			}
		case "color":
			if !matchStringComparator(lbl.Color, v) {
				return false
			}
		}
	}
	return true
}

func matchesProjectFilter(p *Project, filter map[string]any, snap *workspaceSnapshot, viewerID string) bool {
	if len(filter) == 0 {
		return true
	}
	if nullCond, hasNull := filter["null"]; hasNull {
		if wantNull, ok := nullCond.(bool); ok {
			if wantNull != (p == nil) {
				return false
			}
		}
	}
	if p == nil {
		for k := range filter {
			if k != "null" {
				return false
			}
		}
		return true
	}
	for k, v := range filter {
		switch k {
		case "null":
		case "and":
			if list, ok := v.([]any); ok {
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && !matchesProjectFilter(p, sm, snap, viewerID) {
						return false
					}
				}
			}
		case "or":
			if list, ok := v.([]any); ok && len(list) > 0 {
				anyMatch := false
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && matchesProjectFilter(p, sm, snap, viewerID) {
						anyMatch = true
						break
					}
				}
				if !anyMatch {
					return false
				}
			}
		case "id":
			if !matchStringComparator(p.ID, v) {
				return false
			}
		case "name":
			if !matchStringComparator(p.Name, v) {
				return false
			}
		case "state":
			if !matchStringComparator(p.State, v) {
				return false
			}
		case "slugId":
			if !matchStringComparator(p.SlugID, v) {
				return false
			}
		case "lead":
			if lm, ok := v.(map[string]any); ok {
				var lead *User
				if u, exists := snap.usersByID[p.LeadID]; exists {
					lead = &u
				}
				if !matchesUserFilter(lead, lm, viewerID) {
					return false
				}
			}
		case "accessibleTeams", "teams":
			if tm, ok := v.(map[string]any); ok {
				sub := tm
				if some, ok := tm["some"].(map[string]any); ok {
					sub = some
				}
				matched := false
				for _, tid := range p.TeamIDs {
					if team, exists := snap.teamsByID[tid]; exists && matchesTeamFilter(team, sub) {
						matched = true
						break
					}
				}
				if !matched {
					return false
				}
			}
		}
	}
	return true
}

func matchesCycleFilter(c *Cycle, filter map[string]any, snap *workspaceSnapshot) bool {
	if len(filter) == 0 {
		return true
	}
	if nullCond, hasNull := filter["null"]; hasNull {
		if wantNull, ok := nullCond.(bool); ok {
			if wantNull != (c == nil) {
				return false
			}
		}
	}
	if c == nil {
		for k := range filter {
			if k != "null" {
				return false
			}
		}
		return true
	}
	for k, v := range filter {
		switch k {
		case "null":
		case "id":
			if !matchStringComparator(c.ID, v) {
				return false
			}
		case "name":
			if !matchStringComparator(c.Name, v) {
				return false
			}
		case "number":
			if !matchNumberComparator(float64(c.Number), v) {
				return false
			}
		case "team":
			if tm, ok := v.(map[string]any); ok {
				team, exists := snap.teamsByID[c.TeamID]
				if !exists || !matchesTeamFilter(team, tm) {
					return false
				}
			}
		}
	}
	return true
}

func matchesIssueFilter(iss Issue, filter map[string]any, snap *workspaceSnapshot, viewerID string) bool {
	if len(filter) == 0 {
		return true
	}
	for k, v := range filter {
		switch k {
		case "and":
			if list, ok := v.([]any); ok {
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && !matchesIssueFilter(iss, sm, snap, viewerID) {
						return false
					}
				}
			}
		case "or":
			if list, ok := v.([]any); ok && len(list) > 0 {
				anyMatch := false
				for _, sub := range list {
					if sm, ok := sub.(map[string]any); ok && matchesIssueFilter(iss, sm, snap, viewerID) {
						anyMatch = true
						break
					}
				}
				if !anyMatch {
					return false
				}
			}
		case "id":
			if !matchStringComparator(iss.ID, v) {
				return false
			}
		case "identifier":
			if !matchStringComparator(iss.Identifier, v) {
				return false
			}
		case "number":
			if !matchNumberComparator(float64(iss.Number), v) {
				return false
			}
		case "title":
			if !matchStringComparator(iss.Title, v) {
				return false
			}
		case "description":
			if !matchStringComparator(iss.Description, v) {
				return false
			}
		case "searchableContent":
			combined := iss.Identifier + " " + iss.Title + " " + iss.Description
			if !matchStringComparator(combined, v) {
				return false
			}
		case "priority":
			if !matchNumberComparator(float64(iss.Priority), v) {
				return false
			}
		case "team":
			if tm, ok := v.(map[string]any); ok {
				team, exists := snap.teamsByID[iss.TeamID]
				if !exists || !matchesTeamFilter(team, tm) {
					return false
				}
			}
		case "state":
			if sm, ok := v.(map[string]any); ok {
				st, exists := snap.statesByID[iss.StateID]
				if !exists || !matchesWorkflowStateFilter(st, sm, snap) {
					return false
				}
			}
		case "assignee":
			if am, ok := v.(map[string]any); ok {
				var u *User
				if usr, exists := snap.usersByID[iss.AssigneeID]; exists {
					u = &usr
				}
				if !matchesUserFilter(u, am, viewerID) {
					return false
				}
			}
		case "creator":
			if cm, ok := v.(map[string]any); ok {
				var u *User
				if usr, exists := snap.usersByID[iss.CreatorID]; exists {
					u = &usr
				}
				if !matchesUserFilter(u, cm, viewerID) {
					return false
				}
			}
		case "project":
			if pm, ok := v.(map[string]any); ok {
				var p *Project
				if proj, exists := snap.projectsByID[iss.ProjectID]; exists {
					p = &proj
				}
				if !matchesProjectFilter(p, pm, snap, viewerID) {
					return false
				}
			}
		case "cycle":
			if cm, ok := v.(map[string]any); ok {
				var c *Cycle
				if cyc, exists := snap.cyclesByID[iss.CycleID]; exists {
					c = &cyc
				}
				if !matchesCycleFilter(c, cm, snap) {
					return false
				}
			}
		case "labels":
			if lm, ok := v.(map[string]any); ok {
				issueLabels := make([]IssueLabel, 0, len(iss.LabelIDs))
				for _, lid := range iss.LabelIDs {
					if lbl, exists := snap.labelsByID[lid]; exists {
						issueLabels = append(issueLabels, lbl)
					}
				}
				if some, hasSome := lm["some"].(map[string]any); hasSome {
					matched := false
					for _, lbl := range issueLabels {
						if matchesLabelFilter(lbl, some) {
							matched = true
							break
						}
					}
					if !matched {
						return false
					}
				} else if every, hasEvery := lm["every"].(map[string]any); hasEvery {
					if len(issueLabels) == 0 {
						return false
					}
					for _, lbl := range issueLabels {
						if !matchesLabelFilter(lbl, every) {
							return false
						}
					}
				} else {
					// Direct label filter (e.g. labels: { name: { eq: "Bug" } }) matches if any label satisfies it.
					matched := false
					for _, lbl := range issueLabels {
						if matchesLabelFilter(lbl, lm) {
							matched = true
							break
						}
					}
					if !matched {
						return false
					}
				}
			}
		case "archivedAt":
			if !matchStringComparator(iss.ArchivedAt, v) {
				return false
			}
		}
	}
	return true
}
