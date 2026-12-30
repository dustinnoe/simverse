package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func isEC2Action(action string) bool {
	switch action {
	case "DescribeInstances", "RunInstances", "StopInstances", "StartInstances", "TerminateInstances",
		"DescribeSecurityGroups", "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress":
		return true
	default:
		return false
	}
}

// ---------- EC2 XML Response Types ----------

type xmlEC2InstanceState struct {
	Code int    `xml:"code"`
	Name string `xml:"name"`
}

type xmlEC2GroupIdentifier struct {
	GroupID   string `xml:"groupId"`
	GroupName string `xml:"groupName"`
}

type xmlEC2Tag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

type xmlEC2Placement struct {
	AvailabilityZone string `xml:"availabilityZone"`
}

type xmlEC2IAMProfile struct {
	Arn string `xml:"arn"`
}

type xmlEC2Instance struct {
	InstanceID         string                  `xml:"instanceId"`
	ImageID            string                  `xml:"imageId"`
	InstanceState      xmlEC2InstanceState     `xml:"instanceState"`
	InstanceType       string                  `xml:"instanceType"`
	LaunchTime         string                  `xml:"launchTime"`
	Placement          xmlEC2Placement         `xml:"placement"`
	VpcID              string                  `xml:"vpcId"`
	SubnetID           string                  `xml:"subnetId"`
	PrivateIPAddress   string                  `xml:"privateIpAddress"`
	PublicIPAddress    string                  `xml:"ipAddress,omitempty"`
	KeyName            string                  `xml:"keyName,omitempty"`
	IamInstanceProfile *xmlEC2IAMProfile       `xml:"iamInstanceProfile,omitempty"`
	GroupSet           []xmlEC2GroupIdentifier `xml:"groupSet>item"`
	TagSet             []xmlEC2Tag             `xml:"tagSet>item"`
}

type xmlEC2Reservation struct {
	ReservationID string           `xml:"reservationId"`
	OwnerID       string           `xml:"ownerId"`
	InstancesSet  []xmlEC2Instance `xml:"instancesSet>item"`
}

type xmlDescribeInstancesResponse struct {
	XMLName        xml.Name            `xml:"DescribeInstancesResponse"`
	XMLNS          string              `xml:"xmlns,attr"`
	RequestID      string              `xml:"requestId"`
	ReservationSet []xmlEC2Reservation `xml:"reservationSet>item"`
}

type xmlRunInstancesResponse struct {
	XMLName       xml.Name         `xml:"RunInstancesResponse"`
	XMLNS         string           `xml:"xmlns,attr"`
	RequestID     string           `xml:"requestId"`
	ReservationID string           `xml:"reservationId"`
	OwnerID       string           `xml:"ownerId"`
	InstancesSet  []xmlEC2Instance `xml:"instancesSet>item"`
}

type xmlInstanceStateChange struct {
	InstanceID    string              `xml:"instanceId"`
	CurrentState  xmlEC2InstanceState `xml:"currentState"`
	PreviousState xmlEC2InstanceState `xml:"previousState"`
}

type xmlStopInstancesResponse struct {
	XMLName      xml.Name                 `xml:"StopInstancesResponse"`
	XMLNS        string                   `xml:"xmlns,attr"`
	RequestID    string                   `xml:"requestId"`
	InstancesSet []xmlInstanceStateChange `xml:"instancesSet>item"`
}

type xmlStartInstancesResponse struct {
	XMLName      xml.Name                 `xml:"StartInstancesResponse"`
	XMLNS        string                   `xml:"xmlns,attr"`
	RequestID    string                   `xml:"requestId"`
	InstancesSet []xmlInstanceStateChange `xml:"instancesSet>item"`
}

type xmlTerminateInstancesResponse struct {
	XMLName      xml.Name                 `xml:"TerminateInstancesResponse"`
	XMLNS        string                   `xml:"xmlns,attr"`
	RequestID    string                   `xml:"requestId"`
	InstancesSet []xmlInstanceStateChange `xml:"instancesSet>item"`
}

type xmlEC2IPRange struct {
	CidrIP      string `xml:"cidrIp"`
	Description string `xml:"description,omitempty"`
}

type xmlEC2IPPermission struct {
	IpProtocol string          `xml:"ipProtocol"`
	FromPort   int             `xml:"fromPort"`
	ToPort     int             `xml:"toPort"`
	IpRanges   []xmlEC2IPRange `xml:"ipRanges>item"`
}

type xmlEC2SecurityGroup struct {
	OwnerID             string               `xml:"ownerId"`
	GroupID             string               `xml:"groupId"`
	GroupName           string               `xml:"groupName"`
	GroupDescription    string               `xml:"groupDescription"`
	VpcID               string               `xml:"vpcId"`
	IpPermissions       []xmlEC2IPPermission `xml:"ipPermissions>item"`
	IpPermissionsEgress []xmlEC2IPPermission `xml:"ipPermissionsEgress>item"`
}

type xmlDescribeSecurityGroupsResponse struct {
	XMLName           xml.Name              `xml:"DescribeSecurityGroupsResponse"`
	XMLNS             string                `xml:"xmlns,attr"`
	RequestID         string                `xml:"requestId"`
	SecurityGroupInfo []xmlEC2SecurityGroup `xml:"securityGroupInfo>item"`
}

type xmlSGRuleReturn struct {
	SecurityGroupRuleID string `xml:"securityGroupRuleId"`
	GroupID             string `xml:"groupId"`
	IsEgress            bool   `xml:"isEgress"`
	IpProtocol          string `xml:"ipProtocol"`
	FromPort            int    `xml:"fromPort"`
	ToPort              int    `xml:"toPort"`
	CidrIPv4            string `xml:"cidrIpv4"`
	Description         string `xml:"description,omitempty"`
}

type xmlAuthorizeSGIngressResponse struct {
	XMLName              xml.Name          `xml:"AuthorizeSecurityGroupIngressResponse"`
	XMLNS                string            `xml:"xmlns,attr"`
	RequestID            string            `xml:"requestId"`
	Return               bool              `xml:"return"`
	SecurityGroupRuleSet []xmlSGRuleReturn `xml:"securityGroupRuleSet>item"`
}

type xmlRevokeSGIngressResponse struct {
	XMLName   xml.Name `xml:"RevokeSecurityGroupIngressResponse"`
	XMLNS     string   `xml:"xmlns,attr"`
	RequestID string   `xml:"requestId"`
	Return    bool     `xml:"return"`
}

// ---------- EC2 Dispatcher ----------

func (t *Twin) handleEC2Query(w http.ResponseWriter, r *http.Request, ident authIdentity, action string, params url.Values) {
	ctx := r.Context()
	switch action {
	case "DescribeInstances":
		t.handleEC2DescribeInstances(w, ctx, params)
	case "RunInstances":
		t.handleEC2RunInstances(w, ctx, ident, params)
	case "StopInstances":
		t.handleEC2TransitionInstances(w, ctx, ident, params, "stopped", "ec2:StopInstances")
	case "StartInstances":
		t.handleEC2TransitionInstances(w, ctx, ident, params, "running", "ec2:StartInstances")
	case "TerminateInstances":
		t.handleEC2TransitionInstances(w, ctx, ident, params, "terminated", "ec2:TerminateInstances")
	case "DescribeSecurityGroups":
		t.handleEC2DescribeSecurityGroups(w, ctx, params)
	case "AuthorizeSecurityGroupIngress":
		t.handleEC2AuthorizeSGIngress(w, ctx, ident, params)
	case "RevokeSecurityGroupIngress":
		t.handleEC2RevokeSGIngress(w, ctx, ident, params)
	}
}

func indexedParams(params url.Values, prefix string) []string {
	type indexed struct {
		idx int
		val string
	}
	var items []indexed
	for k, vals := range params {
		if !strings.HasPrefix(k, prefix) || len(vals) == 0 {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		n, err := strconv.Atoi(rest)
		if err != nil {
			continue
		}
		if v := strings.TrimSpace(vals[0]); v != "" {
			items = append(items, indexed{idx: n, val: v})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].idx < items[j].idx })
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.val)
	}
	return out
}

func parseEC2Filters(params url.Values) map[string][]string {
	filters := make(map[string][]string)
	for i := 1; i <= 50; i++ {
		name := strings.TrimSpace(params.Get(fmt.Sprintf("Filter.%d.Name", i)))
		if name == "" {
			continue
		}
		vals := indexedParams(params, fmt.Sprintf("Filter.%d.Value.", i))
		if len(vals) > 0 {
			filters[name] = append(filters[name], vals...)
		}
	}
	return filters
}

func (t *Twin) instanceToXML(inst EC2Instance, sgNames map[string]string, accountID string) xmlEC2Instance {
	groups := make([]xmlEC2GroupIdentifier, 0, len(inst.SecurityGroupIDs))
	for _, sgID := range inst.SecurityGroupIDs {
		name := sgNames[sgID]
		if name == "" {
			name = sgID
		}
		groups = append(groups, xmlEC2GroupIdentifier{GroupID: sgID, GroupName: name})
	}
	tags := make([]xmlEC2Tag, 0, len(inst.Tags))
	for k, v := range inst.Tags {
		tags = append(tags, xmlEC2Tag{Key: k, Value: v})
	}
	sort.Slice(tags, func(i, j int) bool { return tags[i].Key < tags[j].Key })

	var prof *xmlEC2IAMProfile
	if inst.IamInstanceProfile != "" {
		prof = &xmlEC2IAMProfile{
			Arn: fmt.Sprintf("arn:aws:iam::%s:instance-profile/%s", accountID, inst.IamInstanceProfile),
		}
	}
	return xmlEC2Instance{
		InstanceID:         inst.InstanceID,
		ImageID:            inst.ImageID,
		InstanceState:      xmlEC2InstanceState{Code: inst.StateCode, Name: inst.StateName},
		InstanceType:       inst.InstanceType,
		LaunchTime:         inst.LaunchTime,
		Placement:          xmlEC2Placement{AvailabilityZone: inst.AvailabilityZone},
		VpcID:              inst.VpcID,
		SubnetID:           inst.SubnetID,
		PrivateIPAddress:   inst.PrivateIP,
		PublicIPAddress:    inst.PublicIP,
		KeyName:            inst.KeyName,
		IamInstanceProfile: prof,
		GroupSet:           groups,
		TagSet:             tags,
	}
}

func (t *Twin) loadSGNameMapLocked(ctx context.Context) map[string]string {
	m := make(map[string]string)
	if recs, err := t.rs.List(ctx, kindSecGroup); err == nil {
		for _, rec := range recs {
			var sg SecurityGroup
			if json.Unmarshal(rec.Payload, &sg) == nil {
				m[sg.GroupID] = sg.GroupName
			}
		}
	}
	return m
}

func (t *Twin) handleEC2DescribeInstances(w http.ResponseWriter, ctx context.Context, params url.Values) {
	reqIDs := indexedParams(params, "InstanceId.")
	if single := strings.TrimSpace(params.Get("InstanceId")); single != "" {
		reqIDs = append(reqIDs, single)
	}
	filters := parseEC2Filters(params)

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	recs, err := t.rs.List(ctx, kindInstance)
	sgNames := t.loadSGNameMapLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	byID := make(map[string]EC2Instance, len(recs))
	all := make([]EC2Instance, 0, len(recs))
	for _, rec := range recs {
		var inst EC2Instance
		if json.Unmarshal(rec.Payload, &inst) == nil {
			byID[inst.InstanceID] = inst
			all = append(all, inst)
		}
	}

	var candidates []EC2Instance
	if len(reqIDs) > 0 {
		for _, id := range reqIDs {
			inst, ok := byID[id]
			if !ok {
				writeEC2Error(w, http.StatusBadRequest, "InvalidInstanceID.NotFound", fmt.Sprintf("The instance ID '%s' does not exist", id))
				return
			}
			candidates = append(candidates, inst)
		}
	} else {
		candidates = all
	}

	matched := make([]EC2Instance, 0, len(candidates))
	for _, inst := range candidates {
		if !matchesInstanceFilters(inst, filters) {
			continue
		}
		matched = append(matched, inst)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].InstanceID < matched[j].InstanceID })

	reservations := make([]xmlEC2Reservation, 0, len(matched))
	for _, inst := range matched {
		resID := firstNonEmpty(inst.ReservationID, "r-0simverse00000001")
		reservations = append(reservations, xmlEC2Reservation{
			ReservationID: resID,
			OwnerID:       meta.AccountID,
			InstancesSet:  []xmlEC2Instance{t.instanceToXML(inst, sgNames, meta.AccountID)},
		})
	}

	writeXML(w, http.StatusOK, xmlDescribeInstancesResponse{
		XMLNS:          nsEC2,
		RequestID:      newRequestID(),
		ReservationSet: reservations,
	})
}

func matchesInstanceFilters(inst EC2Instance, filters map[string][]string) bool {
	for name, vals := range filters {
		ok := false
		for _, v := range vals {
			switch {
			case name == "instance-state-name" && strings.EqualFold(inst.StateName, v):
				ok = true
			case name == "instance-id" && inst.InstanceID == v:
				ok = true
			case name == "instance-type" && inst.InstanceType == v:
				ok = true
			case name == "vpc-id" && inst.VpcID == v:
				ok = true
			case name == "private-ip-address" && inst.PrivateIP == v:
				ok = true
			case name == "group-id":
				for _, g := range inst.SecurityGroupIDs {
					if g == v {
						ok = true
						break
					}
				}
			case strings.HasPrefix(name, "tag:"):
				tagKey := strings.TrimPrefix(name, "tag:")
				if inst.Tags != nil && inst.Tags[tagKey] == v {
					ok = true
				}
			}
			if ok {
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (t *Twin) handleEC2RunInstances(w http.ResponseWriter, ctx context.Context, ident authIdentity, params url.Values) {
	imageID := firstNonEmpty(params.Get("ImageId"), "ami-0simverse00000001")
	instType := firstNonEmpty(params.Get("InstanceType"), "t3.medium")
	count := 1
	if v, err := strconv.Atoi(strings.TrimSpace(params.Get("MaxCount"))); err == nil && v > 0 {
		count = v
	} else if v, err := strconv.Atoi(strings.TrimSpace(params.Get("MinCount"))); err == nil && v > 0 {
		count = v
	}
	if count > 20 {
		count = 20
	}

	sgIDs := indexedParams(params, "SecurityGroupId.")
	if len(sgIDs) == 0 {
		if single := strings.TrimSpace(params.Get("SecurityGroupId")); single != "" {
			sgIDs = []string{single}
		} else {
			sgIDs = []string{DefaultSecurityGroupID}
		}
	}

	tags := make(map[string]string)
	for i := 1; i <= 20; i++ {
		k := strings.TrimSpace(params.Get(fmt.Sprintf("TagSpecification.1.Tag.%d.Key", i)))
		if k == "" {
			continue
		}
		tags[k] = strings.TrimSpace(params.Get(fmt.Sprintf("TagSpecification.1.Tag.%d.Value", i)))
	}

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	sgNames := t.loadSGNameMapLocked(ctx)
	resID := "r-" + saasutil.RandomID("", 8)
	now := store.NowUTC()

	created := make([]EC2Instance, 0, count)
	createdIDs := make([]string, 0, count)
	for i := 0; i < count; i++ {
		octet := meta.NextIPOctet
		meta.NextIPOctet++
		if octet > 250 {
			octet = 11
			meta.NextIPOctet = 12
		}
		inst := EC2Instance{
			InstanceID:         "i-" + saasutil.RandomID("", 8),
			ReservationID:      resID,
			ImageID:            imageID,
			InstanceType:       instType,
			StateName:          "running",
			StateCode:          16,
			PrivateIP:          fmt.Sprintf("10.0.1.%d", octet),
			VpcID:              DefaultVPCID,
			SubnetID:           firstNonEmpty(params.Get("SubnetId"), DefaultSubnetID),
			AvailabilityZone:   firstNonEmpty(params.Get("Placement.AvailabilityZone"), meta.Region+"a"),
			KeyName:            strings.TrimSpace(params.Get("KeyName")),
			IamInstanceProfile: strings.TrimSpace(params.Get("IamInstanceProfile.Name")),
			SecurityGroupIDs:   sgIDs,
			Tags:               tags,
			LaunchTime:         now,
		}
		if err := t.rs.Put(ctx, kindInstance, inst.InstanceID, inst); err != nil {
			t.mu.Unlock()
			writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		created = append(created, inst)
		createdIDs = append(createdIDs, inst.InstanceID)
	}
	_ = t.rs.Put(ctx, kindMeta, "state", meta)
	t.mu.Unlock()

	t.emitTelemetry("audit", "info", "https", fmt.Sprintf("EC2 RunInstances launched %d instance(s): %s", len(createdIDs), strings.Join(createdIDs, ",")), map[string]any{
		"action":        "ec2:RunInstances",
		"instance_ids":  createdIDs,
		"instance_type": instType,
		"image_id":      imageID,
		"actor":         ident.Arn,
	})

	xmlList := make([]xmlEC2Instance, 0, len(created))
	for _, inst := range created {
		xmlList = append(xmlList, t.instanceToXML(inst, sgNames, meta.AccountID))
	}
	writeXML(w, http.StatusOK, xmlRunInstancesResponse{
		XMLNS:         nsEC2,
		RequestID:     newRequestID(),
		ReservationID: resID,
		OwnerID:       meta.AccountID,
		InstancesSet:  xmlList,
	})
}

func (t *Twin) handleEC2TransitionInstances(w http.ResponseWriter, ctx context.Context, ident authIdentity, params url.Values, targetState, actionName string) {
	ids := indexedParams(params, "InstanceId.")
	if single := strings.TrimSpace(params.Get("InstanceId")); single != "" {
		ids = append(ids, single)
	}
	if len(ids) == 0 {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", "The request must contain the parameter InstanceId")
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	instances := make([]EC2Instance, 0, len(ids))
	for _, id := range ids {
		var inst EC2Instance
		if err := t.rs.Get(ctx, kindInstance, id, &inst); err != nil {
			t.mu.Unlock()
			if errors.Is(err, store.ErrNotFound) {
				writeEC2Error(w, http.StatusBadRequest, "InvalidInstanceID.NotFound", fmt.Sprintf("The instance ID '%s' does not exist", id))
				return
			}
			writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if targetState == "running" && inst.StateName == "terminated" {
			t.mu.Unlock()
			writeEC2Error(w, http.StatusBadRequest, "IncorrectInstanceState", fmt.Sprintf("The instance '%s' is terminated and cannot be started", id))
			return
		}
		instances = append(instances, inst)
	}

	changes := make([]xmlInstanceStateChange, 0, len(instances))
	for _, inst := range instances {
		prev := xmlEC2InstanceState{Code: inst.StateCode, Name: inst.StateName}
		inst.StateName = targetState
		inst.StateCode = ec2StateCode(targetState)
		if err := t.rs.Put(ctx, kindInstance, inst.InstanceID, inst); err != nil {
			t.mu.Unlock()
			writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		changes = append(changes, xmlInstanceStateChange{
			InstanceID:    inst.InstanceID,
			PreviousState: prev,
			CurrentState:  xmlEC2InstanceState{Code: inst.StateCode, Name: inst.StateName},
		})
	}
	t.mu.Unlock()

	cat := "audit"
	sev := "info"
	if targetState == "terminated" {
		cat = "security"
		sev = "warn"
	}
	t.emitTelemetry(cat, sev, "https", fmt.Sprintf("EC2 %s on %s -> %s", actionName, strings.Join(ids, ","), targetState), map[string]any{
		"action":       actionName,
		"instance_ids": ids,
		"target_state": targetState,
		"actor":        ident.Arn,
	})

	switch targetState {
	case "stopped":
		writeXML(w, http.StatusOK, xmlStopInstancesResponse{XMLNS: nsEC2, RequestID: newRequestID(), InstancesSet: changes})
	case "running":
		writeXML(w, http.StatusOK, xmlStartInstancesResponse{XMLNS: nsEC2, RequestID: newRequestID(), InstancesSet: changes})
	case "terminated":
		writeXML(w, http.StatusOK, xmlTerminateInstancesResponse{XMLNS: nsEC2, RequestID: newRequestID(), InstancesSet: changes})
	}
}

func rulesToXMLPermissions(rules []SecurityGroupRule) []xmlEC2IPPermission {
	out := make([]xmlEC2IPPermission, 0, len(rules))
	for _, r := range rules {
		out = append(out, xmlEC2IPPermission{
			IpProtocol: r.IpProtocol,
			FromPort:   r.FromPort,
			ToPort:     r.ToPort,
			IpRanges: []xmlEC2IPRange{
				{
					CidrIP:      r.CidrIP,
					Description: r.Description,
				},
			},
		})
	}
	return out
}

func (t *Twin) handleEC2DescribeSecurityGroups(w http.ResponseWriter, ctx context.Context, params url.Values) {
	reqIDs := indexedParams(params, "GroupId.")
	if single := strings.TrimSpace(params.Get("GroupId")); single != "" {
		reqIDs = append(reqIDs, single)
	}
	reqNames := indexedParams(params, "GroupName.")
	if single := strings.TrimSpace(params.Get("GroupName")); single != "" {
		reqNames = append(reqNames, single)
	}
	filters := parseEC2Filters(params)

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	recs, err := t.rs.List(ctx, kindSecGroup)
	t.mu.Unlock()
	if err != nil {
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	byID := make(map[string]SecurityGroup, len(recs))
	byName := make(map[string]SecurityGroup, len(recs))
	all := make([]SecurityGroup, 0, len(recs))
	for _, rec := range recs {
		var sg SecurityGroup
		if json.Unmarshal(rec.Payload, &sg) == nil {
			byID[sg.GroupID] = sg
			byName[sg.GroupName] = sg
			all = append(all, sg)
		}
	}

	var candidates []SecurityGroup
	switch {
	case len(reqIDs) > 0:
		for _, id := range reqIDs {
			sg, ok := byID[id]
			if !ok {
				writeEC2Error(w, http.StatusBadRequest, "InvalidGroup.NotFound", fmt.Sprintf("The security group '%s' does not exist", id))
				return
			}
			candidates = append(candidates, sg)
		}
	case len(reqNames) > 0:
		for _, name := range reqNames {
			sg, ok := byName[name]
			if !ok {
				writeEC2Error(w, http.StatusBadRequest, "InvalidGroup.NotFound", fmt.Sprintf("The security group '%s' does not exist", name))
				return
			}
			candidates = append(candidates, sg)
		}
	default:
		candidates = all
	}

	out := make([]xmlEC2SecurityGroup, 0, len(candidates))
	for _, sg := range candidates {
		if !matchesSGFilters(sg, filters) {
			continue
		}
		out = append(out, xmlEC2SecurityGroup{
			OwnerID:             sg.OwnerID,
			GroupID:             sg.GroupID,
			GroupName:           sg.GroupName,
			GroupDescription:    sg.Description,
			VpcID:               sg.VpcID,
			IpPermissions:       rulesToXMLPermissions(sg.IngressRules),
			IpPermissionsEgress: rulesToXMLPermissions(sg.EgressRules),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })

	writeXML(w, http.StatusOK, xmlDescribeSecurityGroupsResponse{
		XMLNS:             nsEC2,
		RequestID:         newRequestID(),
		SecurityGroupInfo: out,
	})
}

func matchesSGFilters(sg SecurityGroup, filters map[string][]string) bool {
	for name, vals := range filters {
		ok := false
		for _, v := range vals {
			switch {
			case name == "group-id" && sg.GroupID == v:
				ok = true
			case name == "group-name" && sg.GroupName == v:
				ok = true
			case name == "vpc-id" && sg.VpcID == v:
				ok = true
			}
			if ok {
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func parseSGIngressParams(params url.Values) []SecurityGroupRule {
	var rules []SecurityGroupRule

	// 1. AWS indexed IpPermissions.N.* format
	for i := 1; i <= 50; i++ {
		prefix := fmt.Sprintf("IpPermissions.%d.", i)
		proto := strings.TrimSpace(params.Get(prefix + "IpProtocol"))
		if proto == "" {
			continue
		}
		fromPort, _ := strconv.Atoi(strings.TrimSpace(params.Get(prefix + "FromPort")))
		toPort, _ := strconv.Atoi(strings.TrimSpace(params.Get(prefix + "ToPort")))

		foundRange := false
		for j := 1; j <= 50; j++ {
			rPrefix := fmt.Sprintf("%sIpRanges.%d.", prefix, j)
			cidr := firstNonEmpty(params.Get(rPrefix+"CidrIp"), params.Get(rPrefix+"CidrIP"))
			if cidr == "" {
				continue
			}
			foundRange = true
			rules = append(rules, SecurityGroupRule{
				IpProtocol:  proto,
				FromPort:    fromPort,
				ToPort:      toPort,
				CidrIP:      cidr,
				Description: strings.TrimSpace(params.Get(rPrefix + "Description")),
			})
		}
		if !foundRange {
			cidr := firstNonEmpty(params.Get(prefix+"CidrIp"), params.Get("CidrIp"), "0.0.0.0/0")
			rules = append(rules, SecurityGroupRule{
				IpProtocol: proto,
				FromPort:   fromPort,
				ToPort:     toPort,
				CidrIP:     cidr,
			})
		}
	}

	// 2. Flat format: IpProtocol, FromPort, ToPort, CidrIp
	if len(rules) == 0 {
		proto := strings.TrimSpace(params.Get("IpProtocol"))
		if proto != "" {
			fromPort, _ := strconv.Atoi(strings.TrimSpace(params.Get("FromPort")))
			toPort, _ := strconv.Atoi(strings.TrimSpace(params.Get("ToPort")))
			cidr := firstNonEmpty(params.Get("CidrIp"), params.Get("CidrIP"), "0.0.0.0/0")
			rules = append(rules, SecurityGroupRule{
				IpProtocol:  proto,
				FromPort:    fromPort,
				ToPort:      toPort,
				CidrIP:      cidr,
				Description: strings.TrimSpace(params.Get("Description")),
			})
		}
	}
	return rules
}

func (t *Twin) lookupSecurityGroupLocked(ctx context.Context, groupID, groupName string) (SecurityGroup, error) {
	if groupID != "" {
		var sg SecurityGroup
		err := t.rs.Get(ctx, kindSecGroup, groupID, &sg)
		return sg, err
	}
	if groupName != "" {
		recs, err := t.rs.List(ctx, kindSecGroup)
		if err != nil {
			return SecurityGroup{}, err
		}
		for _, rec := range recs {
			var sg SecurityGroup
			if json.Unmarshal(rec.Payload, &sg) == nil && sg.GroupName == groupName {
				return sg, nil
			}
		}
	}
	return SecurityGroup{}, store.ErrNotFound
}

func (t *Twin) handleEC2AuthorizeSGIngress(w http.ResponseWriter, ctx context.Context, ident authIdentity, params url.Values) {
	groupID := strings.TrimSpace(params.Get("GroupId"))
	groupName := strings.TrimSpace(params.Get("GroupName"))
	if groupID == "" && groupName == "" {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", "Either GroupId or GroupName must be specified")
		return
	}
	newRules := parseSGIngressParams(params)
	if len(newRules) == 0 {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", "IpPermissions or IpProtocol/CidrIp is required")
		return
	}

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	sg, err := t.lookupSecurityGroupLocked(ctx, groupID, groupName)
	if err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeEC2Error(w, http.StatusBadRequest, "InvalidGroup.NotFound", fmt.Sprintf("The security group '%s' does not exist", firstNonEmpty(groupID, groupName)))
			return
		}
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	added := make([]xmlSGRuleReturn, 0, len(newRules))
	openToWorld := false
	for _, nr := range newRules {
		for _, existing := range sg.IngressRules {
			if strings.EqualFold(existing.IpProtocol, nr.IpProtocol) &&
				existing.FromPort == nr.FromPort &&
				existing.ToPort == nr.ToPort &&
				existing.CidrIP == nr.CidrIP {
				t.mu.Unlock()
				writeEC2Error(w, http.StatusBadRequest, "InvalidPermission.Duplicate", "the specified rule already exists")
				return
			}
		}
		nr.RuleID = fmt.Sprintf("sgr-%017x", meta.NextRuleIndex)
		meta.NextRuleIndex++
		if nr.CidrIP == "0.0.0.0/0" || nr.CidrIP == "::/0" {
			openToWorld = true
		}
		sg.IngressRules = append(sg.IngressRules, nr)
		added = append(added, xmlSGRuleReturn{
			SecurityGroupRuleID: nr.RuleID,
			GroupID:             sg.GroupID,
			IsEgress:            false,
			IpProtocol:          nr.IpProtocol,
			FromPort:            nr.FromPort,
			ToPort:              nr.ToPort,
			CidrIPv4:            nr.CidrIP,
			Description:         nr.Description,
		})
	}
	if err := t.rs.Put(ctx, kindSecGroup, sg.GroupID, sg); err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_ = t.rs.Put(ctx, kindMeta, "state", meta)
	t.mu.Unlock()

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("EC2 AuthorizeSecurityGroupIngress on %s (%d rule(s))", sg.GroupID, len(added)), map[string]any{
		"action":        "ec2:AuthorizeSecurityGroupIngress",
		"group_id":      sg.GroupID,
		"group_name":    sg.GroupName,
		"rules_added":   len(added),
		"open_to_world": openToWorld,
		"actor":         ident.Arn,
	})

	writeXML(w, http.StatusOK, xmlAuthorizeSGIngressResponse{
		XMLNS:                nsEC2,
		RequestID:            newRequestID(),
		Return:               true,
		SecurityGroupRuleSet: added,
	})
}

func (t *Twin) handleEC2RevokeSGIngress(w http.ResponseWriter, ctx context.Context, ident authIdentity, params url.Values) {
	groupID := strings.TrimSpace(params.Get("GroupId"))
	groupName := strings.TrimSpace(params.Get("GroupName"))
	if groupID == "" && groupName == "" {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", "Either GroupId or GroupName must be specified")
		return
	}
	ruleIDs := indexedParams(params, "SecurityGroupRuleId.")
	delRules := parseSGIngressParams(params)
	if len(ruleIDs) == 0 && len(delRules) == 0 {
		writeEC2Error(w, http.StatusBadRequest, "MissingParameter", "IpPermissions, IpProtocol/CidrIp, or SecurityGroupRuleId.1 is required")
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	sg, err := t.lookupSecurityGroupLocked(ctx, groupID, groupName)
	if err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeEC2Error(w, http.StatusBadRequest, "InvalidGroup.NotFound", fmt.Sprintf("The security group '%s' does not exist", firstNonEmpty(groupID, groupName)))
			return
		}
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	ruleIDSet := make(map[string]bool, len(ruleIDs))
	for _, id := range ruleIDs {
		ruleIDSet[id] = true
	}

	kept := make([]SecurityGroupRule, 0, len(sg.IngressRules))
	removed := 0
	for _, cur := range sg.IngressRules {
		match := ruleIDSet[cur.RuleID]
		if !match {
			for _, dr := range delRules {
				if strings.EqualFold(cur.IpProtocol, dr.IpProtocol) &&
					cur.FromPort == dr.FromPort &&
					cur.ToPort == dr.ToPort &&
					cur.CidrIP == dr.CidrIP {
					match = true
					break
				}
			}
		}
		if match {
			removed++
		} else {
			kept = append(kept, cur)
		}
	}
	if removed == 0 {
		t.mu.Unlock()
		writeEC2Error(w, http.StatusBadRequest, "InvalidPermission.NotFound", "The specified rule does not exist in this security group.")
		return
	}
	sg.IngressRules = kept
	err = t.rs.Put(ctx, kindSecGroup, sg.GroupID, sg)
	t.mu.Unlock()
	if err != nil {
		writeEC2Error(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("security", "info", "https", fmt.Sprintf("EC2 RevokeSecurityGroupIngress on %s (%d rule(s) removed)", sg.GroupID, removed), map[string]any{
		"action":        "ec2:RevokeSecurityGroupIngress",
		"group_id":      sg.GroupID,
		"group_name":    sg.GroupName,
		"rules_removed": removed,
		"actor":         ident.Arn,
	})

	writeXML(w, http.StatusOK, xmlRevokeSGIngressResponse{
		XMLNS:     nsEC2,
		RequestID: newRequestID(),
		Return:    true,
	})
}
