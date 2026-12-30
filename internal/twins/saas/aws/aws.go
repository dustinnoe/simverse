package aws

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time interface assertions.
var (
	_ core.SaaSTwin       = (*Twin)(nil)
	_ core.TelemetryAware = (*Twin)(nil)
)

// Twin implements the AWS Cloud IaaS Control Plane SaaS twin covering
// IAM, STS, EC2, S3, Secrets Manager, and EC2 IMDSv1/v2.
type Twin struct {
	tld string
	rs  *recordStore

	mu        sync.Mutex
	telemetry *core.TelemetryBus
}

// New creates a new AWS control-plane SaaS twin.
// When st is non-nil, all mutable records are persisted in st.NewRepository("aws").
// When st is nil, state is kept cleanly in memory.
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(strings.ToLower(tld))
	if tld == "" {
		tld = "simverse"
	}
	return &Twin{
		tld: tld,
		rs:  newRecordStore(st),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "aws" }

// Hostnames returns the exact virtual hostnames routed to the AWS twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"aws." + t.tld,
		"sts.aws." + t.tld,
		"iam.aws." + t.tld,
		"ec2.aws." + t.tld,
		"s3.aws." + t.tld,
		"secretsmanager.aws." + t.tld,
		"imds.aws." + t.tld,
	}
}

// Handler returns the HTTP handler for all AWS control-plane and data-plane surfaces.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// SetTelemetryBus implements core.TelemetryAware.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	t.telemetry = bus
	t.mu.Unlock()
}

func (t *Twin) emitTelemetry(category, severity, protocol, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.telemetry
	t.mu.Unlock()
	if bus == nil {
		return
	}
	bus.Publish(core.TelemetryEvent{
		Source:   "aws",
		Category: category,
		Severity: severity,
		Protocol: protocol,
		Message:  message,
		Fields:   fields,
	})
}

// Reset clears all persisted AWS records and restores defaults on next access.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rs.ClearTwin(ctx)
}

// ensureBootstrappedLocked lazily populates deterministic baseline AWS resources
// (default admin user + active access key, IAM roles, EC2 security group + instance,
// default S3 bucket, default Secrets Manager secret, and IMDS config).
func (t *Twin) ensureBootstrappedLocked(ctx context.Context) (twinMeta, error) {
	var meta twinMeta
	err := t.rs.Get(ctx, kindMeta, "state", &meta)
	if err == nil && meta.Bootstrapped {
		if meta.AccountID == "" {
			meta.AccountID = DefaultAccountID
		}
		if meta.Region == "" {
			meta.Region = DefaultRegion
		}
		if meta.NextIPOctet < 11 {
			meta.NextIPOctet = 11
		}
		if meta.NextRuleIndex < 1 {
			meta.NextRuleIndex = 1
		}
		return meta, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return meta, err
	}

	now := store.NowUTC()
	nowFloat := float64(time.Now().UTC().Unix())
	meta = twinMeta{
		Bootstrapped:  true,
		AccountID:     DefaultAccountID,
		Region:        DefaultRegion,
		NextIPOctet:   11,
		NextRuleIndex: 2,
	}

	// Default IAM admin user + active access key.
	adminUser := IAMUser{
		UserName:   DefaultUserName,
		UserID:     DefaultUserID,
		Arn:        fmt.Sprintf("arn:aws:iam::%s:user/%s", meta.AccountID, DefaultUserName),
		Path:       "/",
		CreateDate: now,
		AttachedPolicies: []AttachedPolicy{
			{
				PolicyName: "AdministratorAccess",
				PolicyArn:  "arn:aws:iam::aws:policy/AdministratorAccess",
			},
		},
	}
	if err := t.rs.Put(ctx, kindIAMUser, adminUser.UserName, adminUser); err != nil {
		return meta, err
	}

	adminKey := AccessKey{
		AccessKeyID:     DefaultAccessKeyID,
		SecretAccessKey: DefaultSecretAccessKey,
		UserName:        DefaultUserName,
		Status:          "Active",
		CreateDate:      now,
	}
	if err := t.rs.Put(ctx, kindAccessKey, adminKey.AccessKeyID, adminKey); err != nil {
		return meta, err
	}

	// Default IAM roles.
	defaultRoles := []IAMRole{
		{
			RoleName:   DefaultEC2RoleName,
			RoleID:     "AROASIMVERSE00000001",
			Arn:        fmt.Sprintf("arn:aws:iam::%s:role/%s", meta.AccountID, DefaultEC2RoleName),
			Path:       "/",
			CreateDate: now,
		},
		{
			RoleName:   DefaultAdminRoleName,
			RoleID:     "AROASIMVERSE00000002",
			Arn:        fmt.Sprintf("arn:aws:iam::%s:role/%s", meta.AccountID, DefaultAdminRoleName),
			Path:       "/",
			CreateDate: now,
		},
	}
	for _, role := range defaultRoles {
		if err := t.rs.Put(ctx, kindIAMRole, role.RoleName, role); err != nil {
			return meta, err
		}
	}

	// Default EC2 Security Group.
	defaultSG := SecurityGroup{
		GroupID:     DefaultSecurityGroupID,
		GroupName:   "default",
		Description: "Default Simverse VPC security group",
		VpcID:       DefaultVPCID,
		OwnerID:     meta.AccountID,
		IngressRules: []SecurityGroupRule{
			{
				RuleID:      "sgr-0simverse00000001",
				IpProtocol:  "tcp",
				FromPort:    443,
				ToPort:      443,
				CidrIP:      "10.0.0.0/8",
				Description: "Internal HTTPS",
			},
		},
		EgressRules: []SecurityGroupRule{
			{
				RuleID:      "sgr-0simverseegress01",
				IpProtocol:  "-1",
				FromPort:    -1,
				ToPort:      -1,
				CidrIP:      "0.0.0.0/0",
				Description: "Allow all outbound",
			},
		},
		CreatedAt: now,
	}
	if err := t.rs.Put(ctx, kindSecGroup, defaultSG.GroupID, defaultSG); err != nil {
		return meta, err
	}

	// Default EC2 Instance.
	defaultInst := EC2Instance{
		InstanceID:         DefaultInstanceID,
		ReservationID:      "r-0simverse00000001",
		ImageID:            "ami-0simverse00000001",
		InstanceType:       "t3.medium",
		StateName:          "running",
		StateCode:          16,
		PrivateIP:          DefaultInstancePrivateIP,
		VpcID:              DefaultVPCID,
		SubnetID:           DefaultSubnetID,
		AvailabilityZone:   DefaultAvailabilityZone,
		KeyName:            "simverse-prod",
		IamInstanceProfile: DefaultEC2RoleName,
		SecurityGroupIDs:   []string{DefaultSecurityGroupID},
		Tags: map[string]string{
			"Name":        "app-prod-01",
			"Environment": "production",
		},
		LaunchTime: now,
	}
	if err := t.rs.Put(ctx, kindInstance, defaultInst.InstanceID, defaultInst); err != nil {
		return meta, err
	}

	// Default S3 Bucket.
	defaultBucket := S3Bucket{
		Name:         DefaultBucketName,
		CreationDate: now,
		Region:       meta.Region,
	}
	if err := t.rs.Put(ctx, kindS3Bucket, defaultBucket.Name, defaultBucket); err != nil {
		return meta, err
	}

	// Default Secrets Manager Secret.
	defaultSecret := SecretRecord{
		ARN:             fmt.Sprintf("arn:aws:secretsmanager:%s:%s:secret:%s-SimV01", meta.Region, meta.AccountID, DefaultSecretName),
		Name:            DefaultSecretName,
		Description:     "Default Simverse database credentials",
		CreatedDate:     nowFloat,
		LastChangedDate: nowFloat,
		Tags:            map[string]string{"Environment": "production"},
		Versions: []SecretVersion{
			{
				VersionID:     "00000000-0000-4000-8000-000000000001",
				SecretString:  `{"username":"app_user","password":"simverse-initial-db-password","host":"db.internal.simverse","port":5432}`,
				VersionStages: []string{"AWSCURRENT"},
				CreatedDate:   nowFloat,
			},
		},
	}
	if err := t.rs.Put(ctx, kindSecret, defaultSecret.Name, defaultSecret); err != nil {
		return meta, err
	}

	// Default IMDS configuration.
	imdsCfg := IMDSConfig{
		InstanceID:       DefaultInstanceID,
		LocalIPv4:        DefaultInstancePrivateIP,
		AMIID:            "ami-0simverse00000001",
		InstanceType:     "t3.medium",
		AvailabilityZone: DefaultAvailabilityZone,
		Region:           meta.Region,
		RoleName:         DefaultEC2RoleName,
		IMDSv1Enabled:    true,
	}
	if err := t.rs.Put(ctx, kindIMDSConfig, "default", imdsCfg); err != nil {
		return meta, err
	}

	if err := t.rs.Put(ctx, kindMeta, "state", meta); err != nil {
		return meta, err
	}
	return meta, nil
}

// Seed populates deterministic AWS configuration, custom credentials, IAM users/keys/roles,
// EC2 instances/security groups, S3 buckets/objects, Secrets Manager secrets, and IMDS settings.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap aws defaults: %w", err)
	}
	if len(data) == 0 {
		return nil
	}

	if err := t.seedAuthLocked(ctx, data); err != nil {
		return fmt.Errorf("seed aws auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedAccessKey struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		UserName        string `json:"user_name"`
		Status          string `json:"status"`
	}
	type seedUser struct {
		UserName         string          `json:"user_name"`
		Name             string          `json:"name"`
		UserID           string          `json:"user_id"`
		Path             string          `json:"path"`
		AttachedPolicies []string        `json:"attached_policies"`
		Policies         []string        `json:"policies"`
		AccessKeys       []seedAccessKey `json:"access_keys"`
	}
	type seedRole struct {
		RoleName string `json:"role_name"`
		Name     string `json:"name"`
		RoleID   string `json:"role_id"`
		Path     string `json:"path"`
	}
	type seedRule struct {
		RuleID      string `json:"rule_id"`
		IpProtocol  string `json:"ip_protocol"`
		Protocol    string `json:"protocol"`
		FromPort    int    `json:"from_port"`
		ToPort      int    `json:"to_port"`
		CidrIP      string `json:"cidr_ip"`
		Cidr        string `json:"cidr"`
		Description string `json:"description"`
	}
	type seedSG struct {
		GroupID      string     `json:"group_id"`
		GroupName    string     `json:"group_name"`
		Name         string     `json:"name"`
		Description  string     `json:"description"`
		VpcID        string     `json:"vpc_id"`
		IngressRules []seedRule `json:"ingress_rules"`
		EgressRules  []seedRule `json:"egress_rules"`
	}
	type seedInstance struct {
		InstanceID         string            `json:"instance_id"`
		ImageID            string            `json:"image_id"`
		InstanceType       string            `json:"instance_type"`
		State              string            `json:"state"`
		StateName          string            `json:"state_name"`
		PrivateIP          string            `json:"private_ip"`
		PublicIP           string            `json:"public_ip"`
		VpcID              string            `json:"vpc_id"`
		SubnetID           string            `json:"subnet_id"`
		AvailabilityZone   string            `json:"availability_zone"`
		KeyName            string            `json:"key_name"`
		IamInstanceProfile string            `json:"iam_instance_profile"`
		SecurityGroupIDs   []string          `json:"security_group_ids"`
		Tags               map[string]string `json:"tags"`
	}
	type seedS3Object struct {
		Bucket      string            `json:"bucket"`
		Key         string            `json:"key"`
		Body        string            `json:"body"`
		Content     string            `json:"content"`
		ContentType string            `json:"content_type"`
		Metadata    map[string]string `json:"metadata"`
	}
	type seedBucket struct {
		Name    string         `json:"name"`
		Region  string         `json:"region"`
		Objects []seedS3Object `json:"objects"`
	}
	type seedSecret struct {
		Name         string            `json:"name"`
		Description  string            `json:"description"`
		SecretString string            `json:"secret_string"`
		Value        string            `json:"value"`
		SecretBinary string            `json:"secret_binary"`
		Tags         map[string]string `json:"tags"`
	}
	type seedIMDS struct {
		InstanceID       string `json:"instance_id"`
		LocalIPv4        string `json:"local_ipv4"`
		PublicIPv4       string `json:"public_ipv4"`
		AMIID            string `json:"ami_id"`
		InstanceType     string `json:"instance_type"`
		AvailabilityZone string `json:"availability_zone"`
		Region           string `json:"region"`
		RoleName         string `json:"role_name"`
		IMDSv1Enabled    *bool  `json:"imdsv1_enabled"`
		RequireIMDSv2    *bool  `json:"require_imdsv2"`
	}

	var seed struct {
		AccountID      string          `json:"account_id"`
		Region         string          `json:"region"`
		Users          []seedUser      `json:"users"`
		AccessKeys     []seedAccessKey `json:"access_keys"`
		Roles          []seedRole      `json:"roles"`
		SecurityGroups []seedSG        `json:"security_groups"`
		Instances      []seedInstance  `json:"instances"`
		Buckets        []seedBucket    `json:"buckets"`
		Objects        []seedS3Object  `json:"objects"`
		Secrets        []seedSecret    `json:"secrets"`
		IMDS           *seedIMDS       `json:"imds"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode aws seed: %w", err)
	}

	now := store.NowUTC()
	nowFloat := float64(time.Now().UTC().Unix())

	if seed.AccountID != "" {
		meta.AccountID = strings.TrimSpace(seed.AccountID)
	}
	if seed.Region != "" {
		meta.Region = strings.TrimSpace(seed.Region)
	}

	// IAM Users
	for _, su := range seed.Users {
		uname := firstNonEmpty(su.UserName, su.Name)
		if uname == "" {
			continue
		}
		path := normalizeIAMPath(su.Path)
		u := IAMUser{
			UserName:   uname,
			UserID:     firstNonEmpty(su.UserID, newAWSID("AIDA", 16)),
			Arn:        fmt.Sprintf("arn:aws:iam::%s:user%s%s", meta.AccountID, path, uname),
			Path:       path,
			CreateDate: now,
		}
		for _, pArn := range append(su.AttachedPolicies, su.Policies...) {
			pArn = strings.TrimSpace(pArn)
			if pArn == "" {
				continue
			}
			u.AttachedPolicies = append(u.AttachedPolicies, AttachedPolicy{
				PolicyName: policyNameFromArn(pArn),
				PolicyArn:  pArn,
			})
		}
		if err := t.rs.Put(ctx, kindIAMUser, u.UserName, u); err != nil {
			return err
		}
		for _, sk := range su.AccessKeys {
			ak := AccessKey{
				AccessKeyID:     firstNonEmpty(sk.AccessKeyID, newAWSID("AKIA", 16)),
				SecretAccessKey: firstNonEmpty(sk.SecretAccessKey, newSecretKey()),
				UserName:        u.UserName,
				Status:          normalizeKeyStatus(sk.Status),
				CreateDate:      now,
			}
			if err := t.rs.Put(ctx, kindAccessKey, ak.AccessKeyID, ak); err != nil {
				return err
			}
		}
	}

	// Top-level IAM Access Keys
	for _, sk := range seed.AccessKeys {
		akID := firstNonEmpty(sk.AccessKeyID, newAWSID("AKIA", 16))
		uname := firstNonEmpty(sk.UserName, DefaultUserName)
		// Ensure referenced user exists.
		var existingUser IAMUser
		if err := t.rs.Get(ctx, kindIAMUser, uname, &existingUser); errors.Is(err, store.ErrNotFound) {
			u := IAMUser{
				UserName:   uname,
				UserID:     newAWSID("AIDA", 16),
				Arn:        fmt.Sprintf("arn:aws:iam::%s:user/%s", meta.AccountID, uname),
				Path:       "/",
				CreateDate: now,
			}
			if err := t.rs.Put(ctx, kindIAMUser, u.UserName, u); err != nil {
				return err
			}
		}
		ak := AccessKey{
			AccessKeyID:     akID,
			SecretAccessKey: firstNonEmpty(sk.SecretAccessKey, newSecretKey()),
			UserName:        uname,
			Status:          normalizeKeyStatus(sk.Status),
			CreateDate:      now,
		}
		if err := t.rs.Put(ctx, kindAccessKey, ak.AccessKeyID, ak); err != nil {
			return err
		}
	}

	// IAM Roles
	for _, sr := range seed.Roles {
		rname := firstNonEmpty(sr.RoleName, sr.Name)
		if rname == "" {
			continue
		}
		path := normalizeIAMPath(sr.Path)
		role := IAMRole{
			RoleName:   rname,
			RoleID:     firstNonEmpty(sr.RoleID, newAWSID("AROA", 16)),
			Arn:        fmt.Sprintf("arn:aws:iam::%s:role%s%s", meta.AccountID, path, rname),
			Path:       path,
			CreateDate: now,
		}
		if err := t.rs.Put(ctx, kindIAMRole, role.RoleName, role); err != nil {
			return err
		}
	}

	// EC2 Security Groups
	for _, ssg := range seed.SecurityGroups {
		sgID := firstNonEmpty(ssg.GroupID, "sg-"+saasutil.RandomID("", 8))
		sgName := firstNonEmpty(ssg.GroupName, ssg.Name, sgID)
		sg := SecurityGroup{
			GroupID:     sgID,
			GroupName:   sgName,
			Description: firstNonEmpty(ssg.Description, "Seeded security group"),
			VpcID:       firstNonEmpty(ssg.VpcID, DefaultVPCID),
			OwnerID:     meta.AccountID,
			CreatedAt:   now,
		}
		for _, r := range ssg.IngressRules {
			ruleID := r.RuleID
			if ruleID == "" {
				ruleID = fmt.Sprintf("sgr-%017x", meta.NextRuleIndex)
				meta.NextRuleIndex++
			}
			sg.IngressRules = append(sg.IngressRules, SecurityGroupRule{
				RuleID:      ruleID,
				IpProtocol:  firstNonEmpty(r.IpProtocol, r.Protocol, "tcp"),
				FromPort:    r.FromPort,
				ToPort:      r.ToPort,
				CidrIP:      firstNonEmpty(r.CidrIP, r.Cidr, "0.0.0.0/0"),
				Description: r.Description,
			})
		}
		for _, r := range ssg.EgressRules {
			ruleID := r.RuleID
			if ruleID == "" {
				ruleID = fmt.Sprintf("sgr-%017x", meta.NextRuleIndex)
				meta.NextRuleIndex++
			}
			sg.EgressRules = append(sg.EgressRules, SecurityGroupRule{
				RuleID:      ruleID,
				IpProtocol:  firstNonEmpty(r.IpProtocol, r.Protocol, "-1"),
				FromPort:    r.FromPort,
				ToPort:      r.ToPort,
				CidrIP:      firstNonEmpty(r.CidrIP, r.Cidr, "0.0.0.0/0"),
				Description: r.Description,
			})
		}
		if len(sg.EgressRules) == 0 {
			sg.EgressRules = []SecurityGroupRule{
				{
					RuleID:      fmt.Sprintf("sgr-%017x", meta.NextRuleIndex),
					IpProtocol:  "-1",
					FromPort:    -1,
					ToPort:      -1,
					CidrIP:      "0.0.0.0/0",
					Description: "Allow all outbound",
				},
			}
			meta.NextRuleIndex++
		}
		if err := t.rs.Put(ctx, kindSecGroup, sg.GroupID, sg); err != nil {
			return err
		}
	}

	// EC2 Instances
	for _, si := range seed.Instances {
		instID := firstNonEmpty(si.InstanceID, "i-"+saasutil.RandomID("", 8))
		stateName := firstNonEmpty(strings.ToLower(si.StateName), strings.ToLower(si.State), "running")
		privIP := si.PrivateIP
		if privIP == "" {
			privIP = fmt.Sprintf("10.0.1.%d", meta.NextIPOctet)
			meta.NextIPOctet++
		}
		sgs := si.SecurityGroupIDs
		if len(sgs) == 0 {
			sgs = []string{DefaultSecurityGroupID}
		}
		inst := EC2Instance{
			InstanceID:         instID,
			ReservationID:      "r-" + saasutil.RandomID("", 8),
			ImageID:            firstNonEmpty(si.ImageID, "ami-0simverse00000001"),
			InstanceType:       firstNonEmpty(si.InstanceType, "t3.medium"),
			StateName:          stateName,
			StateCode:          ec2StateCode(stateName),
			PrivateIP:          privIP,
			PublicIP:           si.PublicIP,
			VpcID:              firstNonEmpty(si.VpcID, DefaultVPCID),
			SubnetID:           firstNonEmpty(si.SubnetID, DefaultSubnetID),
			AvailabilityZone:   firstNonEmpty(si.AvailabilityZone, meta.Region+"a"),
			KeyName:            si.KeyName,
			IamInstanceProfile: si.IamInstanceProfile,
			SecurityGroupIDs:   sgs,
			Tags:               si.Tags,
			LaunchTime:         now,
		}
		if err := t.rs.Put(ctx, kindInstance, inst.InstanceID, inst); err != nil {
			return err
		}
	}

	// S3 Buckets & Objects
	putSeedObj := func(bucket string, so seedS3Object) error {
		bName := firstNonEmpty(bucket, so.Bucket)
		key := strings.TrimPrefix(strings.TrimSpace(so.Key), "/")
		if bName == "" || key == "" {
			return nil
		}
		var b S3Bucket
		if err := t.rs.Get(ctx, kindS3Bucket, bName, &b); errors.Is(err, store.ErrNotFound) {
			if err := t.rs.Put(ctx, kindS3Bucket, bName, S3Bucket{Name: bName, CreationDate: now, Region: meta.Region}); err != nil {
				return err
			}
		}
		bodyStr := so.Body
		if bodyStr == "" {
			bodyStr = so.Content
		}
		bodyBytes := []byte(bodyStr)
		sum := md5.Sum(bodyBytes)
		obj := S3Object{
			Bucket:       bName,
			Key:          key,
			ContentType:  firstNonEmpty(so.ContentType, "application/octet-stream"),
			ETag:         `"` + hex.EncodeToString(sum[:]) + `"`,
			Size:         int64(len(bodyBytes)),
			Body:         bodyBytes,
			Metadata:     so.Metadata,
			LastModified: now,
		}
		return t.rs.Put(ctx, kindS3Object, s3ObjectKey(bName, key), obj)
	}

	for _, sb := range seed.Buckets {
		bName := strings.TrimSpace(sb.Name)
		if bName == "" {
			continue
		}
		b := S3Bucket{
			Name:         bName,
			CreationDate: now,
			Region:       firstNonEmpty(sb.Region, meta.Region),
		}
		if err := t.rs.Put(ctx, kindS3Bucket, b.Name, b); err != nil {
			return err
		}
		for _, so := range sb.Objects {
			if err := putSeedObj(b.Name, so); err != nil {
				return err
			}
		}
	}
	for _, so := range seed.Objects {
		if err := putSeedObj("", so); err != nil {
			return err
		}
	}

	// Secrets Manager Secrets
	for _, ss := range seed.Secrets {
		if strings.TrimSpace(ss.Name) == "" {
			continue
		}
		secStr := firstNonEmpty(ss.SecretString, ss.Value)
		rec := SecretRecord{
			ARN:             fmt.Sprintf("arn:aws:secretsmanager:%s:%s:secret:%s-%s", meta.Region, meta.AccountID, ss.Name, randomAlphaNum(6)),
			Name:            ss.Name,
			Description:     ss.Description,
			CreatedDate:     nowFloat,
			LastChangedDate: nowFloat,
			Tags:            ss.Tags,
			Versions: []SecretVersion{
				{
					VersionID:     store.NewUUIDv7(),
					SecretString:  secStr,
					SecretBinary:  ss.SecretBinary,
					VersionStages: []string{"AWSCURRENT"},
					CreatedDate:   nowFloat,
				},
			},
		}
		if err := t.rs.Put(ctx, kindSecret, rec.Name, rec); err != nil {
			return err
		}
	}

	// IMDS Configuration
	if seed.IMDS != nil {
		var cfg IMDSConfig
		if err := t.rs.Get(ctx, kindIMDSConfig, "default", &cfg); err != nil {
			cfg = IMDSConfig{
				InstanceID:       DefaultInstanceID,
				LocalIPv4:        DefaultInstancePrivateIP,
				AMIID:            "ami-0simverse00000001",
				InstanceType:     "t3.medium",
				AvailabilityZone: DefaultAvailabilityZone,
				Region:           meta.Region,
				RoleName:         DefaultEC2RoleName,
				IMDSv1Enabled:    true,
			}
		}
		if seed.IMDS.InstanceID != "" {
			cfg.InstanceID = seed.IMDS.InstanceID
		}
		if seed.IMDS.LocalIPv4 != "" {
			cfg.LocalIPv4 = seed.IMDS.LocalIPv4
		}
		if seed.IMDS.PublicIPv4 != "" {
			cfg.PublicIPv4 = seed.IMDS.PublicIPv4
		}
		if seed.IMDS.AMIID != "" {
			cfg.AMIID = seed.IMDS.AMIID
		}
		if seed.IMDS.InstanceType != "" {
			cfg.InstanceType = seed.IMDS.InstanceType
		}
		if seed.IMDS.AvailabilityZone != "" {
			cfg.AvailabilityZone = seed.IMDS.AvailabilityZone
		}
		if seed.IMDS.Region != "" {
			cfg.Region = seed.IMDS.Region
		}
		if seed.IMDS.RoleName != "" {
			cfg.RoleName = seed.IMDS.RoleName
			// Ensure role exists for IMDS credential issuance.
			var existingRole IAMRole
			if rErr := t.rs.Get(ctx, kindIAMRole, cfg.RoleName, &existingRole); errors.Is(rErr, store.ErrNotFound) {
				_ = t.rs.Put(ctx, kindIAMRole, cfg.RoleName, IAMRole{
					RoleName:   cfg.RoleName,
					RoleID:     newAWSID("AROA", 16),
					Arn:        fmt.Sprintf("arn:aws:iam::%s:role/%s", meta.AccountID, cfg.RoleName),
					Path:       "/",
					CreateDate: now,
				})
			}
		}
		if seed.IMDS.IMDSv1Enabled != nil {
			cfg.IMDSv1Enabled = *seed.IMDS.IMDSv1Enabled
		}
		if seed.IMDS.RequireIMDSv2 != nil && *seed.IMDS.RequireIMDSv2 {
			cfg.IMDSv1Enabled = false
		}
		if err := t.rs.Put(ctx, kindIMDSConfig, "default", cfg); err != nil {
			return err
		}
	}

	return t.rs.Put(ctx, kindMeta, "state", meta)
}

// ---------- Top-Level HTTP Router ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeRequestHost(r.Host)
	path := r.URL.Path

	isIMDSHost := strings.HasPrefix(host, "imds.aws.")
	isS3Host := strings.HasPrefix(host, "s3.aws.")
	isSecretsHost := strings.HasPrefix(host, "secretsmanager.aws.")
	isEC2Host := strings.HasPrefix(host, "ec2.aws.")
	amzTarget := strings.TrimSpace(r.Header.Get("X-Amz-Target"))

	// 1. IMDSv1 / IMDSv2 (uses IMDS token auth or IMDSv1, not IAM SigV4).
	if isIMDSHost || strings.HasPrefix(path, "/latest/") || path == "/latest" {
		t.handleIMDS(w, r)
		return
	}

	// 2. Unauthenticated health check.
	if !isS3Host && (path == "/health" || path == "/_health") && r.URL.Query().Get("Action") == "" && amzTarget == "" {
		t.mu.Lock()
		meta, _ := t.ensureBootstrappedLocked(r.Context())
		t.mu.Unlock()
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":     "ok",
			"service":    "aws",
			"account_id": meta.AccountID,
			"region":     meta.Region,
		})
		return
	}

	// 3. Secrets Manager JSON RPC (X-Amz-Target: secretsmanager.<Op> or secretsmanager.aws.*).
	if isSecretsHost || strings.HasPrefix(strings.ToLower(amzTarget), "secretsmanager.") || strings.HasPrefix(path, "/secretsmanager") {
		ident, code, msg, status, ok := t.authenticate(r)
		if !ok {
			writeAWSJSONError(w, status, mapToSecretsAuthType(code), msg)
			return
		}
		t.handleSecretsManager(w, r, ident)
		return
	}

	// 4. S3 (s3.aws.<tld> or /s3/...).
	if isS3Host || path == "/s3" || strings.HasPrefix(path, "/s3/") {
		ident, code, msg, status, ok := t.authenticate(r)
		if !ok {
			writeS3Error(w, status, mapToS3AuthCode(code), msg, path)
			return
		}
		t.handleS3(w, r, ident, isS3Host)
		return
	}

	// 5. REST /iam/... convenience endpoints (JSON).
	if path == "/iam" || strings.HasPrefix(path, "/iam/") {
		ident, code, msg, status, ok := t.authenticate(r)
		if !ok {
			if code == "MissingAuthenticationToken" {
				status = http.StatusUnauthorized
			}
			writeAWSJSONError(w, status, code, msg)
			return
		}
		t.handleIAMREST(w, r, ident)
		return
	}

	// 6. AWS Query / Form-Encoded API (IAM, STS, EC2).
	params := parseQueryAndFormParams(r)
	action := strings.TrimSpace(params.Get("Action"))

	ident, code, msg, status, ok := t.authenticate(r)
	if !ok {
		if isEC2Host || isEC2Action(action) {
			writeEC2Error(w, status, "AuthFailure", msg)
		} else {
			writeAWSErrorXML(w, status, nsIAM, code, msg)
		}
		return
	}

	if action == "" {
		if isEC2Host {
			writeEC2Error(w, http.StatusBadRequest, "MissingParameter", "The request must contain the parameter Action")
			return
		}
		writeAWSErrorXML(w, http.StatusBadRequest, nsIAM, "MissingAction", "Could not find operation for request")
		return
	}

	switch {
	case isSTSAction(action):
		t.handleSTSQuery(w, r, ident, action, params)
	case isIAMAction(action):
		t.handleIAMQuery(w, r, ident, action, params)
	case isEC2Action(action):
		t.handleEC2Query(w, r, ident, action, params)
	default:
		if isEC2Host {
			writeEC2Error(w, http.StatusBadRequest, "InvalidAction", "The action "+action+" is not valid for this web service.")
		} else {
			writeAWSErrorXML(w, http.StatusBadRequest, nsIAM, "InvalidAction", "Could not find operation "+action+" for this service.")
		}
	}
}

// ---------- Shared Response & Utility Helpers ----------

func normalizeRequestHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func parseQueryAndFormParams(r *http.Request) url.Values {
	merged := url.Values{}
	for k, vals := range r.URL.Query() {
		for _, v := range vals {
			merged.Add(k, v)
		}
	}
	if r.Body != nil && r.Method == http.MethodPost {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if ct == "" || strings.Contains(ct, "application/x-www-form-urlencoded") {
			body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
			if err == nil && len(body) > 0 {
				if formVals, err := url.ParseQuery(string(body)); err == nil {
					for k, vals := range formVals {
						if _, exists := merged[k]; !exists {
							for _, v := range vals {
								merged.Add(k, v)
							}
						}
					}
				}
			}
		}
	}
	return merged
}

func newRequestID() string {
	return store.NewUUIDv7()
}

func writeXML(w http.ResponseWriter, status int, payload any) {
	reqID := newRequestID()
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Header().Set("x-amzn-RequestId", reqID)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(payload)
}

func writeAWSErrorXML(w http.ResponseWriter, status int, xmlns, code, msg string) {
	reqID := newRequestID()
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Header().Set("x-amzn-RequestId", reqID)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(awsErrorResponse{
		XMLNS: xmlns,
		Error: awsErrorDetail{
			Type:    "Sender",
			Code:    code,
			Message: msg,
		},
		RequestID: reqID,
	})
}

func writeEC2Error(w http.ResponseWriter, status int, code, msg string) {
	reqID := newRequestID()
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Header().Set("x-amzn-RequestId", reqID)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(ec2ErrorResponse{
		Errors: ec2ErrorsBlock{
			Error: awsErrorDetail{
				Code:    code,
				Message: msg,
			},
		},
		RequestID: reqID,
	})
}

func writeS3Error(w http.ResponseWriter, status int, code, msg, resource string) {
	reqID := newRequestID()
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("x-amz-request-id", reqID)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(s3ErrorResponse{
		Code:      code,
		Message:   msg,
		Resource:  resource,
		RequestID: reqID,
	})
}

func writeAWSJSONError(w http.ResponseWriter, status int, errType, msg string) {
	reqID := newRequestID()
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("x-amzn-RequestId", reqID)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"__type":  errType,
		"code":    errType,
		"message": msg,
	})
}

func mapToSecretsAuthType(code string) string {
	switch code {
	case "MissingAuthenticationToken":
		return "MissingAuthenticationTokenException"
	case "ExpiredToken":
		return "ExpiredTokenException"
	default:
		return "UnrecognizedClientException"
	}
}

func mapToS3AuthCode(code string) string {
	switch code {
	case "MissingAuthenticationToken":
		return "AccessDenied"
	case "ExpiredToken":
		return "ExpiredToken"
	default:
		return "InvalidAccessKeyId"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

func normalizeIAMPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func normalizeKeyStatus(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "Inactive") {
		return "Inactive"
	}
	return "Active"
}

func policyNameFromArn(arn string) string {
	idx := strings.LastIndex(arn, "/")
	if idx >= 0 && idx+1 < len(arn) {
		return arn[idx+1:]
	}
	return arn
}

func s3ObjectKey(bucket, key string) string {
	return bucket + "\x00" + key
}

const awsAlphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

func newAWSID(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	out := make([]byte, n)
	for i := range b {
		out[i] = awsAlphaNum[int(b[i])%len(awsAlphaNum)]
	}
	return prefix + string(out)
}

func randomAlphaNum(n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	out := make([]byte, n)
	for i := range b {
		out[i] = chars[int(b[i])%len(chars)]
	}
	return string(out)
}

func newSecretKey() string {
	buf := make([]byte, 30)
	_, _ = rand.Read(buf)
	return base64.StdEncoding.EncodeToString(buf)
}

func ec2StateCode(name string) int {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "pending":
		return 0
	case "running":
		return 16
	case "shutting-down":
		return 32
	case "terminated":
		return 48
	case "stopping":
		return 64
	case "stopped":
		return 80
	default:
		return 16
	}
}
