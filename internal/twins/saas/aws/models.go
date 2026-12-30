package aws

import "encoding/xml"

const (
	// DefaultAccountID is the built-in 12-digit AWS account ID emulated by the twin.
	DefaultAccountID = "123456789012"
	// DefaultRegion is the default AWS region for ARNs and IMDS metadata.
	DefaultRegion = "us-east-1"
	// DefaultAvailabilityZone is the default AWS availability zone.
	DefaultAvailabilityZone = "us-east-1a"

	// DefaultAccessKeyID is the built-in active IAM access key ID accepted by AWS SigV4 and X-API-Key.
	DefaultAccessKeyID = "AKIASIMVERSE00000001"
	// DefaultSecretAccessKey is the built-in secret access key paired with DefaultAccessKeyID.
	DefaultSecretAccessKey = "simverse-aws-secret-access-key-0000000001"
	// DefaultBearerToken is the built-in bearer / API key token accepted via Authorization: Bearer or X-API-Key.
	DefaultBearerToken = "simverse-aws-token"

	// DefaultUserName is the built-in IAM administrator username.
	DefaultUserName = "simverse-admin"
	// DefaultUserID is the built-in IAM administrator unique user ID.
	DefaultUserID = "AIDASIMVERSE00000001"

	// DefaultEC2RoleName is the built-in IAM role attached to the default EC2 instance and IMDS.
	DefaultEC2RoleName = "simverse-ec2-role"
	// DefaultAdminRoleName is a built-in assumable administrative IAM role.
	DefaultAdminRoleName = "simverse-admin-role"

	// DefaultVPCID is the built-in VPC identifier.
	DefaultVPCID = "vpc-0simverse00000001"
	// DefaultSubnetID is the built-in subnet identifier.
	DefaultSubnetID = "subnet-0simverse00000001"
	// DefaultSecurityGroupID is the built-in security group ID.
	DefaultSecurityGroupID = "sg-0simverse00000001"
	// DefaultInstanceID is the built-in EC2 instance ID reported by EC2 and IMDS.
	DefaultInstanceID = "i-0simverse00000001"
	// DefaultInstancePrivateIP is the built-in EC2 instance private IP reported by EC2 and IMDS.
	DefaultInstancePrivateIP = "10.0.1.10"
	// DefaultBucketName is the built-in S3 bucket created on bootstrap.
	DefaultBucketName = "simverse-artifacts"
	// DefaultSecretName is the built-in Secrets Manager secret created on bootstrap.
	DefaultSecretName = "prod/db/credentials"
)

const (
	kindMeta       = "meta"
	kindAuthCred   = "auth_cred"
	kindIAMUser    = "iam_user"
	kindAccessKey  = "access_key"
	kindIAMRole    = "iam_role"
	kindSTSSession = "sts_session"
	kindInstance   = "ec2_instance"
	kindSecGroup   = "ec2_sg"
	kindS3Bucket   = "s3_bucket"
	kindS3Object   = "s3_object"
	kindSecret     = "secret"
	kindIMDSConfig = "imds_config"
	kindIMDSToken  = "imds_token"
)

const (
	nsIAM = "https://iam.amazonaws.com/doc/2010-05-08/"
	nsSTS = "https://sts.amazonaws.com/doc/2011-06-15/"
	nsEC2 = "http://ec2.amazonaws.com/doc/2016-11-15/"
	nsS3  = "http://s3.amazonaws.com/doc/2006-03-01/"
)

// twinMeta stores twin-level persistent configuration and counters.
type twinMeta struct {
	Bootstrapped  bool   `json:"bootstrapped"`
	AccountID     string `json:"account_id"`
	Region        string `json:"region"`
	NextIPOctet   int    `json:"next_ip_octet"`
	NextRuleIndex int    `json:"next_rule_index"`
}

// authIdentity represents the resolved caller identity for an authenticated AWS request.
type authIdentity struct {
	AccountID   string
	Arn         string
	UserID      string
	UserName    string
	AccessKeyID string
	AuthMethod  string // "sigv4", "bearer", "api_key", "sts_session"
}

// ---------- IAM & STS Domain Models ----------

// IAMUser represents a persisted AWS IAM user.
type IAMUser struct {
	UserName         string           `json:"user_name"`
	UserID           string           `json:"user_id"`
	Arn              string           `json:"arn"`
	Path             string           `json:"path"`
	CreateDate       string           `json:"create_date"`
	AttachedPolicies []AttachedPolicy `json:"attached_policies,omitempty"`
}

// AttachedPolicy represents a managed IAM policy attached to a user.
type AttachedPolicy struct {
	PolicyName string `json:"policy_name"`
	PolicyArn  string `json:"policy_arn"`
}

// AccessKey represents a persisted AWS IAM access key pair.
type AccessKey struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	UserName        string `json:"user_name"`
	Status          string `json:"status"` // "Active" or "Inactive"
	CreateDate      string `json:"create_date"`
}

// IAMRole represents an assumable IAM role.
type IAMRole struct {
	RoleName   string `json:"role_name"`
	RoleID     string `json:"role_id"`
	Arn        string `json:"arn"`
	Path       string `json:"path"`
	CreateDate string `json:"create_date"`
}

// STSSession represents temporary credentials minted via STS AssumeRole or IMDS.
type STSSession struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	AssumedRoleArn  string `json:"assumed_role_arn"`
	AssumedRoleID   string `json:"assumed_role_id"`
	RoleName        string `json:"role_name"`
	SessionName     string `json:"session_name"`
	AccountID       string `json:"account_id"`
	Expiration      string `json:"expiration"`
	CreatedAt       string `json:"created_at"`
}

// ---------- EC2 Domain Models ----------

// EC2Instance represents a persisted EC2 virtual machine.
type EC2Instance struct {
	InstanceID         string            `json:"instance_id"`
	ReservationID      string            `json:"reservation_id"`
	ImageID            string            `json:"image_id"`
	InstanceType       string            `json:"instance_type"`
	StateName          string            `json:"state_name"` // pending, running, shutting-down, terminated, stopping, stopped
	StateCode          int               `json:"state_code"` // 0, 16, 32, 48, 64, 80
	PrivateIP          string            `json:"private_ip"`
	PublicIP           string            `json:"public_ip,omitempty"`
	VpcID              string            `json:"vpc_id"`
	SubnetID           string            `json:"subnet_id"`
	AvailabilityZone   string            `json:"availability_zone"`
	KeyName            string            `json:"key_name,omitempty"`
	IamInstanceProfile string            `json:"iam_instance_profile,omitempty"`
	SecurityGroupIDs   []string          `json:"security_group_ids,omitempty"`
	Tags               map[string]string `json:"tags,omitempty"`
	LaunchTime         string            `json:"launch_time"`
}

// SecurityGroupRule represents an ingress or egress permission rule on an EC2 security group.
type SecurityGroupRule struct {
	RuleID      string `json:"rule_id"`
	IpProtocol  string `json:"ip_protocol"`
	FromPort    int    `json:"from_port"`
	ToPort      int    `json:"to_port"`
	CidrIP      string `json:"cidr_ip"`
	Description string `json:"description,omitempty"`
}

// SecurityGroup represents a persisted EC2 security group.
type SecurityGroup struct {
	GroupID       string              `json:"group_id"`
	GroupName     string              `json:"group_name"`
	Description   string              `json:"description"`
	VpcID         string              `json:"vpc_id"`
	OwnerID       string              `json:"owner_id"`
	IngressRules  []SecurityGroupRule `json:"ingress_rules,omitempty"`
	EgressRules   []SecurityGroupRule `json:"egress_rules,omitempty"`
	CreatedAt     string              `json:"created_at"`
}

// ---------- S3 Domain Models ----------

// S3Bucket represents a persisted S3 bucket.
type S3Bucket struct {
	Name         string `json:"name"`
	CreationDate string `json:"creation_date"`
	Region       string `json:"region"`
}

// S3Object represents a persisted S3 object (payload base64-encoded inside Body).
type S3Object struct {
	Bucket       string            `json:"bucket"`
	Key          string            `json:"key"`
	ContentType  string            `json:"content_type"`
	ETag         string            `json:"etag"`
	Size         int64             `json:"size"`
	Body         []byte            `json:"body"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	LastModified string            `json:"last_modified"`
}

// ---------- Secrets Manager Domain Models ----------

// SecretVersion represents a versioned payload of an AWS Secrets Manager secret.
type SecretVersion struct {
	VersionID     string   `json:"version_id"`
	SecretString  string   `json:"secret_string,omitempty"`
	SecretBinary  string   `json:"secret_binary,omitempty"`
	VersionStages []string `json:"version_stages"`
	CreatedDate   float64  `json:"created_date"`
}

// SecretRecord represents a persisted AWS Secrets Manager secret.
type SecretRecord struct {
	ARN                   string            `json:"arn"`
	Name                  string            `json:"name"`
	Description           string            `json:"description,omitempty"`
	KmsKeyID              string            `json:"kms_key_id,omitempty"`
	CreatedDate           float64           `json:"created_date"`
	LastChangedDate       float64           `json:"last_changed_date"`
	LastAccessedDate      float64           `json:"last_accessed_date,omitempty"`
	LastRotatedDate       float64           `json:"last_rotated_date,omitempty"`
	DeletedDate           float64           `json:"deleted_date,omitempty"`
	ScheduledDeletionDate float64           `json:"scheduled_deletion_date,omitempty"`
	Tags                  map[string]string `json:"tags,omitempty"`
	Versions              []SecretVersion   `json:"versions"`
}

// ---------- IMDS Domain Models ----------

// IMDSConfig configures EC2 Instance Metadata Service v1/v2 behavior.
type IMDSConfig struct {
	InstanceID       string `json:"instance_id"`
	LocalIPv4        string `json:"local_ipv4"`
	PublicIPv4       string `json:"public_ipv4,omitempty"`
	AMIID            string `json:"ami_id"`
	InstanceType     string `json:"instance_type"`
	AvailabilityZone string `json:"availability_zone"`
	Region           string `json:"region"`
	RoleName         string `json:"role_name"`
	IMDSv1Enabled    bool   `json:"imdsv1_enabled"`
}

// IMDSToken represents an active IMDSv2 session token.
type IMDSToken struct {
	Token     string `json:"token"`
	TTL       int    `json:"ttl"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

// ---------- AWS XML Error Envelopes ----------

type awsErrorResponse struct {
	XMLName   xml.Name       `xml:"ErrorResponse"`
	XMLNS     string         `xml:"xmlns,attr,omitempty"`
	Error     awsErrorDetail `xml:"Error"`
	RequestID string         `xml:"RequestId"`
}

type awsErrorDetail struct {
	Type    string `xml:"Type,omitempty"`
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

type ec2ErrorResponse struct {
	XMLName   xml.Name       `xml:"Response"`
	Errors    ec2ErrorsBlock `xml:"Errors"`
	RequestID string         `xml:"RequestID"`
}

type ec2ErrorsBlock struct {
	Error awsErrorDetail `xml:"Error"`
}

type s3ErrorResponse struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource,omitempty"`
	RequestID string   `xml:"RequestId"`
}
