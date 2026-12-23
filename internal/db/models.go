package db

import "time"

// AdminUser represents an administrator or team member accessing the visual console.
type AdminUser struct {
	ID           string    `gorm:"primaryKey;size:36" json:"id"`
	Username     string    `gorm:"uniqueIndex;size:64;not null" json:"username"`
	PasswordHash string    `gorm:"size:255;not null" json:"-"`
	Role         string    `gorm:"size:16;not null;default:admin" json:"role"`
	TokenVersion int       `gorm:"not null;default:1" json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// SSHHost represents a managed Linux SSH host enforced by Landlock gw-runner.
// A host CANNOT be bound to any Agent policy until Ready == true (Landlock ABI verified,
// gw-runner deployed, and dedicated unprivileged ExecUser initialized).
type SSHHost struct {
	ID              string     `gorm:"primaryKey;size:36" json:"id"`
	Name            string     `gorm:"uniqueIndex;size:64;not null" json:"name"`
	Env             string     `gorm:"size:16;not null;default:dev" json:"env"`
	Host            string     `gorm:"uniqueIndex:idx_ssh_host_endpoint;size:191;not null" json:"host"`
	Port            int        `gorm:"uniqueIndex:idx_ssh_host_endpoint;not null;default:22" json:"port"`
	AdminUser       string     `gorm:"size:128;not null" json:"admin_user"`
	AuthType        string     `gorm:"size:32;not null" json:"auth_type"` // password | private_key
	SecretEnc       string     `gorm:"type:text" json:"-"`
	SecretMeta      string     `gorm:"type:text" json:"secret_meta"`
	HostKeyFP       string     `gorm:"size:128" json:"host_key_fp"`
	ExecUser        string     `gorm:"uniqueIndex:idx_ssh_host_endpoint;size:64;not null;default:agw_exec" json:"exec_user"`
	RunnerPath      string     `gorm:"uniqueIndex:idx_ssh_host_endpoint;size:255;not null;default:/usr/local/bin/gw-runner" json:"runner_path"`
	RunnerVersion   string     `gorm:"size:32" json:"runner_version"`
	Arch            string     `gorm:"size:32" json:"arch"`
	LandlockABI     int        `gorm:"not null;default:0" json:"landlock_abi"`
	Ready           bool       `gorm:"not null;default:false" json:"ready"`
	ConfigVersion   int64      `gorm:"not null;default:1" json:"config_version"`
	Description     string     `gorm:"size:512" json:"description"`
	LastCheckStatus string     `gorm:"size:32" json:"last_check_status"`
	LastCheckMsg    string     `gorm:"size:512" json:"last_check_msg"`
	LastCheckAt     *time.Time `json:"last_check_at"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// SSHHostSecret is encrypted inside SSHHost.SecretEnc (AAD: ssh_host:<id>).
type SSHHostSecret struct {
	AdminPassword   string `json:"admin_password,omitempty"`
	AdminPrivateKey string `json:"admin_private_key,omitempty"`
	AdminPassphrase string `json:"admin_passphrase,omitempty"`
	ExecPrivateKey  string `json:"exec_private_key,omitempty"`
}

// SSHHostSecretMeta is safe metadata exposed to the UI.
type SSHHostSecretMeta struct {
	HasAdminPassword   bool   `json:"has_admin_password"`
	HasAdminPrivateKey bool   `json:"has_admin_private_key"`
	HasAdminPassphrase bool   `json:"has_admin_passphrase"`
	HasExecKey         bool   `json:"has_exec_key"`
	UpdatedAt          string `json:"updated_at,omitempty"`
}

// MySQLInstance represents a managed MySQL instance supporting auto-provisioned
// least-privilege per-policy accounts (agw_ro_* / agw_rw_*).
type MySQLInstance struct {
	ID              string     `gorm:"primaryKey;size:36" json:"id"`
	Name            string     `gorm:"uniqueIndex;size:64;not null" json:"name"`
	Env             string     `gorm:"size:16;not null;default:dev" json:"env"`
	Host            string     `gorm:"size:255;not null" json:"host"`
	Port            int        `gorm:"not null;default:3306" json:"port"`
	AdminUser       string     `gorm:"size:128;not null" json:"admin_user"`
	DefaultDB       string     `gorm:"type:text;not null" json:"default_db"`
	SecretEnc       string     `gorm:"type:text" json:"-"`
	SecretMeta      string     `gorm:"type:text" json:"secret_meta"`
	ServerVersion   string     `gorm:"size:128" json:"server_version"`
	Ready           bool       `gorm:"not null;default:false" json:"ready"`
	ConfigVersion   int64      `gorm:"not null;default:1" json:"config_version"`
	Description     string     `gorm:"size:512" json:"description"`
	LastCheckStatus string     `gorm:"size:32" json:"last_check_status"`
	LastCheckMsg    string     `gorm:"size:512" json:"last_check_msg"`
	LastCheckAt     *time.Time `json:"last_check_at"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// MySQLAdminSecret is encrypted inside MySQLInstance.SecretEnc (AAD: mysql_inst:<id>).
type MySQLAdminSecret struct {
	AdminPassword string `json:"admin_password,omitempty"`
}

// MySQLAdminSecretMeta is safe metadata exposed to the UI.
type MySQLAdminSecretMeta struct {
	HasAdminPassword bool   `json:"has_admin_password"`
	UpdatedAt        string `json:"updated_at,omitempty"`
}

// MySQLProvisionedSecret is encrypted inside Policy.ProvisionedSecretEnc (AAD: policy:<id>).
type MySQLProvisionedSecret struct {
	ROUser string `json:"ro_user,omitempty"`
	ROPass string `json:"ro_pass,omitempty"`
	RWUser string `json:"rw_user,omitempty"`
	RWPass string `json:"rw_pass,omitempty"`
}

// MySQLProvisionedMeta is safe metadata exposed to the UI.
type MySQLProvisionedMeta struct {
	ROUser   string `json:"ro_user,omitempty"`
	RWUser   string `json:"rw_user,omitempty"`
	SyncedAt string `json:"synced_at,omitempty"`
}

// Agent represents an AI Agent identity authenticated via a hashed API token.
type Agent struct {
	ID                   string    `gorm:"primaryKey;size:36" json:"id"`
	Name                 string    `gorm:"uniqueIndex;size:64;not null" json:"name"`
	Description          string    `gorm:"size:512" json:"description"`
	TokenHash            string    `gorm:"uniqueIndex;size:64;not null" json:"-"`
	TokenPrefix          string    `gorm:"size:16;not null" json:"token_prefix"`
	Enabled              bool      `gorm:"not null;default:true" json:"enabled"`
	RateLimitRPM         int       `gorm:"not null;default:60" json:"rate_limit_rpm"`
	MaxConsecutiveDenies int       `gorm:"not null;default:10" json:"max_consecutive_denies"`
	ConsecutiveDenies    int       `gorm:"not null;default:0" json:"consecutive_denies"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// Policy binds an Agent to an SSHHost or MySQLInstance.
// For MySQL policies, dedicated least-privilege accounts are auto-provisioned and stored encrypted.
type Policy struct {
	// Runtime suspension is distinct from the administrator's configured state.
	DispatchHeld         bool      `gorm:"-" json:"dispatch_held,omitempty"`
	ID                   string    `gorm:"primaryKey;size:36" json:"id"`
	AgentID              string    `gorm:"uniqueIndex:idx_agent_target;size:36;not null" json:"agent_id"`
	TargetType           string    `gorm:"uniqueIndex:idx_agent_target;size:16;not null" json:"target_type"` // ssh | mysql
	TargetID             string    `gorm:"uniqueIndex:idx_agent_target;size:36;not null" json:"target_id"`
	Enabled              bool      `gorm:"not null;default:true" json:"enabled"`
	Preset               string    `gorm:"size:32;not null" json:"preset"`
	RulesJSON            string    `gorm:"type:text;not null" json:"rules_json"`
	ProvisionedSecretEnc string    `gorm:"type:text" json:"-"`
	ProvisionedMeta      string    `gorm:"type:text" json:"provisioned_meta"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// AccessHold blocks dispatch if the host or policy status update failed.
type AccessHold struct {
	Resource  string `gorm:"primaryKey;size:64"`
	CreatedAt time.Time
}

// ApprovalRequest represents a pending/resolved HITL approval ticket.
type ApprovalRequest struct {
	ID                string    `gorm:"primaryKey;size:36" json:"id"`
	TraceID           string    `gorm:"size:64;index" json:"trace_id"`
	AgentID           string    `gorm:"size:36;index;not null" json:"agent_id"`
	AgentName         string    `gorm:"size:64" json:"agent_name"`
	TargetType        string    `gorm:"size:16;not null" json:"target_type"`
	TargetID          string    `gorm:"size:36;index;not null" json:"target_id"`
	TargetName        string    `gorm:"size:64" json:"target_name"`
	ActionType        string    `gorm:"size:32;not null" json:"action_type"` // mysql_query | ssh_exec
	RawPayload        string    `gorm:"type:text;not null" json:"raw_payload"`
	NormalizedPayload string    `gorm:"type:text;not null" json:"normalized_payload"`
	RequestHash       string    `gorm:"size:64;index;not null" json:"request_hash"`
	Reason            string    `gorm:"type:text" json:"reason"`
	ImpactPreview     string    `gorm:"type:text" json:"impact_preview"`
	Status            string    `gorm:"size:16;index;not null;default:pending" json:"status"`
	ApprovedBy        string    `gorm:"size:64" json:"approved_by"`
	Comment           string    `gorm:"size:512" json:"comment"`
	ExecOutcome       string    `gorm:"size:512" json:"exec_outcome"`
	ExpiresAt         time.Time `gorm:"index" json:"expires_at"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// AuditLog records every policy evaluation and execution outcome.
type AuditLog struct {
	ID             string    `gorm:"primaryKey;size:36" json:"id"`
	TraceID        string    `gorm:"size:64;index" json:"trace_id"`
	AgentID        string    `gorm:"size:36;index" json:"agent_id"`
	AgentName      string    `gorm:"size:64" json:"agent_name"`
	TargetType     string    `gorm:"size:16" json:"target_type"`
	TargetID       string    `gorm:"size:36;index" json:"target_id"`
	TargetName     string    `gorm:"size:64" json:"target_name"`
	ActionType     string    `gorm:"size:32;index" json:"action_type"`
	RawInput       string    `gorm:"type:text" json:"raw_input"`
	RewrittenInput string    `gorm:"type:text" json:"rewritten_input"`
	Decision       string    `gorm:"size:24;index" json:"decision"` // allow | require_approval | deny
	RuleHit        string    `gorm:"size:255" json:"rule_hit"`
	ApprovalID     string    `gorm:"size:36;index" json:"approval_id"`
	ExecStatus     string    `gorm:"size:24" json:"exec_status"` // ok | error | pending | denied | skipped
	DurationMs     int64     `json:"duration_ms"`
	AffectedOrExit string    `gorm:"size:64" json:"affected_or_exit"`
	ResultSummary  string    `gorm:"type:text" json:"result_summary"`
	CreatedAt      time.Time `gorm:"index" json:"created_at"`
}

// SystemSetting stores global key-value configuration (encrypted when containing secrets).
type SystemSetting struct {
	Key       string    `gorm:"primaryKey;size:64" json:"key"`
	ValueEnc  string    `gorm:"type:text" json:"-"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PendingMySQLCleanup persists remote MySQL account cleanup tasks that failed during
// target changes, compensating rollbacks, or forced deletions so admins can retry later.
type PendingMySQLCleanup struct {
	ID           string    `gorm:"primaryKey;size:36" json:"id"`
	InstanceID   string    `gorm:"size:36;index" json:"instance_id"`
	InstanceName string    `gorm:"size:64" json:"instance_name"`
	Host         string    `gorm:"size:255;not null" json:"host"`
	Port         int       `gorm:"not null" json:"port"`
	AdminUser    string    `gorm:"size:128;not null" json:"admin_user"`
	DefaultDB    string    `gorm:"type:text;not null" json:"default_db"`
	SecretEnc    string    `gorm:"type:text;not null" json:"-"`
	PolicyID     string    `gorm:"size:36;not null" json:"policy_id"`
	ROUser       string    `gorm:"size:64" json:"ro_user"`
	RWUser       string    `gorm:"size:64" json:"rw_user"`
	LastError    string    `gorm:"type:text" json:"last_error"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
