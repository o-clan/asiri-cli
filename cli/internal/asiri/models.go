package asiri

import "time"

const ProductName = "Asiri"

type DeviceStatus string

const (
	DeviceTrusted DeviceStatus = "trusted"
	DeviceRevoked DeviceStatus = "revoked"
)

type Device struct {
	ID                  string       `json:"id"`
	Name                string       `json:"name"`
	Kind                string       `json:"kind"`
	Status              DeviceStatus `json:"status"`
	EncryptionPublicKey string       `json:"encryptionPublicKey"`
	SigningPublicKey    string       `json:"signingPublicKey"`
	CreatedAt           time.Time    `json:"createdAt"`
	RevokedAt           *time.Time   `json:"revokedAt,omitempty"`
}

type KeyRef struct {
	Purpose string `json:"purpose"`
	Account string `json:"account"`
}

type ControlPlaneLink struct {
	Origin string `json:"origin"`
	// WorkspaceID, WorkspaceSlug, and DeviceID record where this account
	// session was approved. They do not select an active CLI workspace.
	WorkspaceID          string    `json:"workspaceId"`
	WorkspaceSlug        string    `json:"workspaceSlug"`
	UserID               string    `json:"userId"`
	ServiceAccountID     string    `json:"serviceAccountId,omitempty"`
	ServiceAccountSlug   string    `json:"serviceAccountSlug,omitempty"`
	ServiceAccountName   string    `json:"serviceAccountName,omitempty"`
	ApprovedByUserID     string    `json:"approvedByUserId,omitempty"`
	DeviceID             string    `json:"deviceId"`
	LocalDeviceID        string    `json:"localDeviceId"`
	Source               string    `json:"source,omitempty"`
	AccessTokenAccount   string    `json:"accessTokenAccount"`
	RefreshTokenAccount  string    `json:"refreshTokenAccount"`
	AccessTokenExpiresAt time.Time `json:"accessTokenExpiresAt"`
	RefreshExpiresAt     time.Time `json:"refreshExpiresAt"`
	AuditRetentionDays   int       `json:"auditRetentionDays,omitempty"`
	LinkedAt             time.Time `json:"linkedAt"`
}

type RemoteWorkspaceBinding struct {
	WorkspaceID   string    `json:"workspaceId"`
	WorkspaceSlug string    `json:"workspaceSlug,omitempty"`
	BoundAt       time.Time `json:"boundAt,omitempty"`
}

type LocalWorkspace struct {
	ID                string    `json:"id"`
	CanonicalSlug     string    `json:"canonicalSlug"`
	Alias             string    `json:"alias,omitempty"`
	Kind              string    `json:"kind"`
	RemoteWorkspaceID string    `json:"remoteWorkspaceId,omitempty"`
	CreatedAt         time.Time `json:"createdAt"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

type RecoveryConfig struct {
	RecipientID          string    `json:"recipientId"`
	PublicKey            string    `json:"publicKey"`
	PublicKeyFingerprint string    `json:"publicKeyFingerprint"`
	CreatedAt            time.Time `json:"createdAt"`
	LastWrappedAt        time.Time `json:"lastWrappedAt,omitempty"`
	WrappedSecretCount   int       `json:"wrappedSecretCount,omitempty"`
}

type SecretVersion struct {
	Version        int       `json:"version"`
	Algorithm      string    `json:"algorithm"`
	Nonce          string    `json:"nonce"`
	AAD            string    `json:"aad"`
	Ciphertext     string    `json:"ciphertext"`
	DataKeyAccount string    `json:"dataKeyAccount,omitempty"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"createdAt"`
}

type Secret struct {
	Scope         string          `json:"scope"`
	Name          string          `json:"name"`
	NameHash      string          `json:"nameHash"`
	Versions      []SecretVersion `json:"versions"`
	ActiveVersion int             `json:"activeVersion"`
	CreatedAt     time.Time       `json:"createdAt"`
	UpdatedAt     time.Time       `json:"updatedAt"`
}

type SecretTombstone struct {
	WorkspaceID           string     `json:"orgId"`
	Scope                 string     `json:"scope"`
	Name                  string     `json:"name"`
	DeletedThroughVersion int        `json:"deletedThroughVersion"`
	DeletedAt             time.Time  `json:"deletedAt"`
	DeletedByUserID       string     `json:"deletedByUserId,omitempty"`
	PurgeAfter            *time.Time `json:"purgeAfter,omitempty"`
	ReconciledAt          time.Time  `json:"reconciledAt,omitempty"`
}

type Policy struct {
	ID            string     `json:"id"`
	Subject       string     `json:"subject"`
	ScopePattern  string     `json:"scopePattern"`
	SecretPattern string     `json:"secretPattern"`
	Actions       []string   `json:"actions"`
	ApprovalMode  string     `json:"approvalMode"`
	CreatedAt     time.Time  `json:"createdAt"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
}

type AuditMode string

const (
	AuditModeBuffered AuditMode = "buffered"
	AuditModeStrict   AuditMode = "strict"
)

type ScopeAuditMode struct {
	Path              string    `json:"path"`
	AuditMode         AuditMode `json:"auditMode,omitempty"`
	ResolvedAuditMode AuditMode `json:"resolvedAuditMode"`
}

type AuditEvent struct {
	ID             string            `json:"id"`
	Actor          string            `json:"actor"`
	Action         string            `json:"action"`
	Scope          string            `json:"scope,omitempty"`
	SecretNameHash string            `json:"secretNameHash,omitempty"`
	Result         string            `json:"result"`
	Reason         string            `json:"reason,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	CreatedAt      time.Time         `json:"createdAt"`
	Digest         string            `json:"digest,omitempty"`
	RemoteEventID  string            `json:"remoteEventId,omitempty"`
	RemoteSyncedAt *time.Time        `json:"remoteSyncedAt,omitempty"`
}

type AuditLedgerRecord struct {
	Sequence       int       `json:"sequence"`
	EventID        string    `json:"eventId"`
	PreviousHash   string    `json:"previousHash"`
	Hash           string    `json:"hash"`
	Algorithm      string    `json:"algorithm"`
	Nonce          string    `json:"nonce"`
	AAD            string    `json:"aad"`
	Ciphertext     string    `json:"ciphertext"`
	Signature      string    `json:"signature"`
	SignatureAlg   string    `json:"signatureAlg"`
	SignerDeviceID string    `json:"signerDeviceId,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

type AuditLedgerHead struct {
	Count          int       `json:"count"`
	Hash           string    `json:"hash"`
	Signature      string    `json:"signature"`
	SignatureAlg   string    `json:"signatureAlg"`
	SignerDeviceID string    `json:"signerDeviceId,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type AuditRemoteAck struct {
	EventDigest   string    `json:"eventDigest,omitempty"`
	RemoteEventID string    `json:"remoteEventId,omitempty"`
	SyncedAt      time.Time `json:"syncedAt"`
}

type State struct {
	Version            int                               `json:"version"`
	VaultID            string                            `json:"vaultId"`
	Workspaces         map[string]LocalWorkspace         `json:"workspaces,omitempty"`
	RemoteBindings     map[string]RemoteWorkspaceBinding `json:"remoteBindings,omitempty"`
	UserID             string                            `json:"userId"`
	LocalDeviceID      string                            `json:"localDeviceId,omitempty"`
	KeyStore           string                            `json:"keyStore"`
	KeyRefs            []KeyRef                          `json:"keyRefs"`
	ControlPlane       *ControlPlaneLink                 `json:"controlPlane,omitempty"`
	Recoveries         map[string]RecoveryConfig         `json:"recoveries,omitempty"`
	Devices            []Device                          `json:"devices"`
	Secrets            map[string]Secret                 `json:"secrets"`
	SecretTombstones   map[string]SecretTombstone        `json:"secretTombstones,omitempty"`
	Policies           []Policy                          `json:"policies"`
	EnvelopeAuditModes map[string]AuditMode              `json:"envelopeAuditModes,omitempty"`
	AuditLedger        []AuditLedgerRecord               `json:"auditLedger,omitempty"`
	AuditLedgerHead    *AuditLedgerHead                  `json:"auditLedgerHead,omitempty"`
	AuditRemoteAcks    map[string]AuditRemoteAck         `json:"auditRemoteAcks,omitempty"`
	Audit              []AuditEvent                      `json:"-"`
	CreatedAt          time.Time                         `json:"createdAt"`
	UpdatedAt          time.Time                         `json:"updatedAt"`
}
