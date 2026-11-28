package configitem

import (
	"context"

	"github.com/google/uuid"
)

type ConfigRepository interface {
	ListByServiceAndEnv(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) ([]*ConfigItem, error)
	GetByID(ctx context.Context, orgID, projectID, configItemID uuid.UUID) (*ConfigItem, error)
	GetByKey(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID, key ConfigKey) (*ConfigItem, error)
	UpsertItemAndAppendVersion(ctx context.Context, item *ConfigItem, ver *ConfigVersion) error
	ListVersionHistory(ctx context.Context, orgID, configItemID uuid.UUID) ([]*ConfigVersion, error)
	GetVersion(ctx context.Context, orgID, configItemID uuid.UUID, versionNumber int) (*ConfigVersion, error)
}
