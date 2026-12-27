package infra

import (
	"context"
	"fmt"
	"time"

	"go-net-http-auth-base/postgres"
)

type AuditLogsPartitionManager struct {
	db postgres.DBTX
}

func NewAuditLogsPartitionManager(db postgres.DBTX) *AuditLogsPartitionManager {
	return &AuditLogsPartitionManager{db: db}
}

// EnsurePartition ensures that a partition exists for the given date's month.
// The API role cannot create tables, so the SECURITY DEFINER function
// app_ensure_audit_logs_partition creates it, under an advisory lock that makes
// concurrent calls safe (ADR-019).
func (pm *AuditLogsPartitionManager) EnsurePartition(ctx context.Context, date time.Time) error {
	month := time.Date(date.Year(), date.Month(), 1, 0, 0, 0, 0, time.UTC)
	if _, err := pm.db.Exec(ctx, "SELECT app_ensure_audit_logs_partition($1)", month); err != nil {
		return fmt.Errorf("failed to ensure audit log partition %s: %w", month.Format("2006_01"), err)
	}
	return nil
}

// RunMaintenance checks for current and next month partitions using current time
func (pm *AuditLogsPartitionManager) RunMaintenance(ctx context.Context) error {
	return pm.RunMaintenanceAt(ctx, time.Now().UTC())
}

// RunMaintenanceAt checks for partitions relative to the provided time.
// It normalizes to the start of the month to ensure safe date arithmetic.
func (pm *AuditLogsPartitionManager) RunMaintenanceAt(ctx context.Context, now time.Time) error {
	// Normalize to start of current month to avoid edge cases (e.g., Jan 31 + 1 month = Mar 3)
	currentMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)

	if err := pm.EnsurePartition(ctx, currentMonth); err != nil {
		return err
	}

	// Ensure next month
	nextMonth := currentMonth.AddDate(0, 1, 0)
	if err := pm.EnsurePartition(ctx, nextMonth); err != nil {
		return err
	}

	return nil
}
