package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"v6node/internal/model"
)

// CreateHubJob inserts a new async Hub job record into hub_jobs.
func (r *HubRepo) CreateHubJob(ctx context.Context, j model.HubJob) error {
	now := time.Now().UTC()
	if j.CreatedAt.IsZero() {
		j.CreatedAt = now
	}
	if j.UpdatedAt.IsZero() {
		j.UpdatedAt = now
	}
	var fin any
	if j.FinishedAt != nil {
		fin = j.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO hub_jobs(
			id, kind, node_id, target_node_id, status,
			total, done, succeeded, failed, message, last_error,
			created_at, updated_at, finished_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, j.ID, j.Kind, j.NodeID, j.TargetNodeID, j.Status,
		j.Total, j.Done, j.Succeeded, j.Failed, j.Message, j.LastError,
		j.CreatedAt.UTC().Format(time.RFC3339Nano),
		j.UpdatedAt.UTC().Format(time.RFC3339Nano),
		fin)
	return err
}

// UpdateHubJob updates mutable progress and status fields of a Hub job.
func (r *HubRepo) UpdateHubJob(ctx context.Context, j model.HubJob) error {
	now := time.Now().UTC()
	if j.UpdatedAt.IsZero() {
		j.UpdatedAt = now
	}
	var fin any
	if j.FinishedAt != nil {
		fin = j.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE hub_jobs
		SET status = ?, total = ?, done = ?, succeeded = ?, failed = ?,
		    message = ?, last_error = ?, updated_at = ?, finished_at = ?
		WHERE id = ?
	`, j.Status, j.Total, j.Done, j.Succeeded, j.Failed,
		j.Message, j.LastError,
		j.UpdatedAt.UTC().Format(time.RFC3339Nano),
		fin, j.ID)
	return err
}

// GetHubJob returns a single job by ID.
func (r *HubRepo) GetHubJob(ctx context.Context, id string) (*model.HubJob, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, kind, node_id, target_node_id, status,
		       total, done, succeeded, failed, message, last_error,
		       created_at, updated_at, finished_at
		FROM hub_jobs WHERE id = ?
	`, id)
	j, err := scanHubJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// ListHubJobs lists recent Hub jobs, optionally filtered by nodeID (matching either node_id or target_node_id).
func (r *HubRepo) ListHubJobs(ctx context.Context, nodeID string, limit int) ([]model.HubJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var (
		rows *sql.Rows
		err  error
	)
	if nodeID != "" {
		rows, err = r.db.QueryContext(ctx, `
			SELECT id, kind, node_id, target_node_id, status,
			       total, done, succeeded, failed, message, last_error,
			       created_at, updated_at, finished_at
			FROM hub_jobs
			WHERE node_id = ? OR target_node_id = ?
			ORDER BY created_at DESC LIMIT ?
		`, nodeID, nodeID, limit)
	} else {
		rows, err = r.db.QueryContext(ctx, `
			SELECT id, kind, node_id, target_node_id, status,
			       total, done, succeeded, failed, message, last_error,
			       created_at, updated_at, finished_at
			FROM hub_jobs
			ORDER BY created_at DESC LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.HubJob
	for rows.Next() {
		j, err := scanHubJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// MarkInterruptedHubJobsFailed marks any queued/running jobs left behind by a prior Hub restart as failed.
func (r *HubRepo) MarkInterruptedHubJobsFailed(ctx context.Context) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := r.db.ExecContext(ctx, `
		UPDATE hub_jobs
		SET status = ?, last_error = ?, message = ?, updated_at = ?, finished_at = ?
		WHERE status IN (?, ?)
	`, model.JobStatusFailed, "Central Hub đã khởi động lại khi tác vụ đang chạy",
		"Tác vụ bị gián đoạn do Central Hub khởi động lại", nowStr, nowStr,
		model.JobStatusQueued, model.JobStatusRunning)
	return err
}

// PruneOldHubJobs deletes finished jobs older than maxAge.
func (r *HubRepo) PruneOldHubJobs(ctx context.Context, maxAge time.Duration) error {
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.RFC3339Nano)
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM hub_jobs
		WHERE status NOT IN (?, ?) AND updated_at < ?
	`, model.JobStatusQueued, model.JobStatusRunning, cutoff)
	return err
}

func scanHubJob(s rowScanner) (model.HubJob, error) {
	var j model.HubJob
	var created, updated string
	var fin sql.NullString
	if err := s.Scan(
		&j.ID, &j.Kind, &j.NodeID, &j.TargetNodeID, &j.Status,
		&j.Total, &j.Done, &j.Succeeded, &j.Failed, &j.Message, &j.LastError,
		&created, &updated, &fin,
	); err != nil {
		return j, err
	}
	j.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	j.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	if fin.Valid && fin.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, fin.String); err == nil {
			j.FinishedAt = &t
		}
	}
	return j, nil
}
