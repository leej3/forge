package workspaceapi

import (
	"context"
	"errors"

	"go.kenn.io/forge/internal/db"
	"go.kenn.io/kwt/worktree"
)

// registerWorktreeAtPath uses a marker in the linked worktree's Git admin
// directory to keep a moved checkout attached to its Forge ID. A new
// checkout of the same branch has a new admin directory and no marker.
func (s *Handler) registerWorktreeAtPath(ctx context.Context, in db.CreateProjectWorktreeInput, confirmLegacyID string) (*db.ProjectWorktree, error) {
	project, err := s.db.GetProjectByID(ctx, in.ProjectID)
	if err != nil {
		return nil, err
	}
	if s.repositoryWorktrees == nil {
		if confirmLegacyID != "" {
			return nil, db.ErrWorktreePathTaken
		}
		return s.db.CreateProjectWorktree(ctx, in)
	}
	repo, err := s.openProjectWorktrees(ctx, project.LocalPath)
	if err != nil {
		if confirmLegacyID != "" {
			return nil, db.ErrWorktreePathTaken
		}
		return s.db.CreateProjectWorktree(ctx, in)
	}

	var row *db.ProjectWorktree
	err = repo.WithLock(ctx, func(scope *worktree.Scope) error {
		registration, probeErr := scope.InspectRegistration(ctx, in.Path)
		if probeErr != nil || !registration.Live {
			if confirmLegacyID != "" {
				return db.ErrWorktreePathTaken
			}
			row, err = s.db.CreateProjectWorktree(ctx, in)
			return err
		}
		rows, err := s.db.ListProjectWorktrees(ctx, in.ProjectID)
		if err != nil {
			return err
		}
		var moved *db.ProjectWorktree
		for i := range rows {
			candidate := &rows[i]
			if candidate.Path == in.Path {
				continue
			}
			marker := projectWorktreeIdentity(candidate.ID)
			value, err := scope.ReadIdentity(ctx, in.Path, marker.FileName)
			if errors.Is(err, worktree.ErrWorktreeGenerationNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if value != marker.Value {
				continue
			}
			original, err := repo.ObserveRegistration(ctx, candidate.Path, marker.FileName)
			if err != nil {
				return err
			}
			if moved != nil || (original.Live && original.Identity == marker.Value) {
				return db.ErrWorktreePathTaken
			}
			moved = candidate
		}
		if moved != nil {
			if confirmLegacyID != "" {
				return db.ErrWorktreePathTaken
			}
			row, err = s.db.UpdateProjectWorktreePath(ctx, *moved, in.Path, in.Branch)
			return err
		}

		existing, lookupErr := s.db.GetProjectWorktreeByPath(ctx, in.Path)
		if lookupErr != nil && !errors.Is(lookupErr, db.ErrProjectNotFound) {
			return lookupErr
		}
		if confirmLegacyID != "" && (existing == nil || existing.ID != confirmLegacyID || existing.Branch != in.Branch) {
			return db.ErrWorktreePathTaken
		}
		if existing != nil {
			if existing.ProjectID != in.ProjectID {
				return db.ErrWorktreePathTaken
			}
			marker := projectWorktreeIdentity(existing.ID)
			value, err := scope.ReadIdentity(ctx, in.Path, marker.FileName)
			if err != nil && !errors.Is(err, worktree.ErrWorktreeGenerationNotFound) {
				return err
			}
			if value == marker.Value {
				in.VerifiedID = existing.ID
			} else {
				if existing.Registration == "marked" {
					return db.ErrWorktreePathTaken
				}
				// The previous release recorded paths alone. Keep any existing
				// session until the owner decides which checkout it belongs to.
				sessions, err := s.db.ListProjectWorktreeTmuxSessions(ctx, existing.ID)
				if err != nil {
					return err
				}
				if len(sessions) != 0 && (existing.Registration != "legacy" || confirmLegacyID != existing.ID) {
					return db.ErrWorktreePathTaken
				}
				in.VerifiedID = existing.ID
			}
		}
		row, err = s.db.CreateProjectWorktree(ctx, in)
		if err != nil || row.Registration == "marked" {
			return err
		}
		if _, err := scope.EnsureIdentity(ctx, in.Path, projectWorktreeIdentity(row.ID)); err != nil {
			return err
		}
		return s.db.MarkProjectWorktree(ctx, row)
	})
	return row, err
}

func projectWorktreeIdentity(worktreeID string) worktree.IdentityPolicy {
	return worktree.IdentityPolicy{FileName: "forge-project-" + worktreeID, Value: worktreeID}
}
