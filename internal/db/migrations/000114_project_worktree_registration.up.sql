-- Existing databases contain path-only registrations. Discovery identifies new
-- inventory rows so a verified move can replace a still-unused placeholder.
ALTER TABLE forge_project_worktrees ADD COLUMN registration TEXT NOT NULL DEFAULT '';
UPDATE forge_project_worktrees SET registration = 'legacy'
WHERE path <> (SELECT local_path FROM forge_projects WHERE id = forge_project_worktrees.project_id);
