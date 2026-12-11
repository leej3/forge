ALTER TABLE forge_workspaces ADD COLUMN kwt_placement INTEGER NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX forge_workspaces_kwt_path
    ON forge_workspaces(worktree_path COLLATE NOCASE) WHERE kwt_placement = 1;
